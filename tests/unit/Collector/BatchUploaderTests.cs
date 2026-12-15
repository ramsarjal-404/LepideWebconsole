using System.IO.Compression;
using System.Text.Json.Nodes;
using Lepide.Collector.Buffer;
using Lepide.Collector.Transport;
using Microsoft.Extensions.Time.Testing;

namespace Lepide.Tests.Unit.Collector;

public sealed class BatchUploaderTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"lepide-buffer-{Guid.NewGuid():N}.db");
    private readonly StreamBuffer _buffer;
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 3, 1, 10, 0, 0, TimeSpan.Zero));
    private readonly FakeTransport _transport = new();
    private readonly Guid _source = Guid.CreateVersion7();

    public BatchUploaderTests() => _buffer = new StreamBuffer(_path);

    public void Dispose()
    {
        _buffer.Dispose();
        TempDatabase.Delete(_path);
    }

    private static string Position(string minute) => new JsonObject { ["logs"] = new JsonObject { ["dc1"] = new JsonObject { ["minute"] = minute } } }.ToJsonString();

    private void AddEvents(int count, string minute = "2026-03-01T09:59:00Z") =>
        _buffer.AppendRows(_source, "events", Enumerable.Range(0, count).Select(i => $"{{\"n\":{i}}}"), Position(minute), _time.GetUtcNow());

    private BatchUploader Uploader() => new(_buffer, _transport, _time, "1.0.0", () => 0.5);

    [Fact]
    public async Task Readers_scans_and_the_uploader_can_use_one_buffer_at_the_same_time_without_losing_a_row()
    {
        var source = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;
        var writers = Enumerable.Range(0, 8).Select(w => Task.Run(() =>
        {
            for (var i = 0; i < 50; i++)
            {
                if (w % 2 == 0)
                {
                    _buffer.AppendRows(source, "events", [$"{{\"w\":{w},\"i\":{i}}}"], "{}", now, ($"k{w}", i.ToString(System.Globalization.CultureInfo.InvariantCulture)));
                }
                else
                {
                    _buffer.AppendBatches(source, "resources", [$"{{\"w\":{w},\"i\":{i}}}"], "{}", now);
                    _ = _buffer.GetLocalPosition($"k{w - 1}");
                }
            }
        })).ToList();

        await Task.WhenAll(writers);

        var events = 0;
        while (_buffer.NextBatch(source, "events", 5000, TimeSpan.Zero, now, true) is { } batch)
        {
            events += batch.Records.Count;
            _buffer.Acknowledge(batch.BatchId);
        }

        var resources = 0;
        while (_buffer.NextBatch(source, "resources", 5000, TimeSpan.Zero, now, true) is { } batch)
        {
            resources += batch.Records.Count;
            _buffer.Acknowledge(batch.BatchId);
        }

        Assert.Equal((200, 200), (events, resources));
    }

    [Fact]
    public async Task Fewer_than_2000_events_wait_until_the_oldest_is_five_seconds_old()
    {
        AddEvents(10);
        var uploader = Uploader();

        Assert.Equal(0, await uploader.PumpAsync(default));
        _time.Advance(TimeSpan.FromSeconds(5));
        Assert.Equal(1, await uploader.PumpAsync(default));
        Assert.Single(_transport.Batches);
    }

    [Fact]
    public async Task Two_thousand_events_go_at_once_and_the_rest_follows_as_the_next_sequence()
    {
        AddEvents(2500);
        var uploader = Uploader();

        await uploader.PumpAsync(default);
        _time.Advance(TimeSpan.FromSeconds(5));
        await uploader.PumpAsync(default);

        Assert.Equal([1L, 2L], _transport.Batches.Select(b => b.Header["sequence"]!.GetValue<long>()));
        Assert.Equal([2000, 500], _transport.Batches.Select(b => b.Records.Count));
    }

    [Fact]
    public async Task The_batch_is_gzip_ndjson_with_a_header_line_that_matches_the_records()
    {
        AddEvents(3);
        _time.Advance(TimeSpan.FromSeconds(6));
        await Uploader().PumpAsync(default);

        var batch = Assert.Single(_transport.Batches);
        Assert.Equal(_source.ToString(), batch.Header["dataSourceId"]!.GetValue<string>());
        Assert.Equal("events", batch.Header["stream"]!.GetValue<string>());
        Assert.Equal(1, batch.Header["schemaVersion"]!.GetValue<int>());
        Assert.Equal(3, batch.Header["recordCount"]!.GetValue<int>());
        Assert.Equal("1.0.0", batch.Header["collectorVersion"]!.GetValue<string>());
        Assert.Equal(7, Guid.Parse(batch.Header["batchId"]!.GetValue<string>()).Version);
        Assert.Equal(["{\"n\":0}", "{\"n\":1}", "{\"n\":2}"], batch.Records);
    }

    [Fact]
    public void The_servers_own_reader_accepts_the_header_the_collector_writes()
    {
        var run = Guid.CreateVersion7();
        var batch = new PendingBatch(Guid.CreateVersion7(), _source, "identities", 7, ["{}", "{}"], run);

        var header = Lepide.Core.Collection.CollectorProtocolEndpoints.ReadHeader(BatchEncoder.Encode(batch, "1.0.0", _time.GetUtcNow(), batch.ScanRunId))!;

        Assert.Equal((batch.BatchId, _source, "identities", 7L, 1, 2, "1.0.0", run),
            (header.BatchId, header.DataSourceId, header.Stream, header.Sequence, header.SchemaVersion, header.RecordCount, header.CollectorVersion, header.ScanRunId));
    }

    [Fact]
    public async Task Rows_stay_until_the_server_says_200_and_the_same_batch_id_is_sent_again()
    {
        AddEvents(5);
        _time.Advance(TimeSpan.FromSeconds(6));
        _transport.Answers.Enqueue(BatchAnswer.Retry);
        var uploader = Uploader();

        Assert.Equal(0, await uploader.PumpAsync(default));
        Assert.True(_buffer.SizeBytes > 0);
        Assert.Empty(_transport.Checkpoints);

        _time.Advance(TimeSpan.FromSeconds(10));
        Assert.Equal(1, await uploader.PumpAsync(default));

        Assert.Equal(2, _transport.Batches.Count);
        Assert.Equal(_transport.Batches[0].Header["batchId"]!.GetValue<string>(), _transport.Batches[1].Header["batchId"]!.GetValue<string>());
        Assert.Equal(0, _buffer.SizeBytes);
    }

    [Fact]
    public async Task A_failed_send_backs_off_5_then_10_then_20_seconds_up_to_five_minutes()
    {
        AddEvents(1);
        _time.Advance(TimeSpan.FromSeconds(6));
        _transport.Default = BatchAnswer.Retry;
        var uploader = Uploader();
        var delays = new List<int>();
        await uploader.PumpAsync(default);
        for (var i = 0; i < 9; i++)
        {
            var seen = _transport.Batches.Count;
            var waited = 0;
            while (_transport.Batches.Count == seen)
            {
                _time.Advance(TimeSpan.FromSeconds(1));
                waited++;
                await uploader.PumpAsync(default);
            }

            delays.Add(waited);
        }

        // the jitter factor is 1.0 at random 0.5
        Assert.Equal([5, 10, 20, 40, 80, 160, 300, 300, 300], delays);
    }

    [Fact]
    public async Task A_200_posts_the_checkpoint_with_the_latest_minute_of_each_log()
    {
        AddEvents(2, "2026-03-01T09:58:00Z");
        AddEvents(2, "2026-03-01T09:59:00Z");
        _time.Advance(TimeSpan.FromSeconds(6));
        await Uploader().PumpAsync(default);

        var checkpoint = Assert.Single(_transport.Checkpoints);
        Assert.Equal((_source, "events", 1L), (checkpoint.Source, checkpoint.Stream, checkpoint.ThroughSequence));
        Assert.Equal("2026-03-01T09:59:00Z", checkpoint.Position["logs"]!["dc1"]!["minute"]!.GetValue<string>());
    }

    [Fact]
    public async Task State_pages_become_batches_of_at_most_5000_records_and_go_without_waiting()
    {
        var sequences = _buffer.AppendBatches(_source, "identities", Enumerable.Range(0, 12000).Select(i => $"{{\"i\":{i}}}").ToList(),
            "{\"cookie\":\"abc\"}", _time.GetUtcNow());

        Assert.Equal([1L, 2L, 3L], sequences);
        await Uploader().PumpAsync(default);
        Assert.Equal([5000, 5000, 2000], _transport.Batches.Select(b => b.Records.Count));
        Assert.Equal(3, _transport.Checkpoints.Last().ThroughSequence);
        Assert.Equal("abc", _transport.Checkpoints.Last().Position["cookie"]!.GetValue<string>());
    }

    [Fact]
    public async Task Health_goes_before_events_and_events_before_state()
    {
        AddEvents(1);
        _buffer.AppendRows(_source, "health", ["{\"h\":1}"], "{}", _time.GetUtcNow());
        _buffer.AppendBatches(_source, "identities", ["{\"i\":1}"], "{}", _time.GetUtcNow());
        _time.Advance(TimeSpan.FromSeconds(6));

        await Uploader().PumpAsync(default);

        Assert.Equal(["health", "events", "identities"], _transport.Batches.Select(b => b.Header["stream"]!.GetValue<string>()));
    }

    [Fact]
    public async Task A_413_splits_the_batch_into_two_and_the_sequences_stay_consecutive()
    {
        AddEvents(4);
        _time.Advance(TimeSpan.FromSeconds(6));
        _transport.Answers.Enqueue(BatchAnswer.TooLarge);

        await Uploader().PumpAsync(default);

        Assert.Equal([1L, 2L], _transport.Batches.Skip(1).Select(b => b.Header["sequence"]!.GetValue<long>()));
        Assert.Equal([2, 2], _transport.Batches.Skip(1).Select(b => b.Records.Count));
        Assert.Equal(2, _transport.Checkpoints.Last().ThroughSequence);
    }

    [Fact]
    public async Task A_403_drops_everything_held_for_the_source()
    {
        AddEvents(3);
        _time.Advance(TimeSpan.FromSeconds(6));
        _transport.Answers.Enqueue(BatchAnswer.NotAssigned);

        await Uploader().PumpAsync(default);

        Assert.Equal(0, _buffer.SizeBytes);
        Assert.Empty(_buffer.Streams());
        Assert.Equal(1, _buffer.NextSequence(_source, "events"));
    }

    [Fact]
    public void Sequences_survive_a_restart_and_a_configured_start_is_used_only_the_first_time()
    {
        _buffer.AdoptSequence(_source, "events", 41);
        _buffer.AdoptSequence(_source, "events", 7);
        AddEvents(1);
        _buffer.NextBatch(_source, "events", 2000, TimeSpan.Zero, _time.GetUtcNow());
        _buffer.Dispose();

        using var reopened = new StreamBuffer(_path);
        Assert.Equal(42, reopened.NextSequence(_source, "events"));
        Assert.Equal(41, reopened.NextBatch(_source, "events", 2000, TimeSpan.Zero, _time.GetUtcNow())!.Sequence);
    }

    [Fact]
    public void Rows_and_the_read_position_are_written_together()
    {
        _buffer.AppendRows(_source, "events", ["{}"], Position("2026-03-01T09:59:00Z"), _time.GetUtcNow(), ("pos:dc1", "2026-03-01T09:59:00Z"));

        Assert.Equal("2026-03-01T09:59:00Z", _buffer.GetLocalPosition("pos:dc1"));
    }

    [Fact]
    public void An_encoded_batch_over_5_MB_is_detected_so_it_can_be_split()
    {
        var big = new PendingBatch(Guid.CreateVersion7(), _source, "events", 1, Enumerable.Range(0, 40).Select(_ => string.Join("", Enumerable.Range(0, 20000).Select(__ => Guid.NewGuid().ToString("N")))).ToList());

        Assert.True(BatchEncoder.Encode(big, "1.0.0", _time.GetUtcNow()).Length > BatchEncoder.MaxBytes);
    }

    private sealed class FakeTransport : IBatchTransport
    {
        public Queue<BatchAnswer> Answers { get; } = new();

        public BatchAnswer Default { get; set; } = BatchAnswer.Accepted;

        public List<(JsonObject Header, List<string> Records)> Batches { get; } = [];

        public List<(Guid Source, string Stream, long ThroughSequence, JsonObject Position)> Checkpoints { get; } = [];

        public Task<BatchAnswer> SendBatchAsync(byte[] gzipNdjson, CancellationToken ct)
        {
            using var gzip = new GZipStream(new MemoryStream(gzipNdjson), CompressionMode.Decompress);
            using var reader = new StreamReader(gzip);
            var header = (JsonObject)JsonNode.Parse(reader.ReadLine()!)!;
            var records = new List<string>();
            while (reader.ReadLine() is { } line)
            {
                records.Add(line);
            }

            Batches.Add((header, records));
            return Task.FromResult(Answers.Count > 0 ? Answers.Dequeue() : Default);
        }

        public Task PostCheckpointAsync(Guid source, string stream, long throughSequence, JsonObject position, CancellationToken ct)
        {
            Checkpoints.Add((source, stream, throughSequence, position));
            return Task.CompletedTask;
        }
    }
}

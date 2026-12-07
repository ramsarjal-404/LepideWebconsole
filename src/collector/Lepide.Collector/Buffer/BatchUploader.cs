using System.IO.Compression;
using System.Text;
using System.Text.Json.Nodes;
using Lepide.Collector.Buffer;

namespace Lepide.Collector.Transport;

public enum BatchAnswer { Accepted, NotAssigned, TooLarge, Retry }

/// <summary>What the uploader needs from the server: a batch POST (with <c>Expect: 100-continue</c>) and the checkpoint POST.</summary>
public interface IBatchTransport
{
    Task<BatchAnswer> SendBatchAsync(byte[] gzipNdjson, CancellationToken ct);

    Task PostCheckpointAsync(Guid source, string stream, long throughSequence, JsonObject position, CancellationToken ct);
}

/// <summary>The gzip NDJSON batch of core-collection.md §9.7.2: a header line, then one record per line.</summary>
public static class BatchEncoder
{
    public const int MaxBytes = 5 * 1024 * 1024;

    public static byte[] Encode(PendingBatch batch, string collectorVersion, DateTimeOffset createdAt, Guid? scanRunId = null)
    {
        var header = new JsonObject
        {
            ["batchId"] = batch.BatchId.ToString(),
            ["dataSourceId"] = batch.Source.ToString(),
            ["stream"] = batch.Stream,
            ["sequence"] = batch.Sequence,
            ["schemaVersion"] = 1,
            ["recordCount"] = batch.Records.Count,
            ["collectorVersion"] = collectorVersion,
            ["createdAt"] = createdAt.ToString("O"),
        };
        if (scanRunId is { } run)
        {
            header["scanRunId"] = run.ToString();
        }

        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionLevel.Fastest, leaveOpen: true))
        using (var writer = new StreamWriter(gzip, new UTF8Encoding(false)) { NewLine = "\n" })
        {
            writer.WriteLine(header.ToJsonString());
            foreach (var record in batch.Records)
            {
                writer.WriteLine(record);
            }
        }

        return output.ToArray();
    }
}

/// <summary>
/// Sends waiting batches in the order health, events, state, and removes rows only after the server's <c>200</c> (§9.4 item 4). A failed send is tried
/// again with the same batch ID after 5 s, doubling to 5 min, with jitter.
/// </summary>
public sealed class BatchUploader(StreamBuffer buffer, IBatchTransport transport, TimeProvider time, string collectorVersion, Func<double>? random = null)
{
    public const int EventBatchRecords = 2000;
    public static readonly TimeSpan EventBatchAge = TimeSpan.FromSeconds(5);
    private static readonly string[] Order = ["health", "events", "identities", "memberships", "resources", "permissions"];

    private readonly Dictionary<(Guid, string), (int Attempts, DateTimeOffset Next)> _backoff = [];
    private readonly Func<double> _random = random ?? Random.Shared.NextDouble;

    /// <summary>One pass over everything waiting. Returns the number of batches the server accepted.</summary>
    public async Task<int> PumpAsync(CancellationToken ct, bool flush = false)
    {
        var sent = 0;
        var streams = buffer.Streams().OrderBy(s => Array.IndexOf(Order, s.Stream)).ThenBy(s => s.Source).ToList();
        foreach (var (source, stream) in streams)
        {
            while (!ct.IsCancellationRequested)
            {
                var now = time.GetUtcNow();
                if (_backoff.TryGetValue((source, stream), out var wait) && wait.Next > now)
                {
                    break;
                }

                var isState = stream is not ("events" or "health");
                var batch = buffer.NextBatch(source, stream, isState ? 5000 : EventBatchRecords, EventBatchAge, now, force: flush || isState);
                if (batch is null)
                {
                    break;
                }

                var payload = BatchEncoder.Encode(batch, collectorVersion, now, batch.ScanRunId);
                if (payload.Length > BatchEncoder.MaxBytes && batch.Records.Count > 1)
                {
                    buffer.Split(batch);
                    continue;
                }

                var answer = await SendAsync(payload, ct);
                switch (answer)
                {
                    case BatchAnswer.Accepted:
                        _backoff.Remove((source, stream));
                        var position = buffer.Acknowledge(batch.BatchId);
                        await transport.PostCheckpointAsync(source, stream, batch.Sequence,
                            position is null ? new JsonObject() : (JsonNode.Parse(position) as JsonObject ?? new JsonObject { ["value"] = position }), ct);
                        sent++;
                        continue;
                    case BatchAnswer.NotAssigned:
                        buffer.DropSource(source);
                        break;
                    case BatchAnswer.TooLarge when batch.Records.Count > 1:
                        buffer.Split(batch);
                        continue;
                    default:
                        var attempts = wait.Attempts + 1;
                        var delay = Math.Min(5 * Math.Pow(2, attempts - 1), 300) * (0.8 + 0.4 * _random());
                        _backoff[(source, stream)] = (attempts, now + TimeSpan.FromSeconds(delay));
                        break;
                }

                break;
            }
        }

        return sent;
    }

    private async Task<BatchAnswer> SendAsync(byte[] payload, CancellationToken ct)
    {
        try
        {
            return await transport.SendBatchAsync(payload, ct);
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            return BatchAnswer.Retry;
        }
    }
}

using System.Text.Json.Nodes;
using Lepide.Collector.ActiveDirectory;
using Lepide.Collector.Buffer;
using Lepide.Collector.Readers;
using Microsoft.Extensions.Time.Testing;

namespace Lepide.Tests.Unit.Collector;

public sealed class ReaderTests : IDisposable
{
    private static readonly DateTimeOffset T0 = new(2026, 3, 1, 10, 0, 20, TimeSpan.Zero);
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"lepide-reader-{Guid.NewGuid():N}.db");
    private readonly StreamBuffer _buffer;
    private readonly FakeTimeProvider _time = new(T0);
    private readonly Guid _source = Guid.CreateVersion7();

    public ReaderTests() => _buffer = new StreamBuffer(_path);

    public void Dispose()
    {
        _buffer.Dispose();
        TempDatabase.Delete(_path);
    }

    // ---- Security log ----
    private sealed class FakeLog : ISecurityLogSource
    {
        public List<SecurityRecord> Records { get; } = [];

        public int Reads { get; private set; }

        public Task<long> LastRecordIdAsync(CancellationToken ct) => Task.FromResult(Records.Count == 0 ? 0 : Records.Max(r => r.RecordId));

        public Task<IReadOnlyList<SecurityRecord>> ReadAsync(long afterRecordId, int max, CancellationToken ct)
        {
            Reads++;
            return Task.FromResult<IReadOnlyList<SecurityRecord>>(Records.Where(r => r.RecordId > afterRecordId).OrderBy(r => r.RecordId).Take(max).ToList());
        }
    }

    private static SecurityRecord Failed(long id, DateTimeOffset at) => new(id, 4625, at, "dc1.corp.example.com", new Dictionary<string, string>
    {
        ["TargetUserSid"] = "S-1-0-0", ["TargetUserName"] = "ann", ["TargetDomainName"] = "CORP", ["Status"] = "0xc000006d", ["SubStatus"] = "0xc000006a",
        ["LogonType"] = "3", ["IpAddress"] = "192.0.2.9", ["WorkstationName"] = "PC03",
    });

    private SecurityLogReader Reader(FakeLog log) => new(_source, "dc1", log, new SecurityEventMapper("corp.example.com", new EventMappingOptions(true, true, true, true, false)), _buffer, _time);

    private static readonly DateTimeOffset Minute10 = new(2026, 3, 1, 10, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task The_first_start_ignores_what_is_already_in_the_log_and_begins_with_the_newest_minute()
    {
        var log = new FakeLog { Records = { Failed(1, Minute10.AddMinutes(-3)), Failed(2, Minute10.AddSeconds(5)) } };
        var reader = Reader(log);
        await reader.StepAsync(default);

        log.Records.Add(Failed(3, Minute10.AddSeconds(10)));
        _time.Advance(TimeSpan.FromSeconds(40));
        await reader.StepAsync(default);

        Assert.Empty(_buffer.Streams());
        _time.Advance(TimeSpan.FromSeconds(60));
        var processed = await reader.StepAsync(default);
        Assert.Equal(1, processed);
        Assert.Single(_buffer.Streams());
        var batch = _buffer.NextBatch(_source, "events", 2000, TimeSpan.Zero, _time.GetUtcNow())!;
        Assert.Single(batch.Records);
    }

    [Fact]
    public async Task A_minute_is_not_processed_until_five_seconds_after_it_ends()
    {
        var log = new FakeLog();
        var reader = Reader(log);
        await reader.StepAsync(default);
        log.Records.Add(Failed(1, Minute10.AddSeconds(30)));
        _time.SetUtcNow(Minute10.AddSeconds(64));
        Assert.Equal(0, await reader.StepAsync(default));
        _time.SetUtcNow(Minute10.AddSeconds(65));

        Assert.Equal(1, await reader.StepAsync(default));
        Assert.Equal("logon_failed", JsonNode.Parse(_buffer.NextBatch(_source, "events", 1, TimeSpan.Zero, _time.GetUtcNow())!.Records[0])!["operation"]!.GetValue<string>());
    }

    [Fact]
    public async Task A_record_five_seconds_past_the_minute_closes_it_before_the_clock_does()
    {
        var log = new FakeLog();
        var reader = Reader(log);
        await reader.StepAsync(default);
        log.Records.Add(Failed(1, Minute10.AddSeconds(30)));
        log.Records.Add(Failed(2, Minute10.AddSeconds(66)));
        _time.SetUtcNow(Minute10.AddSeconds(40));

        Assert.Equal(1, await reader.StepAsync(default));
    }

    [Fact]
    public async Task Reads_are_made_500_records_at_a_time()
    {
        var log = new FakeLog();
        var reader = Reader(log);
        await reader.StepAsync(default);
        for (var i = 1; i <= 1200; i++)
        {
            log.Records.Add(Failed(i, Minute10.AddSeconds(10)));
        }

        var before = log.Reads;
        await reader.StepAsync(default);

        Assert.Equal(4, log.Reads - before);
    }

    [Fact]
    public async Task A_jump_in_record_ids_is_reported_as_events_missed()
    {
        var log = new FakeLog { Records = { Failed(5, Minute10.AddSeconds(1)) } };
        var reader = Reader(log);
        await reader.StepAsync(default);
        log.Records.Add(Failed(9, Minute10.AddSeconds(10)));
        await reader.StepAsync(default);

        var health = JsonNode.Parse(_buffer.NextBatch(_source, "health", 1, TimeSpan.Zero, _time.GetUtcNow())!.Records[0])!;
        Assert.Equal("events_missed", health["kind"]!.GetValue<string>());
        Assert.Equal((6L, 8L), (health["gapFrom"]!.GetValue<long>(), health["gapTo"]!.GetValue<long>()));
    }

    [Fact]
    public async Task A_restart_continues_after_the_last_minute_processed_and_does_not_repeat_it()
    {
        var log = new FakeLog();
        var first = Reader(log);
        await first.StepAsync(default);
        log.Records.Add(Failed(1, Minute10.AddSeconds(30)));
        _time.SetUtcNow(Minute10.AddSeconds(70));
        await first.StepAsync(default);

        var second = Reader(log);
        Assert.Equal(0, await second.StepAsync(default));
        Assert.Single(_buffer.NextBatch(_source, "events", 1, TimeSpan.Zero, _time.GetUtcNow())!.Records);
    }

    // ---- DirSync ----
    private sealed class FakeDirectory : IDirSyncSource
    {
        public Queue<DirSyncPage> Pages { get; } = new();

        public List<string?> Cookies { get; } = [];

        public Exception? Fail { get; set; }

        public Task<DirSyncPage> ReadAsync(string? cookie, CancellationToken ct)
        {
            Cookies.Add(cookie);
            return Fail is { } e ? Task.FromException<DirSyncPage>(e) : Task.FromResult(Pages.Dequeue());
        }
    }

    private static readonly Guid Ann = Guid.Parse("11111111-0000-4000-8000-000000000001");

    private static DirectoryEntry User(string name, Guid guid) => new($"CN={name},OU=Staff,DC=corp,DC=example,DC=com", new Dictionary<string, IReadOnlyList<object>>(StringComparer.OrdinalIgnoreCase)
    {
        ["objectClass"] = new object[] { "top", "person", "user" }, ["objectGUID"] = new object[] { guid.ToByteArray() }, ["sAMAccountName"] = new object[] { name },
        ["userAccountControl"] = new object[] { "512" },
    });

    private DirectorySyncReader Sync(FakeDirectory directory) =>
        new(_source, directory, new DirectoryStateMapper("S-1-5-21-1-2-3", "corp.example.com", _ => null, null), _buffer, _time);

    private List<JsonObject> Health()
    {
        var all = new List<JsonObject>();
        while (_buffer.NextBatch(_source, "health", 1000, TimeSpan.Zero, _time.GetUtcNow(), true) is { } batch)
        {
            all.AddRange(batch.Records.Select(r => (JsonObject)JsonNode.Parse(r)!));
            _buffer.Acknowledge(batch.BatchId);
        }

        return all;
    }

    [Fact]
    public async Task The_first_run_is_a_baseline_scan_with_markers_a_scan_run_id_and_the_last_sequences()
    {
        var directory = new FakeDirectory();
        directory.Pages.Enqueue(new DirSyncPage([User("ann", Ann)], "c1", true));
        directory.Pages.Enqueue(new DirSyncPage([User("bob", Guid.CreateVersion7())], "c2", false));
        await Sync(directory).RunAsync("incremental", default);

        Assert.Equal([null, "c1"], directory.Cookies);
        var health = Health();
        Assert.Equal(["scan_started", "scan_progress", "scan_finished"], health.Select(h => h["kind"]!.GetValue<string>()));
        var finished = health[^1];
        Assert.Equal("completed", finished["outcome"]!.GetValue<string>());
        Assert.Equal(2, finished["lastSequences"]!["identities"]!.GetValue<long>());
        Assert.Equal(2, finished["counts"]!["identities"]!.GetValue<int>());
        var batch = _buffer.NextBatch(_source, "identities", 5000, TimeSpan.Zero, _time.GetUtcNow())!;
        Assert.Equal(Guid.Parse(finished["scanRunId"]!.GetValue<string>()), batch.ScanRunId);
        Assert.Equal("c2", _buffer.GetLocalPosition($"dirsync:{_source}"));
    }

    [Fact]
    public async Task Later_runs_read_from_the_stored_cookie_and_are_not_scans()
    {
        var directory = new FakeDirectory();
        directory.Pages.Enqueue(new DirSyncPage([User("ann", Ann)], "c1", false));
        var reader = Sync(directory);
        await reader.RunAsync("incremental", default);
        Health();

        directory.Pages.Enqueue(new DirSyncPage([User("ann", Ann)], "c2", false));
        await reader.RunAsync("incremental", default);

        Assert.Equal("c1", directory.Cookies[^1]);
        Assert.Empty(Health());
        Assert.Equal("c2", _buffer.GetLocalPosition($"dirsync:{_source}"));
    }

    [Fact]
    public async Task A_cookie_the_directory_rejects_starts_a_reconcile_scan_from_the_beginning()
    {
        var directory = new FakeDirectory();
        directory.Pages.Enqueue(new DirSyncPage([], "c1", false));
        var reader = Sync(directory);
        await reader.RunAsync("incremental", default);
        Health();

        directory.Pages.Enqueue(new DirSyncPage([], null, false, CookieRejected: true));
        directory.Pages.Enqueue(new DirSyncPage([User("ann", Ann)], "c9", false));
        await reader.RunAsync("incremental", default);

        Assert.Equal([null, "c1", null], directory.Cookies);
        var started = Health().First(h => h["kind"]!.GetValue<string>() == "scan_started");
        Assert.Equal("identities", started["scanKind"]!.GetValue<string>());
    }

    [Fact]
    public async Task Every_scan_marker_names_a_kind_the_server_knows()
    {
        var directory = new FakeDirectory();
        directory.Pages.Enqueue(new DirSyncPage([User("ann", Ann)], "c1", false));
        await Sync(directory).RunAsync("incremental", default);

        Assert.All(Health().Where(h => h["kind"]!.GetValue<string>().StartsWith("scan_", StringComparison.Ordinal)),
            h => Assert.Contains(h["scanKind"]!.GetValue<string>(), new[] { "identities", "permissions", "structure" }));
    }

    [Fact]
    public async Task A_scan_the_server_asked_for_uses_its_run_id_and_kind_and_reads_everything_again()
    {
        var directory = new FakeDirectory();
        directory.Pages.Enqueue(new DirSyncPage([], "c1", false));
        var reader = Sync(directory);
        await reader.RunAsync("incremental", default);
        Health();
        var run = Guid.CreateVersion7();
        directory.Pages.Enqueue(new DirSyncPage([User("ann", Ann)], "c2", false));

        await reader.RunAsync("full", default, run, "structure");

        Assert.Equal(2, directory.Cookies.Count);
        Assert.Null(directory.Cookies[1]);
        var markers = Health();
        Assert.All(markers, h => Assert.Equal((run.ToString(), "structure"), (h["scanRunId"]!.GetValue<string>(), h["scanKind"]!.GetValue<string>())));
        Assert.Equal("scan_finished", markers[^1]["kind"]!.GetValue<string>());
    }

    [Fact]
    public async Task A_scan_that_fails_says_so_and_stores_no_cookie()
    {
        var directory = new FakeDirectory { Fail = new InvalidOperationException("The directory is unavailable.") };

        await Assert.ThrowsAsync<InvalidOperationException>(() => Sync(directory).RunAsync("incremental", default));

        var finished = Health().Last();
        Assert.Equal("failed", finished["outcome"]!.GetValue<string>());
        Assert.Equal("The directory is unavailable.", finished["error"]!.GetValue<string>());
        Assert.Null(_buffer.GetLocalPosition($"dirsync:{_source}"));
    }
}

public sealed class WindowsSourceTests
{
    [Fact]
    public void The_log_query_asks_only_for_records_after_the_last_one_read() =>
        Assert.Equal("*[System[EventRecordID > 41]]", Lepide.Collector.Readers.EventLogSecuritySource.Query(41));

    [Fact]
    public void A_cookie_travels_as_base64_and_a_missing_cookie_means_a_baseline()
    {
        Assert.Null(Lepide.Collector.Readers.LdapDirSyncSource.DecodeCookie(null));
        Assert.Equal([1, 2, 3], Lepide.Collector.Readers.LdapDirSyncSource.DecodeCookie("AQID"));
    }
}

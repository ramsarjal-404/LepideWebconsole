using System.Text.Json.Nodes;
using Lepide.Collector.ActiveDirectory;
using Lepide.Collector.Buffer;
using Lepide.Collector.FileServer;
using Lepide.Collector.Readers;
using Microsoft.Extensions.Time.Testing;

namespace Lepide.Tests.Unit.Collector;

/// <summary>
/// core-collection.md §9.9.3 to §9.9.5 and §9.4: the collector's file-server runner. The file server and its Security log are fakes; the Windows
/// implementations behind the same interfaces are verified in the lab (A-14, TC-COLL-12).
/// </summary>
public sealed class FileServerRunnerTests : IDisposable
{
    private const string Host = "fs01.lab.lepide.test";
    private const string Ann = "S-1-5-21-1000-2000-3000-1105";
    private const string Everyone = "S-1-1-0";
    private const string Admins = "S-1-5-32-544";
    private static readonly DateTimeOffset M = new(2026, 12, 14, 10, 14, 0, TimeSpan.Zero);

    private readonly string _eventsPath = Path.Combine(Path.GetTempPath(), $"lepide-fs-events-{Guid.NewGuid():N}.db");
    private readonly string _statePath = Path.Combine(Path.GetTempPath(), $"lepide-fs-state-{Guid.NewGuid():N}.db");
    private readonly StreamBuffer _events;
    private readonly StreamBuffer _state;
    private readonly FakeTimeProvider _time = new(M.AddMinutes(-1).AddSeconds(30));
    private readonly Guid _source = Guid.CreateVersion7();
    private long _id = 100;

    public FileServerRunnerTests()
    {
        _events = new StreamBuffer(_eventsPath);
        _state = new StreamBuffer(_statePath);
    }

    public void Dispose()
    {
        _events.Dispose();
        _state.Dispose();
        TempDatabase.Delete(_eventsPath);
        TempDatabase.Delete(_statePath);
    }

    private List<JsonObject> Rows(StreamBuffer buffer, string stream)
    {
        var rows = new List<JsonObject>();
        while (buffer.NextBatch(_source, stream, 5000, TimeSpan.Zero, _time.GetUtcNow(), true) is { } batch)
        {
            rows.AddRange(batch.Records.Select(r => JsonNode.Parse(r)!.AsObject()));
            buffer.Acknowledge(batch.BatchId);
        }

        return rows;
    }

    // ---- Settings and the reader host ----
    private static JsonObject FileSource(Guid id, string mode = "local", bool credential = false, string state = "started", string filterPath = @"\\fs01\Finance\Temp") => new()
    {
        ["dataSourceId"] = id.ToString(), ["kind"] = "windows_file_server", ["state"] = state, ["credentialVersion"] = credential ? "v1" : null,
        ["connection"] = new JsonObject { ["host"] = Host, ["mode"] = mode, ["account"] = mode == "remote" ? "svc@lab.lepide.test" : null },
        ["credential"] = credential ? new JsonObject { ["alg"] = "x" } : null,
        ["options"] = new JsonObject
        {
            ["filters"] = new JsonObject
            {
                ["policyId"] = Guid.Empty.ToString(),
                ["rules"] = new JsonArray(new JsonObject { ["id"] = "r1", ["action"] = "exclude", ["paths"] = new JsonArray(filterPath) }),
            },
        },
    };

    [Fact]
    public void A_local_file_server_needs_no_credential_and_carries_its_host_and_compiled_filters()
    {
        var settings = FileServerSettings.From(FileSource(_source), _ => throw new InvalidOperationException("no credential is opened in local mode"))!;

        Assert.Equal((Host, "local", (string?)null), (settings.Host, settings.Mode, settings.Password));
        Assert.Equal("exclude", settings.Filters!["rules"]![0]!["action"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("remote", false, "started")]
    [InlineData("local", false, "stopped")]
    public void A_remote_file_server_without_a_credential_or_a_stopped_one_is_not_run(string mode, bool credential, string state) =>
        Assert.Null(FileServerSettings.From(FileSource(_source, mode, credential, state), _ => "pa55"));

    [Fact]
    public void A_remote_file_server_opens_its_credential_and_a_change_of_policy_changes_its_fingerprint()
    {
        var first = FileServerSettings.From(FileSource(_source, "remote", true), _ => "pa55")!;
        var second = FileServerSettings.From(FileSource(_source, "remote", true, filterPath: @"\\fs01\Finance\Other"), _ => "pa55")!;

        Assert.Equal(("svc@lab.lepide.test", "pa55"), (first.Account, first.Password));
        Assert.NotEqual(first.Fingerprint, second.Fingerprint);
    }

    [Fact]
    public async Task The_reader_host_runs_file_servers_with_their_own_runner_beside_Active_Directory_sources()
    {
        var started = new List<Guid>();
        var host = new ReaderHost((_, ct) => Task.Delay(Timeout.Infinite, ct), _ => "x", async (settings, ct) =>
        {
            lock (started)
            {
                started.Add(settings.Id);
            }

            await Task.Delay(Timeout.Infinite, ct);
        });

        host.Apply(new JsonObject { ["sources"] = new JsonArray(FileSource(_source)) });
        for (var i = 0; i < 200 && started.Count == 0; i++)
        {
            await Task.Delay(10);
        }

        Assert.Equal([_source], started);
        Assert.Equal([_source], host.Running);
        await host.StopAllAsync();
    }

    // ---- File activity reader ----
    private sealed class FakeLog : ISecurityLogSource, IFileLogLookBack
    {
        public List<SecurityRecord> Records { get; } = [];

        public List<string> LookBacks { get; } = [];

        public Task<long> LastRecordIdAsync(CancellationToken ct) => Task.FromResult(Records.Count == 0 ? 0 : Records.Max(r => r.RecordId));

        public Task<IReadOnlyList<SecurityRecord>> ReadAsync(long afterRecordId, int max, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<SecurityRecord>>(Records.Where(r => r.RecordId > afterRecordId).OrderBy(r => r.RecordId).Take(max).ToList());

        public Task<IReadOnlyList<SecurityRecord>> HandleHistoryAsync(IReadOnlyCollection<(string LogonId, string HandleId)> handles, long beforeRecordId, CancellationToken ct)
        {
            LookBacks.Add("handles");
            return Task.FromResult<IReadOnlyList<SecurityRecord>>(Records.Where(r => r.RecordId < beforeRecordId && r.EventId is 4663 or 4658 or 4660
                && handles.Contains((r.Field("SubjectLogonId"), r.Field("HandleId")))).ToList());
        }

        public Task<IReadOnlyList<SecurityRecord>> ShareLogonsAsync(IReadOnlyCollection<string> logonIds, DateTimeOffset from, DateTimeOffset to, CancellationToken ct)
        {
            LookBacks.Add("logons");
            return Task.FromResult<IReadOnlyList<SecurityRecord>>(Records.Where(r => r.EventId == 5140 && r.TimeCreated >= from && r.TimeCreated < to
                && logonIds.Contains(r.Field("SubjectLogonId"))).ToList());
        }

        public Task<IReadOnlyList<SecurityRecord>> NamingRecordsAsync(IReadOnlyCollection<string> paths, DateTimeOffset from, DateTimeOffset to, CancellationToken ct)
        {
            LookBacks.Add("paths");
            return Task.FromResult<IReadOnlyList<SecurityRecord>>(Records.Where(r => r.TimeCreated >= from && r.TimeCreated < to
                && paths.Contains(r.Field("ObjectName"), StringComparer.OrdinalIgnoreCase)).ToList());
        }
    }

    private SecurityRecord R(int eventId, DateTimeOffset at, Dictionary<string, string> fields, string logon = "0x3e7a21", string handle = "0x8f4")
    {
        var all = new Dictionary<string, string>(fields) { ["%Keywords"] = "0x8020000000000000", ["SubjectLogonId"] = logon, ["HandleId"] = handle };
        all.TryAdd("SubjectUserSid", Ann);
        all.TryAdd("SubjectUserName", "ann");
        all.TryAdd("ProcessId", "0x1a2c");
        all.TryAdd("ProcessName", @"C:\Windows\explorer.exe");
        all.TryAdd("ObjectType", "File");
        return new SecurityRecord(++_id, eventId, at, Host, all);
    }

    private static readonly ShareTable Shares = new("fs01", [new ShareInfo("Finance", @"D:\Shares\Finance", null, 0)]);

    private FileActivityReader Reader(FakeLog log, FileServerCounters counters, List<string>? rereads = null, JsonObject? filters = null) =>
        new(_source, Host, log, log, () => new FileActivityMapper(new FileActivityOptions("fs01", null), Shares, FileAuditFilter.From(filters), p => p.EndsWith("Budget", StringComparison.Ordinal)),
            _events, _time, counters, paths => rereads?.AddRange(paths));

    [Fact]
    public async Task A_rename_through_a_handle_opened_hours_ago_is_built_from_the_log_s_history_and_not_from_memory()
    {
        var log = new FakeLog();
        log.Records.Add(R(5140, M.AddHours(-3), new() { ["IpAddress"] = "192.0.2.41", ["ShareName"] = @"\\*\Finance" }));
        log.Records.Add(R(4663, M.AddHours(-2), new() { ["ObjectName"] = @"D:\Shares\Finance\plan.docx", ["AccessMask"] = "0x10000" }));
        var counters = new FileServerCounters();
        var reader = Reader(log, counters);
        await reader.StepAsync(CancellationToken.None);

        log.Records.Add(R(4663, M.AddSeconds(20), new() { ["ObjectName"] = @"D:\Shares\Finance\plan-2027.docx", ["AccessMask"] = "0x80" }));
        log.Records.Add(R(4658, M.AddSeconds(21), new()));
        log.Records.Add(R(4663, M.AddMinutes(1).AddSeconds(8), new() { ["ObjectName"] = @"D:\Shares\Finance\other.txt", ["AccessMask"] = "0x1" }, handle: "0x900"));
        _time.SetUtcNow(M.AddMinutes(1).AddSeconds(10));
        await reader.StepAsync(CancellationToken.None);

        var e = Assert.Single(Rows(_events, "events"));
        Assert.Equal("rename", e["operation"]!.GetValue<string>());
        Assert.Equal(@"\\fs01\Finance\plan.docx", e["what"]![0]!["old"]!.GetValue<string>());
        Assert.Equal(@"\\fs01\Finance\plan-2027.docx", e["what"]![0]!["new"]!.GetValue<string>());
        Assert.Equal("192.0.2.41", e["fromIp"]!.GetValue<string>());
        Assert.Contains("handles", log.LookBacks);
        Assert.Equal(3, counters.Snapshot(_time.GetUtcNow()).Read24h);
    }

    [Fact]
    public async Task A_minute_is_built_once_the_log_has_passed_it_and_a_restart_does_not_build_it_again()
    {
        var log = new FakeLog();
        var counters = new FileServerCounters();
        await Reader(log, counters).StepAsync(CancellationToken.None);

        log.Records.Add(R(4663, M.AddSeconds(5), new() { ["ObjectName"] = @"D:\Shares\Finance\may.xlsx", ["AccessMask"] = "0x1" }));
        _time.SetUtcNow(M.AddSeconds(50));
        var reader = Reader(log, counters);
        await reader.StepAsync(CancellationToken.None);
        Assert.Empty(Rows(_events, "events"));

        _time.SetUtcNow(M.AddMinutes(1).AddSeconds(6));
        await reader.StepAsync(CancellationToken.None);
        Assert.Single(Rows(_events, "events"));

        _time.SetUtcNow(M.AddMinutes(3));
        await Reader(log, counters).StepAsync(CancellationToken.None);
        Assert.Empty(Rows(_events, "events"));
    }

    [Fact]
    public async Task A_permission_change_asks_for_a_re_read_and_the_drops_are_counted()
    {
        var log = new FakeLog();
        var counters = new FileServerCounters();
        var rereads = new List<string>();
        var filters = new JsonObject { ["rules"] = new JsonArray(new JsonObject { ["id"] = "r1", ["action"] = "exclude", ["paths"] = new JsonArray(@"\\fs01\Finance\Temp") }) };
        var reader = Reader(log, counters, rereads, filters);
        await reader.StepAsync(CancellationToken.None);

        log.Records.Add(R(4670, M.AddSeconds(3), new() { ["ObjectName"] = @"D:\Shares\Finance\Budget", ["OldSd"] = "O:BAD:(A;;FA;;;BA)", ["NewSd"] = "O:BAD:(A;;FA;;;BA)(A;;FR;;;WD)" },
            handle: "0x10"));
        log.Records.Add(R(4663, M.AddSeconds(4), new() { ["ObjectName"] = @"C:\Windows\Temp\x.log", ["AccessMask"] = "0x2" }, handle: "0x11"));
        log.Records.Add(R(4663, M.AddSeconds(5), new() { ["ObjectName"] = @"D:\Shares\Finance\Temp\scratch.txt", ["AccessMask"] = "0x1" }, handle: "0x12"));
        _time.SetUtcNow(M.AddMinutes(1).AddSeconds(6));
        await reader.StepAsync(CancellationToken.None);

        Assert.Equal([@"D:\Shares\Finance\Budget"], rereads);
        Assert.Equal(["permission_change"], Rows(_events, "events").Select(e => e["category"]!.GetValue<string>()));
        var counts = counters.Snapshot(_time.GetUtcNow());
        Assert.Equal((3L, 1L, 1L), (counts.Read24h, counts.DroppedFixed24h, counts.DroppedByPolicy24h));
    }

    [Fact]
    public void The_counts_cover_the_last_24_hours_only()
    {
        var counters = new FileServerCounters();
        counters.Add(M, 10, 2, 1);
        counters.Add(M.AddHours(20), 5, 0, 0);

        Assert.Equal(15, counters.Snapshot(M.AddHours(23)).Read24h);
        var later = counters.Snapshot(M.AddHours(25));
        Assert.Equal((5L, 0L, 0L), (later.Read24h, later.DroppedFixed24h, later.DroppedByPolicy24h));
    }

    // ---- Structure and permission scan ----
    private sealed class FakeServer : IFileServerHost, IFolderTree
    {
        public string Host => "fs01";

        public Dictionary<string, (FolderInfo Info, SecurityInfo Security, string[] Children)> Folders { get; } = new(StringComparer.OrdinalIgnoreCase);

        public HashSet<string> Denied { get; } = new(StringComparer.OrdinalIgnoreCase);

        public IFolderTree Tree => this;

        public bool IsFolder(string localPath) => Folders.ContainsKey(localPath);

        public IReadOnlyList<ShareInfo> ListShares() => [new ShareInfo("Finance", @"D:\Shares\Finance", "Finance team", 0), new ShareInfo("ADMIN$", @"C:\Windows", null, 0x80000000)];

        public SecurityInfo? ReadShareSecurity(string share) => new(Admins, false, [new AclEntry(Everyone, true, 0x1200A9, 0, 0, false)]);

        public (IReadOnlyList<LocalUser> Users, IReadOnlyList<LocalGroup> Groups) ReadLocalAccounts() =>
            ([new LocalUser("S-1-5-21-9-9-9-500", "Administrator", null, true)], [new LocalGroup(Admins, "Administrators", null, ["S-1-5-21-9-9-9-500", Ann])]);

        public FolderInfo ReadFolder(string localPath) => Denied.Contains(localPath) ? throw new UnauthorizedAccessException() : Find(localPath).Info;

        private (FolderInfo Info, SecurityInfo Security, string[] Children) Find(string localPath) =>
            Folders.TryGetValue(localPath, out var folder) ? folder : throw new DirectoryNotFoundException(localPath);

        public IReadOnlyList<string> SubFolders(string localPath) => Folders[localPath].Children;

        public SecurityInfo ReadSecurity(string localPath) => Denied.Contains(localPath) ? throw new UnauthorizedAccessException() : Find(localPath).Security;
    }

    private static FakeServer Server()
    {
        var server = new FakeServer();
        var inherited = new SecurityInfo(Admins, false, [new AclEntry(Admins, true, 0x1F01FF, 3, 0, true)]);
        server.Folders[@"D:\Shares\Finance"] = (new FolderInfo("vol1:01", M, 10, 1, false), new SecurityInfo(Admins, false, [new AclEntry(Admins, true, 0x1F01FF, 3, 0, false)]),
            [@"D:\Shares\Finance\Budget", @"D:\Shares\Finance\Locked"]);
        server.Folders[@"D:\Shares\Finance\Budget"] = (new FolderInfo("vol1:02", M, 20, 2, false), inherited, []);
        server.Folders[@"D:\Shares\Finance\Locked"] = (new FolderInfo("vol1:03", M, 0, 0, false), inherited, []);
        return server;
    }

    [Fact]
    public void A_scan_sends_the_share_its_folders_their_permissions_the_share_s_own_permissions_and_the_local_accounts_between_markers()
    {
        var server = Server();
        server.Denied.Add(@"D:\Shares\Finance\Locked");
        var run = Guid.CreateVersion7();

        var scan = new FileServerScanner(_source, server, _state, _events, _time).Run(run, "structure");

        var resources = Rows(_state, "resources");
        Assert.Equal(["share:finance", "vol1:01", "vol1:02"], resources.Select(r => r["sourceKey"]!.GetValue<string>()));
        var permissions = Rows(_state, "permissions");
        Assert.Equal([("share:finance", "share"), ("vol1:01", "acl"), ("vol1:02", "acl")],
            permissions.Select(p => (p["resourceKey"]!.GetValue<string>(), p["source"]!.GetValue<string>())));
        Assert.True(permissions[0]["permissionRoot"]!.GetValue<bool>());
        Assert.Equal(["read", "execute"], permissions[0]["entries"]![0]!["rights"]!.AsArray().Select(r => r!.GetValue<string>()));
        Assert.Equal(["S-1-5-21-9-9-9-500", Admins], Rows(_state, "identities").Select(i => i["sourceKey"]!.GetValue<string>()));
        Assert.Single(Rows(_state, "memberships"));

        var health = Rows(_events, "health");
        Assert.Equal(["scan_started", "scan_finished"], health.Where(h => h["kind"]!.GetValue<string>().StartsWith("scan_", StringComparison.Ordinal)).Select(h => h["kind"]!.GetValue<string>()));
        var finished = health.Single(h => h["kind"]!.GetValue<string>() == "scan_finished");
        Assert.Equal(run.ToString(), finished["scanRunId"]!.GetValue<string>());
        Assert.Equal("completed", finished["outcome"]!.GetValue<string>());
        Assert.Equal([@"\\fs01\Finance\Locked"], finished["unreadable"]!.AsArray().Select(u => u!.GetValue<string>()));
        Assert.Equal(["Finance"], scan.Shares.Shares.Select(s => s.Name));
    }

    [Fact]
    public void A_re_read_sends_one_permissions_record_judged_against_the_parent()
    {
        var server = Server();
        var rereader = new PermissionRereader(_source, server, _state, _time) { Shares = new ShareTable("fs01", server.ListShares()) };
        server.Folders[@"D:\Shares\Finance\Budget"] = (server.Folders[@"D:\Shares\Finance\Budget"].Info,
            new SecurityInfo(Admins, false, [new AclEntry(Admins, true, 0x1F01FF, 3, 0, true), new AclEntry(Ann, true, 0x1301BF, 3, 0, false)]), []);

        rereader.Reread([@"D:\Shares\Finance\Budget", @"D:\Shares\Finance\Gone"]);

        var record = Assert.Single(Rows(_state, "permissions"));
        Assert.Equal("vol1:02", record["resourceKey"]!.GetValue<string>());
        Assert.True(record["permissionRoot"]!.GetValue<bool>());
        Assert.Equal(2, record["entries"]!.AsArray().Count);
    }
}

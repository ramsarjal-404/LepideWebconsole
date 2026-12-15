using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Lepide.Collector.ActiveDirectory;
using Lepide.Collector.Buffer;
using Lepide.Collector.FileServer;

namespace Lepide.Collector.Readers;

/// <summary>A started source the reader host runs: restarted when its fingerprint changes.</summary>
public interface IRunnableSource
{
    Guid Id { get; }

    string Fingerprint { get; }
}

/// <summary>
/// One started Windows file server as the configuration describes it (core-collection.md §9.3, §9.9.1). Local mode needs no account; remote mode
/// carries the source's account and its password, in memory only. <see cref="Filters"/> is the compiled policy (§9.10).
/// </summary>
public sealed record FileServerSettings(Guid Id, string Host, string Mode, string? Account, string? Password, JsonObject? Filters, string Fingerprint) : IRunnableSource
{
    public bool IsLocal => Mode == "local";

    /// <summary>Null for a source that is stopped, not a file server, or remote with no credential the collector could open.</summary>
    public static FileServerSettings? From(JsonObject source, Func<JsonObject, string> decrypt)
    {
        if (source["kind"]?.GetValue<string>() != FileServerConnector.SourceType || source["state"]?.GetValue<string>() != "started"
            || !Guid.TryParse(source["dataSourceId"]?.GetValue<string>(), out var id) || source["connection"] is not JsonObject connection
            || connection["host"]?.GetValue<string>() is not { Length: > 0 } host)
        {
            return null;
        }

        var mode = connection["mode"]?.GetValue<string>() == "remote" ? "remote" : "local";
        var account = connection["account"]?.GetValue<string>();
        string? password = null;
        if (mode == "remote")
        {
            if (account is not { Length: > 0 } || source["credential"] is not JsonObject envelope)
            {
                return null;
            }

            try
            {
                password = decrypt(envelope);
            }
            catch (CryptographicException)
            {
                return null;
            }
        }

        var filters = source["options"]?["filters"] as JsonObject;
        var fingerprint = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{source["credentialVersion"]}|{connection.ToJsonString()}|{filters?.ToJsonString()}")));
        return new FileServerSettings(id, host, mode, account, password, filters?.DeepClone().AsObject(), fingerprint);
    }
}

/// <summary>
/// The look-ups of §9.9.5 that reach outside the minute being built, answered from the Security log itself (never from memory): a handle's history for
/// rules 1 to 3, share logons for rule 5, and earlier records naming a path for rule 4.
/// </summary>
public interface IFileLogLookBack
{
    /// <summary>The 4663, 4658 and 4660 records of these handles before <paramref name="beforeRecordId"/>, as far back as the log holds them.</summary>
    Task<IReadOnlyList<SecurityRecord>> HandleHistoryAsync(IReadOnlyCollection<(string LogonId, string HandleId)> handles, long beforeRecordId, CancellationToken ct);

    /// <summary>The 5140 records of these logons with record time in [<paramref name="from"/>, <paramref name="to"/>).</summary>
    Task<IReadOnlyList<SecurityRecord>> ShareLogonsAsync(IReadOnlyCollection<string> logonIds, DateTimeOffset from, DateTimeOffset to, CancellationToken ct);

    /// <summary>The records naming one of these paths with record time in [<paramref name="from"/>, <paramref name="to"/>).</summary>
    Task<IReadOnlyList<SecurityRecord>> NamingRecordsAsync(IReadOnlyCollection<string> paths, DateTimeOffset from, DateTimeOffset to, CancellationToken ct);
}

/// <summary>Rolling 24-hour counts of §9.9.5, kept in hourly buckets and sent with every heartbeat (§9.3).</summary>
public sealed class FileServerCounters
{
    public sealed record Counts(long Read24h, long DroppedFixed24h, long DroppedByPolicy24h);

    private readonly object _gate = new();
    private readonly Dictionary<long, (long Read, long Fixed, long Policy)> _hours = [];

    public void Add(DateTimeOffset at, long read, long droppedFixed, long droppedByPolicy)
    {
        var hour = at.ToUnixTimeSeconds() / 3600;
        lock (_gate)
        {
            var (r, f, p) = _hours.GetValueOrDefault(hour);
            _hours[hour] = (r + read, f + droppedFixed, p + droppedByPolicy);
            foreach (var old in _hours.Keys.Where(h => h <= hour - 24).ToList())
            {
                _hours.Remove(old);
            }
        }
    }

    public Counts Snapshot(DateTimeOffset now)
    {
        var hour = now.ToUnixTimeSeconds() / 3600;
        lock (_gate)
        {
            var recent = _hours.Where(h => h.Key > hour - 24 && h.Key <= hour).Select(h => h.Value).ToList();
            return new Counts(recent.Sum(v => v.Read), recent.Sum(v => v.Fixed), recent.Sum(v => v.Policy));
        }
    }
}

/// <summary>
/// §9.9.5 reading and §9.4: reads the file server's Security log 2,000 records at a time until it is drained and builds each minute once the log has
/// passed it by 5 seconds. The minute is handed to the mapper with the previous minute, the read-ahead and what the look-backs find in the log. The
/// minute and the last record ID are kept with the rows they produced, so a restart continues where the stored data ends and builds nothing twice.
/// </summary>
public sealed class FileActivityReader(Guid source, string host, ISecurityLogSource log, IFileLogLookBack lookBack, Func<FileActivityMapper> mapper, StreamBuffer buffer,
    TimeProvider time, FileServerCounters counters, Action<IReadOnlyList<string>>? reread = null)
{
    public const int ReadSize = 2000;
    private static readonly TimeSpan ReadAhead = TimeSpan.FromSeconds(5);
    private readonly List<SecurityRecord> _pending = [];
    private readonly string _key = $"file:{source}";
    private long _lastRead;
    private DateTimeOffset _lastMinute;
    private bool _loaded;

    /// <summary>Reads what is new and builds every complete minute. Returns the number of records read, so the caller waits only when it is zero.</summary>
    public async Task<int> StepAsync(CancellationToken ct)
    {
        if (!_loaded)
        {
            await LoadAsync(ct);
        }

        var read = 0;
        while (await log.ReadAsync(_lastRead, ReadSize, ct) is { Count: > 0 } records)
        {
            if (_lastRead > 0 && records[0].RecordId > _lastRead + 1)
            {
                buffer.AppendRows(source, "health", [Missed(_lastRead + 1, records[0].RecordId - 1).ToJsonString()], "{}", time.GetUtcNow());
            }

            _pending.AddRange(records);
            _lastRead = records[^1].RecordId;
            read += records.Count;
            if (records.Count < ReadSize)
            {
                break;
            }
        }

        counters.Add(time.GetUtcNow(), read, 0, 0);
        var now = time.GetUtcNow();
        var newest = _pending.Count == 0 ? (DateTimeOffset?)null : _pending.Max(r => r.TimeCreated);
        for (var minute = _lastMinute.AddMinutes(1); minute <= Floor(now); minute = minute.AddMinutes(1))
        {
            var end = minute.AddMinutes(1) + ReadAhead;
            if (now < end && !(newest >= end))
            {
                break;
            }

            await BuildAsync(minute, end, now, ct);
        }

        return read;
    }

    private async Task BuildAsync(DateTimeOffset minute, DateTimeOffset end, DateTimeOffset now, CancellationToken ct)
    {
        var window = _pending.Where(r => r.TimeCreated >= minute.AddMinutes(-1) && r.TimeCreated < end).ToList();
        var inMinute = window.Where(r => Floor(r.TimeCreated) == minute).ToList();
        if (inMinute.Count > 0)
        {
            var known = window.Select(r => r.RecordId).ToHashSet();
            var found = new List<SecurityRecord>();
            var closes = inMinute.Where(r => r.EventId is 4658 or 4660).ToList();
            if (closes.Count > 0)
            {
                found.AddRange(await lookBack.HandleHistoryAsync(closes.Select(r => (r.Field("SubjectLogonId"), r.Field("HandleId"))).Distinct().ToList(),
                    closes.Min(r => r.RecordId), ct));
            }

            var logons = inMinute.Select(r => r.Field("SubjectLogonId")).Where(l => l.Length > 0).Distinct().ToList();
            if (logons.Count > 0)
            {
                found.AddRange(await lookBack.ShareLogonsAsync(logons, minute.AddHours(-10), minute.AddMinutes(-1), ct));
            }

            var written = inMinute.Where(r => r.EventId == 4663 && (Mask(r) & 0x6) != 0).Select(r => r.Field("ObjectName")).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (written.Count > 0)
            {
                found.AddRange(await lookBack.NamingRecordsAsync(written, minute.AddMinutes(-10), minute.AddMinutes(-1), ct));
            }

            window.AddRange(found.Where(r => known.Add(r.RecordId)));
        }

        var result = mapper().Map(window, minute);
        counters.Add(now, 0, result.DroppedFixed, result.DroppedByPolicy);
        if (result.PermissionRereads.Count > 0)
        {
            reread?.Invoke(result.PermissionRereads);
        }

        var recordId = LastReadUpTo(minute);
        var position = new JsonObject
        {
            ["logs"] = new JsonObject { [host] = new JsonObject { ["minute"] = minute.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture), ["lastRecordId"] = recordId } },
        }.ToJsonString();
        var local = Local(minute, recordId);
        var payloads = result.Events.Select(e => e.ToJsonString()).ToList();
        if (payloads.Count > 0)
        {
            buffer.AppendRows(source, "events", payloads, position, now, (_key, local));
        }
        else
        {
            buffer.SetLocalPosition(_key, local);
        }

        _lastMinute = minute;
        _pending.RemoveAll(r => r.TimeCreated < minute);
    }

    private long LastReadUpTo(DateTimeOffset minute) => _pending.Where(r => r.TimeCreated < minute.AddMinutes(1)).Select(r => r.RecordId).DefaultIfEmpty(0).Max();

    private static string Local(DateTimeOffset minute, long recordId) =>
        new JsonObject { ["minute"] = minute.ToString("O", CultureInfo.InvariantCulture), ["recordId"] = recordId }.ToJsonString();

    private async Task LoadAsync(CancellationToken ct)
    {
        if (buffer.GetLocalPosition(_key) is { } text && JsonNode.Parse(text) is JsonObject state)
        {
            _lastMinute = DateTimeOffset.Parse(state["minute"]!.GetValue<string>(), CultureInfo.InvariantCulture);
            _lastRead = state["recordId"]!.GetValue<long>();
        }
        else
        {
            // First start (§9.9.5): the minute after the one holding the newest record; older records are not collected. Kept at once, so a restart
            // before the first minute is built does not move the start.
            _lastRead = await log.LastRecordIdAsync(ct);
            _lastMinute = Floor(time.GetUtcNow()).AddMinutes(-1);
            buffer.SetLocalPosition(_key, Local(_lastMinute, _lastRead));
        }

        _loaded = true;
    }

    private static uint Mask(SecurityRecord r) =>
        uint.TryParse(r.Field("AccessMask").Replace("0x", "", StringComparison.OrdinalIgnoreCase), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var m) ? m : 0;

    private JsonObject Missed(long from, long to) => new()
    {
        ["kind"] = "events_missed", ["state"] = "notice", ["severity"] = "warning",
        ["detail"] = $"{host}: records {from} to {to} were no longer in the Security log.",
        ["observedAt"] = time.GetUtcNow().ToString("O"), ["gapFrom"] = from, ["gapTo"] = to,
    };

    private static DateTimeOffset Floor(DateTimeOffset value) => new(value.UtcTicks - value.UtcTicks % TimeSpan.TicksPerMinute, TimeSpan.Zero);
}

/// <summary>Everything a structure scan and a permission re-read need from one file server, local or through the source's account (§9.9.1).</summary>
public interface IFileServerHost
{
    /// <summary>The name used in UNC paths: the source's host as configured.</summary>
    string Host { get; }

    IReadOnlyList<ShareInfo> ListShares();

    /// <summary>The share's own permissions (<c>NetShareGetInfo</c> level 502), or null when it has none to read.</summary>
    SecurityInfo? ReadShareSecurity(string share);

    IFolderTree Tree { get; }

    /// <summary>Whether a local path is a folder now. A path that is gone or cannot be read counts as a file.</summary>
    bool IsFolder(string localPath);

    (IReadOnlyList<LocalUser> Users, IReadOnlyList<LocalGroup> Groups) ReadLocalAccounts();
}

public sealed record FileScanResult(ShareTable Shares, int Folders, int Roots, IReadOnlyList<string> Unreadable);

/// <summary>
/// §9.9.2 to §9.9.4 in one walk: the shares, every folder, one permissions record per folder, the shares' own permissions and the local users and
/// groups, sent as one scan run between <c>scan_started</c> and <c>scan_finished</c>.
/// </summary>
public sealed class FileServerScanner(Guid source, IFileServerHost server, StreamBuffer state, StreamBuffer health, TimeProvider time)
{
    public FileScanResult Run(Guid scanRunId, string kind)
    {
        Health(new JsonObject { ["kind"] = "scan_started", ["scanRunId"] = scanRunId.ToString(), ["scanKind"] = kind });
        try
        {
            var shares = new ShareTable(server.Host, server.ListShares());
            var scan = new StructureScanner(server.Tree, shares, time).Scan();
            var at = time.GetUtcNow();
            var permissions = new List<JsonObject>();
            foreach (var share in shares.Shares)
            {
                if (server.ReadShareSecurity(share.Name) is { } security)
                {
                    permissions.Add(PermissionRoots.Record(ShareTable.ShareKey(share), "share", security, true, at));
                }
            }

            permissions.AddRange(scan.Permissions);
            var (users, groups) = server.ReadLocalAccounts();
            var (identities, memberships) = LocalAccounts.Map(server.Host, users, groups, at);
            var counts = new JsonObject();
            var last = new JsonObject();
            foreach (var (stream, items) in new[] { ("resources", scan.Resources), ("permissions", permissions), ("identities", identities), ("memberships", memberships) })
            {
                counts[stream] = items.Count;
                if (items.Count > 0)
                {
                    last[stream] = state.AppendBatches(source, stream, items.Select(i => i.ToJsonString()).ToList(), "{}", time.GetUtcNow(), scanRunId: scanRunId)[^1];
                }
            }

            Health(new JsonObject
            {
                ["kind"] = "scan_finished", ["scanRunId"] = scanRunId.ToString(), ["scanKind"] = kind, ["outcome"] = "completed", ["complete"] = true,
                ["counts"] = counts, ["lastSequences"] = last,
                ["unreadable"] = new JsonArray(scan.Unreadable.Take(100).Select(u => (JsonNode)u).ToArray()), ["unreadableCount"] = scan.Unreadable.Count,
            });
            return new FileScanResult(shares, scan.Resources.Count - shares.Shares.Count, scan.Roots, scan.Unreadable);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            Health(new JsonObject
            {
                ["kind"] = "scan_finished", ["scanRunId"] = scanRunId.ToString(), ["scanKind"] = kind, ["outcome"] = "failed", ["complete"] = false, ["error"] = e.Message,
            });
            throw;
        }
    }

    private void Health(JsonObject record)
    {
        record["state"] = "notice";
        record["severity"] = "info";
        record["detail"] = (string?)record["kind"] ?? "";
        record["observedAt"] = time.GetUtcNow().ToString("O");
        health.AppendRows(source, "health", [record.ToJsonString()], "{}", time.GetUtcNow());
    }
}

/// <summary>
/// §9.9.3 step 8: a 4670 makes the collector read that object's security descriptor again, and its parent's for the root test, and send a
/// <c>permissions</c> record at once. An object that is gone or cannot be read is skipped; the next scan settles it.
/// </summary>
public sealed class PermissionRereader(Guid source, IFileServerHost server, StreamBuffer state, TimeProvider time)
{
    /// <summary>The share table of the last scan; a path under no share is not read.</summary>
    public ShareTable? Shares { get; set; }

    public void Reread(IReadOnlyList<string> localPaths)
    {
        var records = new List<string>();
        foreach (var path in localPaths.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (Shares?.ShareOf(path) is not { } share)
            {
                continue;
            }

            try
            {
                var info = server.Tree.ReadFolder(path);
                var security = server.Tree.ReadSecurity(path);
                var isShareRoot = path.TrimEnd('\\').Equals(share.LocalPath.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
                var parent = isShareRoot ? null : server.Tree.ReadSecurity(path[..path.TrimEnd('\\').LastIndexOf('\\')]);
                records.Add(PermissionRoots.Record(info.Key, "acl", security, PermissionRoots.IsRoot(security, parent, isShareRoot), time.GetUtcNow()).ToJsonString());
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
            }
        }

        if (records.Count > 0)
        {
            state.AppendBatches(source, "permissions", records, "{}", time.GetUtcNow());
        }
    }
}

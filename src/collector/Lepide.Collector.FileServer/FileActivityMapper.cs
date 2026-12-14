using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Lepide.Collector.ActiveDirectory;

namespace Lepide.Collector.FileServer;

/// <summary><paramref name="Host"/> is the file server's name as the source is configured, used in UNC paths; <paramref name="CollectorAccountSid"/> is dropped as an actor.</summary>
public sealed record FileActivityOptions(string Host, string? CollectorAccountSid);

/// <summary>The events of one minute, the local paths whose security descriptor must be read again (4670), and the counts of §9.9.5.</summary>
public sealed record FileActivityResult(List<JsonObject> Events, List<string> PermissionRereads, int DroppedFixed, int DroppedByPolicy);

/// <summary>
/// core-collection.md §9.9.5. A pure function of the log it is given: <c>Map(log, M)</c> builds the events of minute M from M's records, M's 5-second
/// read-ahead and the look-back the rules need (the delete record of a handle, the share logon, the 10 minutes before a create), all read from
/// <paramref name="log"/> and never from memory, so whoever builds an event builds the same one with the same key.
/// </summary>
public sealed partial class FileActivityMapper(FileActivityOptions options, ShareTable shares, FileAuditFilter filter, Func<string, bool> isFolder)
{
    private static readonly TimeSpan ReadAhead = TimeSpan.FromSeconds(5);
    private static readonly HashSet<string> ServiceSids = ["S-1-5-18", "S-1-5-19", "S-1-5-20"];

    private const uint ReadData = 0x1;
    private const uint WriteBits = 0x6;
    private const uint Delete = 0x10000;
    private const uint WriteDac = 0x40000;
    private const uint WriteOwner = 0x80000;

    private sealed record Built(long First, JsonObject Event, FileEventFacts Facts);

    private sealed record Rename(SecurityRecord Close, SecurityRecord DeleteRecord, List<SecurityRecord> Deletes, string OldPath, string? NewPath);

    public FileActivityResult Map(IReadOnlyList<SecurityRecord> log, DateTimeOffset minuteStart)
    {
        var minute = Floor(minuteStart);
        var end = minute.AddMinutes(1) + ReadAhead;
        var all = log.OrderBy(r => r.RecordId).ToList();
        var inMinute = all.Where(r => Floor(r.TimeCreated) == minute).ToList();
        var rereads = new List<string>();
        var built = new List<Built>();
        var droppedFixed = 0;

        // 1. A permission change under a share is read again first, whoever made it.
        foreach (var r in inMinute.Where(r => r.EventId == 4670 && r.Field("ObjectType") == "File" && shares.ToUnc(r.Field("ObjectName")) is not null))
        {
            rereads.Add(r.Field("ObjectName"));
        }

        // 2. Fixed drops.
        var kept = new List<SecurityRecord>();
        foreach (var r in inMinute.Where(r => r.EventId is 4663 or 4670 || (r.EventId == 4656 && IsFailure(r))))
        {
            if (DroppedFixed(r))
            {
                droppedFixed++;
            }
            else
            {
                kept.Add(r);
            }
        }

        // 3. Groups of 4663 records and, separately, of failed 4656 records, by (logon, handle, object, class).
        var groups = kept.Where(r => r.EventId is 4663 or 4656)
            .SelectMany(r => Classes(r).Select(c => (Record: r, Class: c)))
            .GroupBy(x => (x.Record.EventId, Logon: x.Record.Field("SubjectLogonId"), Handle: x.Record.Field("HandleId"), Name: x.Record.Field("ObjectName").ToUpperInvariant(), x.Class))
            .Select(g => (g.Key.EventId, g.Key.Class, Records: g.Select(x => x.Record).OrderBy(r => r.RecordId).ToList()))
            .ToList();

        var createdFolders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (eventId, @class, records) in groups)
        {
            var first = records[0];
            var path = first.Field("ObjectName");
            var folder = isFolder(path);
            if (eventId == 4656)
            {
                var (category, operation) = @class switch
                {
                    "read" => ("file_activity", "read"),
                    "write" => ("file_activity", "modify"),
                    "delete" => ("file_activity", "delete"),
                    "permission" => ("permission_change", "permission_change"),
                    _ => ("permission_change", "owner_change"),
                };
                built.Add(Build(first, records, category, operation, "failure", path, folder, [], new JsonObject(), Key(first, minute, path, @class), all));
                continue;
            }

            if (folder)
            {
                // A folder's own write records are evidence for the creates beneath it; a new folder is reported once, by rule 4.
                if (createdFolders.Add(path) && IsNew(first, path, all))
                {
                    built.Add(Build(first, records, "file_activity", "create", "success", path, true, [], new JsonObject(), Key(first, minute, path, @class), all));
                }

                continue;
            }

            switch (@class)
            {
                case "read":
                    built.Add(Build(first, records, "file_activity", "read", "success", path, false, [], new JsonObject(), Key(first, minute, path, @class), all));
                    break;
                case "write":
                    built.Add(Build(first, records, "file_activity", IsNew(first, path, all) ? "create" : "modify", "success", path, false, [], new JsonObject(),
                        Key(first, minute, path, @class), all));
                    break;

                // delete: through the handle's 4660 or 4658 (rule 1); permission and owner: through the handle's 4670.
            }
        }

        // Rules 1 and 2: a 4660 is a delete in its own minute.
        foreach (var r in inMinute.Where(r => r.EventId == 4660))
        {
            var deletes = DeleteRecords(r, all);
            if (ActorDropped(r) || (deletes.Count > 0 && DroppedFixed(deletes[^1])))
            {
                continue;
            }

            var path = deletes.Count > 0 ? deletes[^1].Field("ObjectName") : null;
            var extra = new JsonObject();
            if (path is null)
            {
                extra["incomplete"] = true;
            }

            built.Add(Build(r, [r, .. deletes], "file_activity", "delete", "success", path, path is not null && isFolder(path), [], extra,
                Key(r, minute, path ?? "", "delete"), all, processFrom: deletes.Count > 0 ? deletes[^1] : r));
        }

        // Rules 2 and 3: a 4658 on a handle that had delete access and no 4660 is a rename or a move.
        var renames = all.Where(r => r.EventId == 4658 && Floor(r.TimeCreated) >= minute && r.TimeCreated < end)
            .Select(r => RenameOf(r, all, end)).OfType<Rename>().ToList();
        foreach (var rename in renames.Where(x => Floor(x.Close.TimeCreated) == minute))
        {
            var close = rename.Close;
            if (ActorDropped(close) || DroppedFixed(rename.DeleteRecord))
            {
                continue;
            }

            var oldName = NameOf(rename.OldPath);
            var newName = rename.NewPath is null ? null : NameOf(rename.NewPath);
            var records = new List<SecurityRecord> { close };
            records.AddRange(rename.Deletes);
            var key = Key(close, minute, rename.DeleteRecord.Field("ObjectName"), "delete");
            if (newName is not null && filter.IsExcludedName(oldName) && !filter.IsExcludedName(newName))
            {
                // A save through a temporary file: the document is modified; the move aside of the same save is folded in.
                foreach (var aside in renames.Where(a => a.NewPath is not null && SameProcess(a.Close, close) && a.OldPath.Equals(rename.NewPath, StringComparison.OrdinalIgnoreCase)))
                {
                    records.Add(aside.Close);
                    records.AddRange(aside.Deletes);
                }

                built.Add(Build(close, records, "file_activity", "modify", "success", rename.NewPath, false, [], new JsonObject { ["savedFrom"] = oldName }, key, all,
                    processFrom: rename.DeleteRecord));
                continue;
            }

            if (newName is not null && !filter.IsExcludedName(oldName) && filter.IsExcludedName(newName)
                && renames.Any(s => s.NewPath is not null && SameProcess(s.Close, close) && s.NewPath.Equals(rename.OldPath, StringComparison.OrdinalIgnoreCase)
                                    && filter.IsExcludedName(NameOf(s.OldPath))))
            {
                continue;
            }

            var operation = rename.NewPath is null || Parent(rename.NewPath).Equals(Parent(rename.OldPath), StringComparison.OrdinalIgnoreCase) ? "rename" : "move";
            var extra = new JsonObject();
            if (rename.NewPath is null)
            {
                extra["incomplete"] = true;
            }

            var what = new JsonArray(new JsonObject { ["attribute"] = "path", ["old"] = shares.ToUnc(rename.OldPath), ["new"] = rename.NewPath is null ? null : shares.ToUnc(rename.NewPath) ?? rename.NewPath });
            built.Add(Build(close, records, "file_activity", operation, "success", rename.OldPath, isFolder(rename.OldPath), what, extra, key, all, processFrom: rename.DeleteRecord));
        }

        // 4670: one event per record.
        foreach (var r in kept.Where(r => r.EventId == 4670))
        {
            var path = r.Field("ObjectName");
            var old = r.Field("OldSd");
            var @new = r.Field("NewSd");
            var ownerOnly = Owner(old) is { } before && Owner(@new) is { } after && !before.Equals(after, StringComparison.OrdinalIgnoreCase)
                            && WithoutOwner(old) == WithoutOwner(@new);
            var what = new JsonArray(new JsonObject { ["attribute"] = "securityDescriptor", ["old"] = old, ["new"] = @new });
            built.Add(Build(r, [r], "permission_change", ownerOnly ? "owner_change" : "permission_change", "success", path, isFolder(path), what, new JsonObject(),
                Key(r, minute, path, "permission", r.RecordId.ToString(CultureInfo.InvariantCulture)), all));
        }

        // 4. The source's policy, on the finished event.
        var events = new List<JsonObject>();
        var droppedByPolicy = 0;
        foreach (var b in built.OrderBy(b => b.First))
        {
            if (filter.Keeps(b.Facts))
            {
                events.Add(b.Event);
            }
            else
            {
                droppedByPolicy++;
            }
        }

        return new FileActivityResult(events, rereads, droppedFixed, droppedByPolicy);
    }

    private static DateTimeOffset Floor(DateTimeOffset value) => new(value.UtcTicks - value.UtcTicks % TimeSpan.TicksPerMinute, TimeSpan.Zero);

    private static bool IsFailure(SecurityRecord r) =>
        ulong.TryParse(r.Field("%Keywords").Replace("0x", "", StringComparison.OrdinalIgnoreCase), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var k)
        && (k & 0x10000000000000UL) != 0;

    private static uint Mask(SecurityRecord r) =>
        uint.TryParse(r.Field("AccessMask").Replace("0x", "", StringComparison.OrdinalIgnoreCase), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var m) ? m : 0;

    private bool ActorDropped(SecurityRecord r)
    {
        var sid = r.Field("SubjectUserSid");
        return ServiceSids.Contains(sid) || (options.CollectorAccountSid is { } own && sid.Equals(own, StringComparison.OrdinalIgnoreCase));
    }

    private bool DroppedFixed(SecurityRecord r) =>
        r.Field("ObjectType") != "File" || shares.ToUnc(r.Field("ObjectName")) is null || ActorDropped(r)
        || (r.EventId == 4663 && Mask(r) == ReadData && isFolder(r.Field("ObjectName")));

    /// <summary>The access classes of a record, from its own mask and nothing else. Read data on a folder is a listing, not a read.</summary>
    private IEnumerable<string> Classes(SecurityRecord r)
    {
        var mask = Mask(r);
        if ((mask & ReadData) != 0 && !isFolder(r.Field("ObjectName")))
        {
            yield return "read";
        }

        if ((mask & WriteBits) != 0)
        {
            yield return "write";
        }

        if ((mask & Delete) != 0)
        {
            yield return "delete";
        }

        if ((mask & WriteDac) != 0)
        {
            yield return "permission";
        }

        if ((mask & WriteOwner) != 0)
        {
            yield return "owner";
        }
    }

    private static bool SameHandle(SecurityRecord a, SecurityRecord b) =>
        a.Field("SubjectLogonId") == b.Field("SubjectLogonId") && a.Field("HandleId") == b.Field("HandleId");

    private static bool SameProcess(SecurityRecord a, SecurityRecord b) =>
        a.Field("SubjectLogonId") == b.Field("SubjectLogonId") && a.Field("ProcessId") == b.Field("ProcessId");

    /// <summary>Rule 2: the handle's 4663 records with DELETE, looked up in the log before the 4660 or 4658 with no time cap.</summary>
    private static List<SecurityRecord> DeleteRecords(SecurityRecord close, List<SecurityRecord> all)
    {
        var found = all.Where(r => r.RecordId < close.RecordId && r.EventId == 4663 && SameHandle(r, close) && (Mask(r) & Delete) != 0).ToList();
        if (found.Count == 0)
        {
            return found;
        }

        // A reused handle value: only the records of the last opening, the run since the previous close of that handle.
        var previousClose = all.Where(r => r.RecordId < close.RecordId && r.EventId is 4658 or 4660 && SameHandle(r, close) && r.RecordId > 0)
            .Select(r => r.RecordId).Where(id => id < found[^1].RecordId).DefaultIfEmpty(0).Max();
        return found.Where(r => r.RecordId > previousClose).ToList();
    }

    /// <summary>Rules 2 and 3 for a 4658: null unless the handle had DELETE access and was not deleted through a 4660.</summary>
    private static Rename? RenameOf(SecurityRecord close, List<SecurityRecord> all, DateTimeOffset end)
    {
        var deletes = DeleteRecords(close, all);
        if (deletes.Count == 0)
        {
            return null;
        }

        var deleteRecord = deletes[^1];
        if (all.Any(r => r.EventId == 4660 && SameHandle(r, close) && r.RecordId > deleteRecord.RecordId && r.RecordId < close.RecordId))
        {
            return null;
        }

        var oldPath = deleteRecord.Field("ObjectName");
        var later = all.Where(r => r.RecordId > deleteRecord.RecordId && r.TimeCreated < end && r.Fields.ContainsKey("ObjectName")).ToList();
        var newPath = later.FirstOrDefault(r => SameHandle(r, deleteRecord) && !r.Field("ObjectName").Equals(oldPath, StringComparison.OrdinalIgnoreCase))?.Field("ObjectName")
            ?? later.FirstOrDefault(r => r.EventId is 4656 or 4663 && SameProcess(r, deleteRecord) && r.TimeCreated <= deleteRecord.TimeCreated.AddSeconds(2)
                                         && !r.Field("ObjectName").Equals(oldPath, StringComparison.OrdinalIgnoreCase))?.Field("ObjectName");
        return new Rename(close, deleteRecord, deletes, oldPath, newPath);
    }

    /// <summary>
    /// Rule 4: no earlier record names the path in the 10 minutes before the group's first record, and a 4663 with AddFile or AddSubdirectory on its
    /// parent by the same logon and process precedes it within 2 seconds.
    /// </summary>
    private static bool IsNew(SecurityRecord first, string path, List<SecurityRecord> all)
    {
        var parent = Parent(path);
        var earlier = all.Where(r => r.RecordId < first.RecordId).ToList();
        if (earlier.Any(r => r.TimeCreated >= first.TimeCreated.AddMinutes(-10) && r.Field("ObjectName").Equals(path, StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        return earlier.Any(r => r.EventId == 4663 && r.TimeCreated >= first.TimeCreated.AddSeconds(-2) && SameProcess(r, first)
                                && r.Field("ObjectName").Equals(parent, StringComparison.OrdinalIgnoreCase) && (Mask(r) & WriteBits) != 0);
    }

    /// <summary>Rule 5: the IP of the 5140 of the same logon, up to 10 hours back.</summary>
    private static string? FromIp(SecurityRecord first, List<SecurityRecord> all) =>
        all.LastOrDefault(r => r.EventId == 5140 && r.RecordId < first.RecordId && r.TimeCreated >= first.TimeCreated.AddHours(-10)
                               && r.Field("SubjectLogonId") == first.Field("SubjectLogonId"))?.Field("IpAddress") is { Length: > 0 } ip && ip != "-" ? ip : null;

    private static string Parent(string path) => path.LastIndexOf('\\') is var i and > 0 ? path[..i] : path;

    private static string NameOf(string path) => path[(path.LastIndexOf('\\') + 1)..];

    [GeneratedRegex(@"^O:(?<owner>.*?)(?=G:|D:|S:|$)")]
    private static partial Regex OwnerPart();

    private static string? Owner(string sddl) => OwnerPart().Match(sddl) is { Success: true } m ? m.Groups["owner"].Value : null;

    private static string WithoutOwner(string sddl) => OwnerPart().Replace(sddl, "");

    private static string Hash(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value))).ToLowerInvariant();

    /// <summary>§9.7.4 parts: host FQDN, the minute, logon, handle, the SHA-256 of the object name, the access class (and a 4670's record ID).</summary>
    private static string Key(SecurityRecord r, DateTimeOffset minute, string objectName, string @class, string? extra = null)
    {
        var parts = new List<string>
        {
            r.Computer.ToLowerInvariant(), minute.ToString("yyyy-MM-dd'T'HH:mm'Z'", CultureInfo.InvariantCulture), r.Field("SubjectLogonId"), r.Field("HandleId"), Hash(objectName), @class,
        };
        if (extra is not null)
        {
            parts.Add(extra);
        }

        return Hash(string.Join('|', parts))[..40];
    }

    private Built Build(SecurityRecord first, List<SecurityRecord> records, string category, string operation, string outcome, string? localPath, bool folder,
        JsonArray what, JsonObject extra, string dedupeKey, List<SecurityRecord> all, SecurityRecord? processFrom = null)
    {
        var unc = localPath is null ? null : shares.ToUnc(localPath);
        var processPath = (processFrom ?? first).Field("ProcessName");
        var process = processPath.Length == 0 ? null : NameOf(processPath);
        extra["process"] = process;
        extra["raw"] = new JsonObject
        {
            ["eventIds"] = new JsonArray(records.Select(r => (JsonNode)r.EventId).ToArray()),
            ["accessMask"] = first.Field("AccessMask") is { Length: > 0 } mask ? mask : null,
        };
        var json = new JsonObject
        {
            ["sourceEventId"] = first.RecordId.ToString(CultureInfo.InvariantCulture),
            ["occurredAt"] = first.TimeCreated.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture),
            ["category"] = category,
            ["operation"] = operation,
            ["outcome"] = outcome,
            ["actor"] = new JsonObject { ["sid"] = first.Field("SubjectUserSid") is { Length: > 0 } sid ? sid : null, ["name"] = first.Field("SubjectUserName") },
            ["target"] = new JsonObject { ["kind"] = folder ? "folder" : "file", ["path"] = unc, ["name"] = localPath is null ? null : NameOf(localPath) },
            ["what"] = what,
            ["whereHost"] = first.Computer,
            ["fromHost"] = null,
            ["fromIp"] = FromIp(first, all),
            ["dedupeKey"] = dedupeKey,
            ["sourceRecords"] = new JsonArray(records.Select(r => (JsonNode)r.RecordId.ToString(CultureInfo.InvariantCulture)).ToArray()),
            ["extra"] = extra,
        };
        return new Built(records.Min(r => r.RecordId), json,
            new FileEventFacts(unc, folder, operation, first.Field("SubjectUserSid") is { Length: > 0 } actor ? actor : null, process));
    }
}

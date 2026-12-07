using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Lepide.Collector.ActiveDirectory;

/// <summary>One record of a domain controller's Security log: its ID, event ID, time, computer and the named fields of its <c>EventData</c>.</summary>
public sealed record SecurityRecord(long RecordId, int EventId, DateTimeOffset TimeCreated, string Computer, IReadOnlyDictionary<string, string> Fields)
{
    public string Field(string name) => Fields.TryGetValue(name, out var value) ? value : "";
}

/// <summary>The audit options of the source that decide what is collected (§9.8.4), and <c>core.collection.logon.include_computer_accounts</c>.</summary>
public sealed record EventMappingOptions(bool DirectoryChanges, bool GroupPolicyChanges, bool FailedLogons, bool LogonsAndLogoffs, bool IncludeComputerAccounts);

public sealed record MappedEvents(List<JsonObject> Events, int DroppedFixed);

/// <summary>
/// core-collection.md §9.8.4. A pure function of the records it is given: the same records give the same events, keys and times however they were
/// read (§9.4). <paramref name="window"/> must hold the whole previous minute, the minute itself and its 5-second read-ahead, so a group that began
/// in the previous minute is recognised and left to it.
/// </summary>
public sealed class SecurityEventMapper(string domainDns, EventMappingOptions options, IReadOnlyDictionary<string, (string? Ip, string? Host)>? logons = null)
{
    private static readonly HashSet<string> NeverReported = new(StringComparer.OrdinalIgnoreCase)
    {
        "cRLDistributionPoint", "crossRef", "crossRefContainer", "dnsNode", "infrastructureUpdate", "linkTrackOMTEntry", "linkTrackVolEntry", "mSMQConfiguration",
        "nTFRSMember", "printQueue", "rIDManager", "secret", "serviceConnectionPoint",
    };

    private static readonly HashSet<string> InteractiveTypes = ["2", "10", "11"];

    public MappedEvents Map(IReadOnlyList<SecurityRecord> window, DateTimeOffset minuteStart)
    {
        var minute = Floor(minuteStart);
        var ordered = window.OrderBy(r => r.RecordId).ToList();
        var events = new List<(long First, JsonObject Event)>();
        var dropped = 0;

        foreach (var group in ordered.Where(r => r.EventId == 5136).GroupBy(GroupKey))
        {
            var first = group.First();
            if (Floor(first.TimeCreated) != minute)
            {
                continue;
            }

            if (NeverReported.Contains(first.Field("ObjectClass")))
            {
                dropped++;
                continue;
            }

            if (ModifyEvent(group.ToList()) is { } modify)
            {
                events.Add((first.RecordId, modify));
            }
        }

        foreach (var record in ordered.Where(r => r.EventId != 5136 && Floor(r.TimeCreated) == minute))
        {
            if (record.EventId is >= 5137 and <= 5141 && NeverReported.Contains(record.Field("ObjectClass")))
            {
                dropped++;
                continue;
            }

            if (SingleEvent(record) is { } e)
            {
                events.Add((record.RecordId, e));
            }
        }

        return new MappedEvents(events.OrderBy(e => e.First).Select(e => e.Event).ToList(), dropped);
    }

    private static DateTimeOffset Floor(DateTimeOffset value) => new(value.UtcTicks - value.UtcTicks % TimeSpan.TicksPerMinute, TimeSpan.Zero);

    // ----- 5136 -----

    private static string GroupKey(SecurityRecord r)
    {
        var attribute = r.Field("AttributeLDAPDisplayName");
        var member = attribute.Equals("member", StringComparison.OrdinalIgnoreCase) ? r.Field("AttributeValue") : "";
        return string.Join('|', r.Field("OpCorrelationID"), Guid(r.Field("ObjectGUID")), attribute.ToLowerInvariant(), member);
    }

    private JsonObject? ModifyEvent(List<SecurityRecord> group)
    {
        var first = group[0];
        var objectClass = first.Field("ObjectClass");
        var isPolicyObject = objectClass.Equals("groupPolicyContainer", StringComparison.OrdinalIgnoreCase);
        if (isPolicyObject ? !options.GroupPolicyChanges : !options.DirectoryChanges)
        {
            return null;
        }

        var attribute = first.Field("AttributeLDAPDisplayName");
        var oldValue = group.FirstOrDefault(r => r.Field("OperationType") == "%%14675")?.Field("AttributeValue");
        var newValue = group.FirstOrDefault(r => r.Field("OperationType") == "%%14674")?.Field("AttributeValue");
        var isMember = attribute.Equals("member", StringComparison.OrdinalIgnoreCase);
        var operation = "modify";
        if (isMember)
        {
            operation = newValue is not null ? "add_member" : "remove_member";
        }
        else if (attribute.Equals("userAccountControl", StringComparison.OrdinalIgnoreCase)
                 && int.TryParse(oldValue, CultureInfo.InvariantCulture, out var before) && int.TryParse(newValue, CultureInfo.InvariantCulture, out var after) && (before & 2) != (after & 2))
        {
            operation = (after & 2) != 0 ? "disable" : "enable";
        }

        var category = isPolicyObject || attribute.Equals("gPLink", StringComparison.OrdinalIgnoreCase) || attribute.Equals("gPOptions", StringComparison.OrdinalIgnoreCase)
            ? "policy_change" : "directory_change";
        var dn = first.Field("ObjectDN");
        var extra = new JsonObject { ["objectGuid"] = Guid(first.Field("ObjectGUID")) };
        if (isMember)
        {
            extra["member"] = CanonicalName.FromDistinguishedName(newValue ?? oldValue ?? "");
        }

        var parts = new List<string> { first.Computer, first.Field("OpCorrelationID"), Guid(first.Field("ObjectGUID")), attribute };
        if (isMember)
        {
            parts.Add(newValue ?? oldValue ?? "");
        }

        var what = new JsonArray(new JsonObject { ["attribute"] = attribute, ["old"] = oldValue, ["new"] = newValue });
        return Build(first, group, category, operation, "success", Actor(first), Target(objectClass, first, dn, null), what, null, null, extra, Hash(parts));
    }

    // ----- everything that is one record -----

    private JsonObject? SingleEvent(SecurityRecord r)
    {
        switch (r.EventId)
        {
            case 5137 or 5141:
            {
                var isPolicy = r.Field("ObjectClass").Equals("groupPolicyContainer", StringComparison.OrdinalIgnoreCase);
                if (isPolicy ? !options.GroupPolicyChanges : !options.DirectoryChanges)
                {
                    return null;
                }

                var (kind, @class) = ClassOf(r.Field("ObjectClass"));
                return Build(r, [r], isPolicy ? "policy_change" : "directory_change", r.EventId == 5137 ? "create" : "delete", "success", Actor(r),
                    Target(r.Field("ObjectClass"), r, r.Field("ObjectDN"), null), [], null, null, new JsonObject { ["objectGuid"] = Guid(r.Field("ObjectGUID")) },
                    Hash([r.Computer, r.EventId.ToString(CultureInfo.InvariantCulture), r.Field("OpCorrelationID"), Guid(r.Field("ObjectGUID"))]));
            }

            case 5138 or 5139:
                return MovedEvent(r);
            case 4723 or 4724:
                return options.DirectoryChanges ? AccountEvent(r, "directory_change", r.EventId == 4723 ? "password_change" : "password_reset", actorIsSubject: true) : null;
            case 4767:
                return options.FailedLogons ? AccountEvent(r, "logon", "unlock", actorIsSubject: true) : null;
            case 4740:
                return options.FailedLogons ? Lockout(r) : null;
            case 4768 or 4771 or 4776:
                return Authentication(r);
            case 4624 or 4625:
                return LogonAtController(r);
            case 4634 or 4647:
                return Logoff(r);
            default:
                return null;
        }
    }

    private JsonObject? MovedEvent(SecurityRecord r)
    {
        if (!options.DirectoryChanges)
        {
            return null;
        }

        var (oldDn, newDn) = (r.Field("OldObjectDN"), r.Field("NewObjectDN"));
        var what = new JsonArray(new JsonObject { ["attribute"] = "distinguishedName", ["old"] = oldDn, ["new"] = newDn });
        var extra = new JsonObject { ["objectGuid"] = Guid(r.Field("ObjectGUID")) };
        var operation = "undelete";
        if (r.EventId == 5139)
        {
            var (oldParts, newParts) = (CanonicalName.Split(oldDn), CanonicalName.Split(newDn));
            var sameParent = oldParts.Skip(1).SequenceEqual(newParts.Skip(1), StringComparer.OrdinalIgnoreCase);
            operation = sameParent ? "rename" : "move";
            extra["oldPath"] = CanonicalName.FromDistinguishedName(oldDn);
            if (sameParent)
            {
                what.Add(new JsonObject { ["attribute"] = "name", ["old"] = FirstValue(oldDn), ["new"] = FirstValue(newDn) });
            }
        }

        return Build(r, [r], "directory_change", operation, "success", Actor(r), Target(r.Field("ObjectClass"), r, newDn, newDn), what, null, null, extra,
            Hash([r.Computer, r.EventId.ToString(CultureInfo.InvariantCulture), r.Field("OpCorrelationID"), Guid(r.Field("ObjectGUID"))]));
    }

    private JsonObject AccountEvent(SecurityRecord r, string category, string operation, bool actorIsSubject)
    {
        var (ip, host) = logons is not null && logons.TryGetValue(r.Field("SubjectLogonId"), out var from) ? from : (null, null);
        return Build(r, [r], category, operation, "success", actorIsSubject ? Actor(r) : Person(r.Field("TargetSid"), r.Field("TargetUserName")),
            Identity(r.Field("TargetSid"), r.Field("TargetUserName"), $"{r.Field("TargetDomainName")}\\{r.Field("TargetUserName")}"), [], host, ip, [], Hash([r.Computer, r.RecordId.ToString(CultureInfo.InvariantCulture)]));
    }

    private JsonObject Lockout(SecurityRecord r) => Build(r, [r], "logon", "lockout", "success", Person(r.Field("TargetSid"), r.Field("TargetUserName")),
        Identity(r.Field("TargetSid"), r.Field("TargetUserName"), $"{r.Field("TargetDomainName")}\\{r.Field("TargetUserName")}"), [], r.Field("TargetDomainName"), null, [],
        Hash([domainDns, r.Computer, r.RecordId.ToString(CultureInfo.InvariantCulture)]));

    private JsonObject? Authentication(SecurityRecord r)
    {
        var success = r.EventId != 4771 && r.Field("Status") == "0x0";
        if (success ? !options.LogonsAndLogoffs : !options.FailedLogons)
        {
            return null;
        }

        var name = r.Field("TargetUserName");
        if (DroppedComputerAccount(name))
        {
            return null;
        }

        var sid = r.EventId == 4776 ? "" : r.Field("TargetSid");
        var ip = r.Field("IpAddress");
        var extra = new JsonObject { ["status"] = r.Field("Status") };
        return Build(r, [r], "logon", success ? "logon" : "logon_failed", success ? "success" : "failure", Person(sid, name),
            Identity(sid, name, r.EventId == 4776 ? name : $"{r.Field("TargetDomainName")}\\{name}".TrimStart('\\')), [],
            r.EventId == 4776 ? r.Field("Workstation") : null, r.EventId == 4776 ? null : StripMapped(ip), extra, Hash([r.Computer, r.RecordId.ToString(CultureInfo.InvariantCulture)]));
    }

    private JsonObject? LogonAtController(SecurityRecord r)
    {
        var failed = r.EventId == 4625;
        var type = r.Field("LogonType");
        if (failed ? !options.FailedLogons : !options.LogonsAndLogoffs || !InteractiveTypes.Contains(type))
        {
            return null;
        }

        var name = r.Field("TargetUserName");
        if (DroppedComputerAccount(name))
        {
            return null;
        }

        var sid = r.Field("TargetUserSid");
        if (sid == "S-1-0-0")
        {
            sid = "";
        }

        var extra = new JsonObject();
        if (failed)
        {
            extra["status"] = r.Field("Status");
            extra["subStatus"] = r.Field("SubStatus");
        }

        extra["logonType"] = type;
        return Build(r, [r], "logon", failed ? "logon_failed" : "logon", failed ? "failure" : "success", Person(sid, name),
            Identity(sid, name, $"{r.Field("TargetDomainName")}\\{name}"), [], NullIfEmpty(r.Field("WorkstationName")), NullIfEmpty(StripMapped(r.Field("IpAddress"))), extra,
            Hash([r.Computer, r.RecordId.ToString(CultureInfo.InvariantCulture)]));
    }

    private JsonObject? Logoff(SecurityRecord r)
    {
        var type = r.Field("LogonType");
        if (!options.LogonsAndLogoffs || (r.EventId == 4634 && !InteractiveTypes.Contains(type)))
        {
            return null;
        }

        var name = r.Field("TargetUserName");
        if (DroppedComputerAccount(name))
        {
            return null;
        }

        var extra = new JsonObject();
        if (r.EventId == 4634)
        {
            extra["logonType"] = type;
        }

        return Build(r, [r], "logon", "logoff", "success", Person(r.Field("TargetUserSid"), name),
            Identity(r.Field("TargetUserSid"), name, $"{r.Field("TargetDomainName")}\\{name}"), [], null, null, extra, Hash([r.Computer, r.RecordId.ToString(CultureInfo.InvariantCulture)]));
    }

    /// <summary>§9.8.4 rule 5: only the authenticating account is looked at, never a record's Subject.</summary>
    private bool DroppedComputerAccount(string account) => !options.IncludeComputerAccounts && account.EndsWith('$');

    // ----- building -----

    private static JsonObject Build(SecurityRecord first, IReadOnlyList<SecurityRecord> records, string category, string operation, string outcome, JsonObject actor, JsonObject target,
        JsonArray what, string? fromHost, string? fromIp, JsonObject extra, string dedupeKey)
    {
        extra["raw"] = Raw(first);
        return new JsonObject
        {
            ["sourceEventId"] = first.RecordId.ToString(CultureInfo.InvariantCulture),
            ["occurredAt"] = first.TimeCreated.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture),
            ["category"] = category,
            ["operation"] = operation,
            ["outcome"] = outcome,
            ["actor"] = actor,
            ["target"] = target,
            ["what"] = what,
            ["whereHost"] = first.Computer,
            ["fromHost"] = NullIfEmpty(fromHost),
            ["fromIp"] = NullIfEmpty(fromIp),
            ["dedupeKey"] = dedupeKey,
            ["sourceRecords"] = new JsonArray(records.Select(r => (JsonNode)r.RecordId.ToString(CultureInfo.InvariantCulture)).ToArray()),
            ["extra"] = extra,
        };
    }

    private static JsonObject Actor(SecurityRecord r) => Person(r.Field("SubjectUserSid"), r.Field("SubjectUserName"));

    private static JsonObject Person(string sid, string name) => new() { ["sid"] = NullIfEmpty(sid), ["name"] = name };

    private static JsonObject Identity(string sid, string name, string path) => new()
    {
        ["kind"] = "identity", ["class"] = "user", ["sid"] = NullIfEmpty(sid), ["name"] = name, ["path"] = path,
    };

    private static JsonObject Target(string objectClass, SecurityRecord r, string dn, string? pathDn)
    {
        var (kind, @class) = ClassOf(objectClass);
        return new JsonObject
        {
            ["kind"] = kind, ["class"] = @class, ["sourceKey"] = Guid(r.Field("ObjectGUID")), ["name"] = FirstValue(dn),
            ["path"] = CanonicalName.FromDistinguishedName(pathDn ?? dn),
        };
    }

    private static (string Kind, string Class) ClassOf(string objectClass) => objectClass.ToLowerInvariant() switch
    {
        "user" or "inetorgperson" or "msds-groupmanagedserviceaccount" or "msds-managedserviceaccount" => ("identity", "user"),
        "group" => ("identity", "group"),
        "computer" => ("identity", "computer"),
        "contact" => ("identity", "contact"),
        "organizationalunit" => ("ou", "organizational_unit"),
        "container" or "builtindomain" => ("ou", "container"),
        "domaindns" => ("domain", "domain"),
        "grouppolicycontainer" => ("gpo", "group_policy"),
        _ => ("other", "other"),
    };

    /// <summary>The record's own named fields, cut to 4 KB (§9.8.4).</summary>
    private static JsonObject Raw(SecurityRecord r)
    {
        var raw = new JsonObject();
        var size = 2;
        foreach (var (name, value) in r.Fields)
        {
            var cost = name.Length + value.Length + 6;
            if (size + cost > 4096)
            {
                continue;
            }

            raw[name] = value;
            size += cost;
        }

        return raw;
    }

    /// <summary>The lower-case hexadecimal SHA-256 of the parts joined with <c>|</c>, cut to 40 characters (§9.7.4).</summary>
    private static string Hash(IEnumerable<string> parts) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('|', parts)))).ToLowerInvariant()[..40];

    private static string Guid(string value) => value.Trim('{', '}').ToLowerInvariant();

    private static string FirstValue(string dn) => CanonicalName.Unescape(CanonicalName.Split(dn)[0].Split('=', 2)[^1]);

    private static string StripMapped(string ip) => ip.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase) ? ip[7..] : ip;

    private static string? NullIfEmpty(string? value) => string.IsNullOrEmpty(value) ? null : value;
}

using System.Globalization;
using System.Security.Principal;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Lepide.Collector.ActiveDirectory;

/// <summary>One DirSync entry: its DN and its attributes (a value is a string or a byte array), as the search returned them.</summary>
public sealed record DirectoryEntry(string Dn, IReadOnlyDictionary<string, IReadOnlyList<object>> Attributes);

/// <summary>The records of the three state streams (§9.7.1) that one DirSync page produced.</summary>
public sealed record StateRecords(List<JsonObject> Identities, List<JsonObject> Memberships, List<JsonObject> Resources);

/// <summary>
/// core-collection.md §9.8.2 and §9.8.3: DirSync entries become identity, membership and resource records. The mapper is a pure function of the
/// entries, so a recorded page gives the same records every time.
/// </summary>
public sealed partial class DirectoryStateMapper(string domainSid, string domainDns, Func<string, string?> groupGuidBySid, string? domainRootKey)
{
    private static readonly string[] ContainerNames = ["Users", "Computers", "Builtin", "Managed Service Accounts", "ForeignSecurityPrincipals"];
    private static readonly HashSet<string> Known = new(StringComparer.OrdinalIgnoreCase)
    {
        "user", "group", "computer", "organizationalUnit", "groupPolicyContainer", "domainDNS", "builtinDomain", "container", "foreignSecurityPrincipal",
        "msDS-GroupManagedServiceAccount", "msDS-ManagedServiceAccount",
    };

    private readonly string _domainDn = string.Join(',', domainDns.Split('.').Select(p => "DC=" + p));

    public StateRecords Map(IEnumerable<DirectoryEntry> entries, DateTimeOffset observedAt)
    {
        var result = new StateRecords([], [], []);
        foreach (var entry in entries)
        {
            var attributes = new Dictionary<string, IReadOnlyList<object>>(entry.Attributes, StringComparer.OrdinalIgnoreCase);
            if (GuidOf(attributes) is not { } guid)
            {
                continue;
            }

            var key = guid.ToString("D");
            if (Text(attributes, "isDeleted") is { } deleted && deleted.Equals("TRUE", StringComparison.OrdinalIgnoreCase))
            {
                // The directory does not say what the object was, and does not report the memberships it leaves: the server closes those (§9.7.3 step 2).
                result.Identities.Add(new JsonObject { ["op"] = "delete", ["sourceKey"] = key, ["observedAt"] = Time(observedAt) });
                result.Resources.Add(new JsonObject { ["op"] = "delete", ["sourceKey"] = key, ["observedAt"] = Time(observedAt) });
                continue;
            }

            var classes = (attributes.TryGetValue("objectClass", out var list) ? list : []).Select(c => c.ToString()!).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var kind = ClassOf(classes);
            if (kind is null)
            {
                continue;
            }

            switch (kind)
            {
                case "domainDNS" or "organizationalUnit" or "groupPolicyContainer" or "container" or "builtinDomain":
                    if (MapResource(entry, attributes, kind, key, observedAt) is { } resource)
                    {
                        result.Resources.Add(resource);
                    }

                    break;
                default:
                    MapIdentity(entry, attributes, kind, key, observedAt, result);
                    break;
            }
        }

        return result;
    }

    private static string? ClassOf(HashSet<string> classes)
    {
        // A computer's class list also holds "user", and a managed service account's holds "computer": the most specific one decides.
        foreach (var name in new[]
        {
            "msDS-GroupManagedServiceAccount", "msDS-ManagedServiceAccount", "computer", "user", "group", "foreignSecurityPrincipal", "domainDNS", "builtinDomain",
            "organizationalUnit", "groupPolicyContainer", "container",
        })
        {
            if (classes.Contains(name) && Known.Contains(name))
            {
                return name;
            }
        }

        return null;
    }

    private void MapIdentity(DirectoryEntry entry, Dictionary<string, IReadOnlyList<object>> a, string cls, string key, DateTimeOffset observedAt, StateRecords result)
    {
        var sid = SidOf(a, "objectSid");
        var isGroup = cls == "group";
        var isDomainUsers = isGroup && sid == $"{domainSid}-513";
        var kind = cls switch
        {
            "group" when isDomainUsers => "well_known",
            "group" => "group",
            "computer" => "computer",
            "foreignSecurityPrincipal" => "unresolved",
            "msDS-GroupManagedServiceAccount" or "msDS-ManagedServiceAccount" => "service_account",
            _ => a.ContainsKey("servicePrincipalName") ? "service_account" : "user",
        };

        var uac = int.TryParse(Text(a, "userAccountControl"), CultureInfo.InvariantCulture, out var parsedUac) ? parsedUac : 0;
        var attributes = new JsonObject();
        Put(attributes, "description", Text(a, "description"));
        Put(attributes, "department", Text(a, "department"));
        Put(attributes, "title", Text(a, "title"));
        Put(attributes, "accountExpires", Text(a, "accountExpires"));
        Put(attributes, "whenCreated", Text(a, "whenCreated"));
        Put(attributes, "adminCount", Text(a, "adminCount"));
        Put(attributes, "primaryGroupId", Text(a, "primaryGroupID"));
        if (a.ContainsKey("userAccountControl"))
        {
            attributes["userAccountControl"] = uac;
        }

        if (a.TryGetValue("servicePrincipalName", out var spns))
        {
            attributes["servicePrincipalNames"] = new JsonArray(spns.Select(s => (JsonNode)s.ToString()!).ToArray());
        }

        if (a.TryGetValue("sIDHistory", out var history))
        {
            attributes["sidHistory"] = new JsonArray(history.OfType<byte[]>().Select(b => (JsonNode)new SecurityIdentifier(b, 0).Value).ToArray());
        }

        if (cls == "computer")
        {
            Put(attributes, "dnsHostName", Text(a, "dNSHostName"));
            Put(attributes, "operatingSystem", Text(a, "operatingSystem"));
        }

        if (isGroup)
        {
            var type = int.TryParse(Text(a, "groupType"), CultureInfo.InvariantCulture, out var t) ? t : 0;
            attributes["groupType"] = new JsonObject
            {
                ["kind"] = (type & unchecked((int)0x80000000)) != 0 ? "security" : "distribution",
                ["scope"] = (type & 2) != 0 ? "global" : (type & 4) != 0 ? "domain_local" : (type & 8) != 0 ? "universal" : "global",
            };
        }

        if (isDomainUsers)
        {
            attributes["broad"] = true;
        }

        var sam = Text(a, "sAMAccountName");
        var name = kind == "unresolved" ? sid ?? Text(a, "name") : sam ?? Text(a, "name");
        result.Identities.Add(new JsonObject
        {
            ["op"] = "upsert",
            ["sourceKey"] = key,
            ["kind"] = kind,
            ["sid"] = sid,
            ["name"] = name,
            ["displayName"] = Text(a, "displayName") ?? Text(a, "name") ?? name,
            ["upn"] = Text(a, "userPrincipalName"),
            ["email"] = Text(a, "mail"),
            ["distinguishedName"] = entry.Dn,
            ["enabled"] = isGroup || (uac & 0x2) == 0,
            ["lastLogonAt"] = FileTime(Text(a, "lastLogonTimestamp")),
            ["passwordLastSetAt"] = FileTime(Text(a, "pwdLastSet")),
            ["attributes"] = attributes,
            ["observedAt"] = Time(observedAt),
        });

        if (isGroup)
        {
            MapMembers(a, key, observedAt, result);
        }
        else if (cls is "user" or "computer" or "msDS-GroupManagedServiceAccount" or "msDS-ManagedServiceAccount" && int.TryParse(Text(a, "primaryGroupID"), CultureInfo.InvariantCulture, out var rid)
            && groupGuidBySid($"{domainSid}-{rid}") is { } primary)
        {
            result.Memberships.Add(new JsonObject
            {
                ["op"] = "add", ["groupKey"] = primary, ["member"] = new JsonObject { ["sourceKey"] = key, ["sid"] = sid }, ["primary"] = true, ["observedAt"] = Time(observedAt),
            });
        }
    }

    /// <summary>A plain <c>member</c> is the whole list (<c>replace</c>); <c>member;range=1-1</c> holds values added and <c>member;range=0-0</c> values removed.</summary>
    private static void MapMembers(Dictionary<string, IReadOnlyList<object>> a, string groupKey, DateTimeOffset observedAt, StateRecords result)
    {
        foreach (var (name, values) in a)
        {
            var op = name.Equals("member", StringComparison.OrdinalIgnoreCase) ? "replace"
                : name.Equals("member;range=1-1", StringComparison.OrdinalIgnoreCase) ? "add"
                : name.Equals("member;range=0-0", StringComparison.OrdinalIgnoreCase) ? "remove" : null;
            if (op is null)
            {
                continue;
            }

            var members = values.Select(v => ParseMember(v.ToString()!)).ToList();
            if (op == "replace")
            {
                result.Memberships.Add(new JsonObject
                {
                    ["op"] = "replace", ["groupKey"] = groupKey, ["members"] = new JsonArray(members.Select(m => (JsonNode)m).ToArray()), ["observedAt"] = Time(observedAt),
                });
                continue;
            }

            foreach (var member in members)
            {
                result.Memberships.Add(new JsonObject { ["op"] = op, ["groupKey"] = groupKey, ["member"] = member.DeepClone(), ["observedAt"] = Time(observedAt) });
            }
        }
    }

    /// <summary>A member value in extended DN string form, <c>&lt;GUID=…&gt;;&lt;SID=…&gt;;DN</c> (A-COLL-02).</summary>
    private static JsonObject ParseMember(string value)
    {
        var member = new JsonObject();
        var guid = MemberGuid().Match(value);
        if (guid.Success && Guid.TryParse(guid.Groups[1].Value, out var parsed))
        {
            member["sourceKey"] = parsed.ToString("D");
        }

        var sid = MemberSid().Match(value);
        if (sid.Success)
        {
            member["sid"] = sid.Groups[1].Value;
        }

        return member;
    }

    private JsonObject? MapResource(DirectoryEntry entry, Dictionary<string, IReadOnlyList<object>> a, string cls, string key, DateTimeOffset observedAt)
    {
        var attributes = new JsonObject();
        string kind, path;
        string? parent;
        string? name = Text(a, "name");
        switch (cls)
        {
            case "domainDNS":
                (kind, path, parent) = ("domain", CanonicalName.FromDistinguishedName(entry.Dn), null);
                name ??= path;
                break;
            case "groupPolicyContainer":
                (kind, path, parent) = ("gpo", entry.Dn, domainRootKey);
                name = Text(a, "displayName") ?? name;
                if (int.TryParse(Text(a, "versionNumber"), CultureInfo.InvariantCulture, out var version))
                {
                    attributes["version"] = version;
                }

                Put(attributes, "sysvolPath", Text(a, "gPCFileSysPath"));
                if (int.TryParse(Text(a, "flags"), CultureInfo.InvariantCulture, out var flags))
                {
                    attributes["flags"] = flags;
                }

                break;
            default:
                if (cls is "container" or "builtinDomain" && !IsKnownContainer(entry.Dn))
                {
                    return null;
                }

                (kind, path, parent) = ("ou", entry.Dn, GuidText(a, "parentGUID") ?? domainRootKey);
                attributes["gpLinks"] = ParseLinks(Text(a, "gPLink"));
                attributes["blockInheritance"] = int.TryParse(Text(a, "gPOptions"), CultureInfo.InvariantCulture, out var options) && (options & 1) != 0;
                if (cls != "organizationalUnit")
                {
                    attributes["container"] = true;
                }

                break;
        }

        return new JsonObject
        {
            ["op"] = "upsert", ["sourceKey"] = key, ["kind"] = kind, ["parentKey"] = parent, ["path"] = path, ["name"] = name ?? CanonicalName.Unescape(CanonicalName.Split(entry.Dn)[0].Split('=', 2)[^1]),
            ["attributes"] = attributes, ["observedAt"] = Time(observedAt),
        };
    }

    /// <summary>A container or built-in domain is sent only when its parent is the domain root and it is one of the five of §9.8.2.</summary>
    private bool IsKnownContainer(string dn)
    {
        var parts = CanonicalName.Split(dn);
        return parts.Count > 1 && string.Join(',', parts.Skip(1)).Equals(_domainDn, StringComparison.OrdinalIgnoreCase)
            && parts[0].StartsWith("CN=", StringComparison.OrdinalIgnoreCase) && ContainerNames.Contains(CanonicalName.Unescape(parts[0][3..]), StringComparer.OrdinalIgnoreCase);
    }

    private static JsonArray ParseLinks(string? gPLink)
    {
        var links = new JsonArray();
        foreach (Match m in LinkPattern().Matches(gPLink ?? ""))
        {
            var guid = GuidInBraces().Match(m.Groups[1].Value);
            if (guid.Success && Guid.TryParse(guid.Groups[1].Value, out var gpo))
            {
                links.Add(new JsonObject { ["gpoGuid"] = gpo.ToString("D"), ["options"] = int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture) });
            }
        }

        return links;
    }

    private static string Time(DateTimeOffset value) => value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);

    private static JsonNode? FileTime(string? text) =>
        long.TryParse(text, CultureInfo.InvariantCulture, out var ticks) && ticks > 0 && ticks != long.MaxValue ? JsonValue.Create(Time(DateTimeOffset.FromFileTime(ticks))) : null;

    private static void Put(JsonObject target, string name, string? value)
    {
        if (value is not null)
        {
            target[name] = value;
        }
    }

    private static string? Text(Dictionary<string, IReadOnlyList<object>> a, string name) =>
        a.TryGetValue(name, out var values) && values.Count > 0 ? values[0] as string ?? values[0].ToString() : null;

    private static Guid? GuidOf(Dictionary<string, IReadOnlyList<object>> a) =>
        a.TryGetValue("objectGUID", out var v) && v.Count > 0 && v[0] is byte[] { Length: 16 } bytes ? new Guid(bytes) : null;

    private static string? GuidText(Dictionary<string, IReadOnlyList<object>> a, string name) =>
        a.TryGetValue(name, out var v) && v.Count > 0 && v[0] is byte[] { Length: 16 } bytes ? new Guid(bytes).ToString("D") : null;

    private static string? SidOf(Dictionary<string, IReadOnlyList<object>> a, string name) =>
        a.TryGetValue(name, out var v) && v.Count > 0 && v[0] is byte[] bytes ? new SecurityIdentifier(bytes, 0).Value : null;

    [GeneratedRegex(@"<GUID=([0-9a-fA-F-]+)>")]
    private static partial Regex MemberGuid();

    [GeneratedRegex(@"<SID=(S-[0-9-]+)>")]
    private static partial Regex MemberSid();

    [GeneratedRegex(@"\[LDAP://([^;\]]+);(\d+)\]", RegexOptions.IgnoreCase)]
    private static partial Regex LinkPattern();

    [GeneratedRegex(@"\{([0-9a-fA-F-]+)\}")]
    private static partial Regex GuidInBraces();
}

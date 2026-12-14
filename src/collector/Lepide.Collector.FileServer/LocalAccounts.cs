using System.Text.Json.Nodes;

namespace Lepide.Collector.FileServer;

public sealed record LocalUser(string Sid, string Name, string? FullName, bool Enabled);

public sealed record LocalGroup(string Sid, string Name, string? Comment, IReadOnlyList<string> MemberSids);

/// <summary>
/// §9.9.4: the file server's local users and groups become identities of its data source, keyed by SID, and each group's members one
/// <c>replace</c> record. A local member is named by its key; a domain member by its SID, which the server resolves.
/// </summary>
public static class LocalAccounts
{
    public static (List<JsonObject> Identities, List<JsonObject> Memberships) Map(string host, IReadOnlyList<LocalUser> users, IReadOnlyList<LocalGroup> groups,
        DateTimeOffset observedAt)
    {
        var at = ShareTable.Time(observedAt);
        var label = host.Split('.')[0];
        var local = users.Select(u => u.Sid).Concat(groups.Select(g => g.Sid)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var identities = new List<JsonObject>();
        foreach (var user in users)
        {
            identities.Add(Identity(user.Sid, "user", $@"{label}\{user.Name}", user.FullName, user.Enabled, at));
        }

        foreach (var group in groups)
        {
            identities.Add(Identity(group.Sid, "group", $@"{label}\{group.Name}", group.Comment, null, at));
        }

        var memberships = groups.Select(g => new JsonObject
        {
            ["op"] = "replace",
            ["groupKey"] = g.Sid,
            ["members"] = new JsonArray(g.MemberSids.Select(m => (JsonNode)(local.Contains(m)
                ? new JsonObject { ["sourceKey"] = m, ["sid"] = m }
                : new JsonObject { ["sid"] = m })).ToArray()),
            ["observedAt"] = at,
        }).ToList();
        return (identities, memberships);
    }

    private static JsonObject Identity(string sid, string kind, string name, string? displayName, bool? enabled, string at) => new()
    {
        ["op"] = "upsert",
        ["sourceKey"] = sid,
        ["kind"] = kind,
        ["sid"] = sid,
        ["name"] = name,
        ["displayName"] = string.IsNullOrWhiteSpace(displayName) ? null : displayName,
        ["enabled"] = enabled,
        ["attributes"] = new JsonObject { ["local"] = true },
        ["observedAt"] = at,
    };
}

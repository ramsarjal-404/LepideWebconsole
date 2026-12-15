using System.Text.Json.Nodes;
using Lepide.Contracts.Graph;
using Lepide.Infrastructure.Data;

namespace Lepide.Core.Graph;

/// <summary>
/// Works out and stores the effective access of one permission root (core-collection.md §9.14.4): one row for every identity reached
/// through an entry that is not broad (including a row with no rights, which is what holds an explicit deny), and one row for every broad
/// signature that ends with at least one right. Under a file share the result is the AND of the root's walk and the share's walk. Works in
/// the session's transaction.
/// </summary>
public sealed class EffectiveAccessCalculator(TenantSession session)
{
    private const int MaxPaths = 5;

    private sealed record Entry(AccessEntry Access, Guid ResourceId, string TrusteeKind, bool Broad, bool System, string[] Rights, bool Inherited, bool Share);

    /// <summary>Recomputes the root's rows; a resource that is gone or is not a root loses its rows. Returns false in that case.</summary>
    public async Task<bool> ComputeAsync(Guid resourceId, DateTimeOffset now, CancellationToken ct)
    {
        var kind = await session.ScalarAsync<string>(
            "select kind from core.resources where id = $1 and permission_root_id = id and deleted_at is null", ct, resourceId);
        await session.ExecuteAsync("delete from core.effective_access where resource_id = $1", ct, resourceId);
        if (kind is null)
        {
            return false;
        }

        // A share's own entries are its share permissions; anything else has its own entries and, under a share, the share's.
        var own = await EntriesAsync(resourceId, kind == "share", ct);
        var shareId = await session.ScalarAsync<Guid?>(
            """
            with recursive up (id, parent_id, kind, d) as (
                select id, parent_id, kind, 0 from core.resources where id = $1
                union all
                select r.id, r.parent_id, r.kind, up.d + 1 from core.resources r join up on r.id = up.parent_id where up.d < 100
            )
            select id from up where kind = 'share' and d > 0 order by d limit 1
            """, ct, resourceId);
        var share = kind != "share" && shareId is { } s ? await EntriesAsync(s, true, ct) : null;
        var all = share is null ? own : [.. own, .. share];

        // Step 4: the identities reached through an entry that is not broad, allow or deny.
        var named = await NamedIdentitiesAsync(all.Where(e => !e.Broad && !e.System && e.TrusteeKind != "unresolved").Select(e => e.Access.Trustee).Distinct().ToArray(), ct);
        foreach (var (identity, principals) in named)
        {
            var (mask, via) = Evaluate(own, share, principals, identity);
            await InsertAsync(resourceId, identity, null, null, mask, via, now, ct);
        }

        // Step 5: one row per broad signature, over the broad principals named by the root's and the share's entries.
        var broad = all.Where(e => e.Broad).Select(e => e.Access.Trustee).ToHashSet();
        if (broad.Count > 0)
        {
            var classes = new List<(Guid Id, Guid[] Principals)>();
            await using (var command = await session.CommandAsync("select id, principal_ids from core.broad_classes where principal_ids && $1::uuid[]", ct, broad.ToArray()))
            await using (var reader = await command.ExecuteReaderAsync(ct))
            {
                while (await reader.ReadAsync(ct))
                {
                    classes.Add((reader.GetGuid(0), reader.GetFieldValue<Guid[]>(1)));
                }
            }

            foreach (var signature in classes.GroupBy(c => string.Join(',', c.Principals.Where(broad.Contains).Order())))
            {
                var principals = signature.First().Principals.Where(broad.Contains).Order().ToArray();
                var (mask, via) = Evaluate(own, share, principals.ToHashSet(), null);
                if (mask != 0)
                {
                    await InsertAsync(resourceId, null, principals, signature.Select(c => c.Id).Order().ToArray(), mask, via, now, ct);
                }
            }
        }

        return true;
    }

    /// <summary>The walk over the root's entries, ANDed with the walk over the share's, and the paths that gave the rights.</summary>
    private static (long Mask, JsonObject Via) Evaluate(List<Entry> own, List<Entry>? share, HashSet<Guid> principals, Guid? identity)
    {
        var root = AccessWalk.Walk(own.Select(e => e.Access), principals);
        var mask = root.Granted;
        WalkResult? shared = share is null ? null : AccessWalk.Walk(share.Select(e => e.Access), principals);
        if (shared is { } sw)
        {
            mask &= sw.Granted;
        }

        var paths = new JsonArray();
        foreach (var e in own.Concat(share ?? []).Where(e => e.Access.Allow && e.Access.AppliesToObject && principals.Contains(e.Access.Trustee)
                                                          && (e.Access.Mask & mask) != 0).OrderBy(e => e.Share).ThenBy(e => e.Access.Ordinal).Take(MaxPaths))
        {
            paths.Add(Path(e, identity));
        }

        var via = new JsonObject { ["paths"] = paths };
        var denies = own.Concat(share ?? []).Where(e => !e.Access.Allow && e.Access.AppliesToObject && principals.Contains(e.Access.Trustee)
                                                        && (e.Access.Mask & (e.Share ? shared!.Value.Denied : root.Denied)) != 0).Take(MaxPaths).ToList();
        if (denies.Count > 0)
        {
            via["deniedBy"] = new JsonArray(denies.Select(e => (JsonNode)Path(e, identity)).ToArray());
        }

        return (mask, via);
    }

    private static JsonObject Path(Entry e, Guid? identity) => new()
    {
        ["entry"] = new JsonObject
        {
            ["resourceId"] = e.ResourceId.ToString(),
            ["trusteeId"] = e.Access.Trustee.ToString(),
            ["rights"] = new JsonArray(e.Rights.Select(r => (JsonNode?)r).ToArray()),
            ["allow"] = e.Access.Allow,
            ["inherited"] = e.Inherited,
            ["ordinal"] = e.Access.Ordinal,
        },
        ["groups"] = identity is { } id && id != e.Access.Trustee ? new JsonArray((JsonNode)e.Access.Trustee.ToString()) : new JsonArray(),
        ["share"] = e.Share,
    };

    /// <summary>The current <c>has_permission</c> entries of a resource, with what the walk needs to know of each trustee.</summary>
    private async Task<List<Entry>> EntriesAsync(Guid resourceId, bool share, CancellationToken ct)
    {
        var entries = new List<Entry>();
        await using var command = await session.CommandAsync(
            """
            select e.from_id, i.kind, coalesce((i.attributes ->> 'broad')::bool, false), e.properties::text
            from core.edges e join core.identities i on i.id = e.from_id
            where e.kind = 'has_permission' and e.to_id = $1 and e.valid_to is null and ($2 = (e.properties ->> 'source' = 'share'))
            """, ct, resourceId, share);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            var p = JsonNode.Parse(reader.GetString(3))!.AsObject();
            var rights = p["rights"] is JsonArray r ? r.Select(x => x!.GetValue<string>()).ToArray() : [];
            var appliesTo = p["appliesTo"] is JsonArray a ? a.Select(x => x!.GetValue<string>()).ToArray() : [];
            var mask = p["rawMask"] is JsonValue m && m.TryGetValue<long>(out var raw) ? raw : AccessRights.MaskOf(rights);
            var kind = reader.GetString(1);
            var broad = reader.GetBoolean(2);
            entries.Add(new Entry(
                new AccessEntry(p["ordinal"]?.GetValue<int>() ?? 0, reader.GetGuid(0), p["allow"]?.GetValue<bool>() ?? true, mask,
                    appliesTo.Length == 0 || appliesTo.Contains("this_folder")),
                resourceId, kind, broad, kind == "well_known" && !broad, rights, p["inherited"]?.GetValue<bool>() ?? false, share));
        }

        return entries;
    }

    /// <summary>
    /// Each trustee that is not a group, and each member at any depth of a trustee that is, with all of its principals: itself, its groups
    /// and the broad principals of its class.
    /// </summary>
    private async Task<List<(Guid Identity, HashSet<Guid> Principals)>> NamedIdentitiesAsync(Guid[] trustees, CancellationToken ct)
    {
        var named = new List<(Guid, HashSet<Guid>)>();
        if (trustees.Length == 0)
        {
            return named;
        }

        await using var command = await session.CommandAsync(
            """
            with t as (
                select i.id from core.identities i where i.id = any($1::uuid[]) and i.kind not in ('group', 'well_known', 'unresolved')
                union
                select n.member_id from core.nested_membership n join core.identities m on m.id = n.member_id
                where n.group_id = any($1::uuid[]) and m.kind not in ('group', 'well_known', 'unresolved') and m.deleted_at is null
            )
            select t.id, array(select group_id from core.nested_membership where member_id = t.id), coalesce(c.principal_ids, '{}')
            from t join core.identities i on i.id = t.id left join core.broad_classes c on c.id = i.broad_class_id
            """, ct, trustees);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            var principals = new HashSet<Guid> { reader.GetGuid(0) };
            principals.UnionWith(reader.GetFieldValue<Guid[]>(1));
            principals.UnionWith(reader.GetFieldValue<Guid[]>(2));
            named.Add((reader.GetGuid(0), principals));
        }

        return named;
    }

    private Task InsertAsync(Guid resourceId, Guid? identity, Guid[]? signature, Guid[]? classes, long mask, JsonObject via, DateTimeOffset now, CancellationToken ct) =>
        session.ExecuteAsync(
            """
            insert into core.effective_access (id, resource_id, identity_id, broad_signature, broad_class_ids, rights, mask, via, computed_at)
            values ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9)
            """, ct, Guid.CreateVersion7(), resourceId, identity, signature, classes, AccessRights.Names(mask), mask, via.ToJsonString(), now);
}

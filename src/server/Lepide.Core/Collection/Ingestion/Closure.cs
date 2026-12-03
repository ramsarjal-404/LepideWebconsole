using Lepide.Infrastructure.Data;

namespace Lepide.Core.Collection.Ingestion;

/// <summary>
/// The nested-membership closure (core-collection.md §9.14.2): every (group, member) pair, direct or through other groups, with the shortest
/// depth. After a membership change only the groups whose closure can change are rebuilt: the changed groups and every group that contains
/// one of them. A group's closure depends only on what is below it, so that set is exact. The walk follows current <c>member_of</c> edges
/// to a depth of 50, so a circular nesting ends.
/// </summary>
public static class Closure
{
    public const int MaxDepth = 50;

    /// <summary>Rebuilds the closure rows of <paramref name="changedGroups"/> and of every group that contains one of them.</summary>
    public static async Task RebuildAsync(TenantSession session, IReadOnlyCollection<Guid> changedGroups, CancellationToken ct)
    {
        if (changedGroups.Count == 0)
        {
            return;
        }

        var groups = changedGroups.ToArray();
        await session.ExecuteAsync(
            """
            create temporary table if not exists closure_roots (group_id uuid primary key) on commit drop;
            """, ct);
        await session.ExecuteAsync("delete from closure_roots", ct);
        await session.ExecuteAsync(
            """
            insert into closure_roots (group_id)
            select unnest($1::uuid[])
            union
            select n.group_id from core.nested_membership n where n.member_id = any($1::uuid[])
            on conflict do nothing
            """, ct, groups);
        await session.ExecuteAsync("delete from core.nested_membership n using closure_roots r where n.group_id = r.group_id", ct);
        await session.ExecuteAsync(
            $"""
            insert into core.nested_membership (group_id, member_id, depth)
            with recursive walk (group_id, member_id, depth) as (
                select e.to_id, e.from_id, 1
                from core.edges e join closure_roots r on r.group_id = e.to_id
                where e.kind = 'member_of' and e.valid_to is null
                union
                select w.group_id, e.from_id, w.depth + 1
                from walk w join core.edges e on e.to_id = w.member_id and e.kind = 'member_of' and e.valid_to is null
                where w.depth < {MaxDepth}
            )
            select group_id, member_id, min(depth) from walk where group_id <> member_id group by group_id, member_id
            """, ct);
    }

    /// <summary>
    /// Identities that are gone: their current <c>member_of</c> edges are closed in both directions, every closure row naming them is
    /// removed, and the groups that held them are rebuilt.
    /// </summary>
    public static async Task RemoveIdentitiesAsync(TenantSession session, IReadOnlyCollection<Guid> identities, DateTimeOffset at, CancellationToken ct)
    {
        if (identities.Count == 0)
        {
            return;
        }

        var ids = identities.ToArray();
        var affected = new List<Guid>();
        await using (var command = await session.CommandAsync(
            "select distinct group_id from core.nested_membership where member_id = any($1::uuid[]) and not (group_id = any($1::uuid[]))", ct, ids))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                affected.Add(reader.GetGuid(0));
            }
        }

        await session.ExecuteAsync(
            "update core.edges set valid_to = $2 where kind = 'member_of' and valid_to is null and (from_id = any($1::uuid[]) or to_id = any($1::uuid[]))", ct,
            ids, at);
        await session.ExecuteAsync("delete from core.nested_membership where group_id = any($1::uuid[]) or member_id = any($1::uuid[])", ct, ids);
        await RebuildAsync(session, affected, ct);
    }
}

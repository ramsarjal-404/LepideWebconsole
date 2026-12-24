using Lepide.Infrastructure.Data;

namespace Lepide.Core.Graph;

/// <summary>
/// <c>core.effective_access_queue</c> (core-collection.md §9.14.5): the permission roots to recompute. A root queued again keeps its place and
/// takes the higher priority, and starts its attempts afresh; a resource that is not a root when its turn comes has its rows removed.
/// </summary>
public static class EffectiveAccessQueue
{
    public const short Change = 0;
    public const short Scan = 1;

    public static Task EnqueueAsync(TenantSession session, IReadOnlyCollection<Guid> resources, short priority, DateTimeOffset now, CancellationToken ct) =>
        resources.Count == 0
            ? Task.CompletedTask
            : session.ExecuteAsync(
                """
                insert into core.effective_access_queue (resource_id, priority, queued_at)
                select distinct unnest($1::uuid[]), $2, $3
                on conflict (resource_id) do update set priority = least(core.effective_access_queue.priority, excluded.priority), attempts = 0, error = null
                """, ct, resources.ToArray(), priority, now);

    /// <summary>
    /// The resources, and every permission root beneath them: beneath a share always (its entries reach every root under it), beneath any
    /// resource when <paramref name="sharesOnly"/> is false (a move).
    /// </summary>
    public static Task EnqueueWithRootsBelowAsync(TenantSession session, IReadOnlyCollection<Guid> resources, short priority, DateTimeOffset now, CancellationToken ct,
        bool sharesOnly = true) =>
        resources.Count == 0
            ? Task.CompletedTask
            : session.ExecuteAsync(
                """
                with recursive tree (id) as (
                    select id from core.resources where id = any($1::uuid[]) and (not $4 or kind = 'share')
                    union
                    select c.id from core.resources c join tree t on c.parent_id = t.id
                )
                insert into core.effective_access_queue (resource_id, priority, queued_at)
                select id, $2, $3 from (
                    select unnest($1::uuid[]) as id
                    union
                    select r.id from core.resources r join tree t on t.id = r.id where r.permission_root_id = r.id
                ) q
                on conflict (resource_id) do update set priority = least(core.effective_access_queue.priority, excluded.priority), attempts = 0, error = null
                """, ct, resources.ToArray(), priority, now, sharesOnly);

    /// <summary>
    /// Every root with a current entry whose trustee is one of <paramref name="trustees"/> or a group that contains one of them, and the
    /// roots beneath a share that has such an entry.
    /// </summary>
    public static async Task EnqueueRootsNamingAsync(TenantSession session, IReadOnlyCollection<Guid> trustees, short priority, DateTimeOffset now, CancellationToken ct)
    {
        if (trustees.Count == 0)
        {
            return;
        }

        var named = new List<Guid>();
        await using (var command = await session.CommandAsync(
            """
            with t as (
                select unnest($1::uuid[]) as id
                union
                select group_id from core.nested_membership where member_id = any($1::uuid[])
            )
            select distinct e.to_id from core.edges e join t on t.id = e.from_id where e.kind = 'has_permission' and e.valid_to is null
            """, ct, trustees.ToArray()))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                named.Add(reader.GetGuid(0));
            }
        }

        await EnqueueWithRootsBelowAsync(session, named, priority, now, ct);
    }
}

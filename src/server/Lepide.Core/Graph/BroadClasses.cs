using Lepide.Contracts.Platform;
using Lepide.Core.Collection.Ingestion;
using Lepide.Core.Settings;
using Lepide.Infrastructure.Data;

namespace Lepide.Core.Graph;

/// <summary>
/// Broad principals and broad classes (core-collection.md §9.14.4 step 3). A group with more than
/// <c>core.graph.broad_group_member_threshold</c> members at any depth is made broad (and stops being broad when it falls back); every
/// identity that is not a group gets the set of broad principals it belongs to (Everyone, Authenticated Users unless a guest, and each broad
/// group it is in at any depth), stored once per distinct set in <c>core.broad_classes</c> and named by <c>identities.broad_class_id</c>.
/// Works in the session's transaction, after the closure is current.
/// </summary>
public sealed class BroadClasses(TenantSession session, IdentityResolver identities, ISettings settings)
{
    public const string Everyone = "S-1-1-0";
    public const string AuthenticatedUsers = "S-1-5-11";

    private const string NotGroup = "('user', 'service_account', 'computer', 'application', 'guest')";

    /// <summary>
    /// Brings the classes of <paramref name="identityIds"/> (every identity when null) and of the members of the groups whose size may have
    /// crossed the threshold up to date. Returns the principals of every class created, so that the roots naming them are recomputed.
    /// </summary>
    public async Task<IReadOnlyCollection<Guid>> RefreshAsync(IReadOnlyCollection<Guid>? identityIds, IReadOnlyCollection<Guid> changedGroups, DateTimeOffset now,
        CancellationToken ct)
    {
        var everyone = await identities.PlaceholderAsync(Everyone, now, ct);
        var authenticated = await identities.PlaceholderAsync(AuthenticatedUsers, now, ct);
        var ids = identityIds?.ToHashSet();

        if (changedGroups.Count > 0)
        {
            var threshold = await settings.GetAsync<int>(CoreSettings.GraphBroadGroupMemberThreshold, ct);
            var flipped = new List<Guid>();
            await using (var command = await session.CommandAsync(
                $$"""
                with g as (
                    select unnest($1::uuid[]) as id
                    union
                    select group_id from core.nested_membership where member_id = any($1::uuid[])
                ),
                c as (
                    select g.id, (select count(*) from core.nested_membership n join core.identities m on m.id = n.member_id
                                  where n.group_id = g.id and m.kind in {{NotGroup}} and m.deleted_at is null) as members
                    from g
                )
                update core.identities i
                set attributes = case when c.members > $2 then i.attributes || '{"broad": true, "broadByThreshold": true}'
                                      else i.attributes - 'broad' - 'broadByThreshold' end
                from c
                where i.id = c.id and i.kind = 'group' and (c.members > $2) <> coalesce((i.attributes ->> 'broadByThreshold')::bool, false)
                returning i.id
                """, ct, changedGroups.ToArray(), threshold))
            await using (var reader = await command.ExecuteReaderAsync(ct))
            {
                while (await reader.ReadAsync(ct))
                {
                    flipped.Add(reader.GetGuid(0));
                }
            }

            if (flipped.Count > 0 && ids is not null)
            {
                // A group that became broad, or stopped being broad, changes the class of every member.
                await using var command = await session.CommandAsync("select member_id from core.nested_membership where group_id = any($1::uuid[])", ct, flipped.ToArray());
                await using var reader = await command.ExecuteReaderAsync(ct);
                while (await reader.ReadAsync(ct))
                {
                    ids.Add(reader.GetGuid(0));
                }
            }
        }

        if (ids is { Count: 0 })
        {
            return [];
        }

        await session.ExecuteAsync("create temporary table if not exists broad_class_sets (id uuid primary key, principals uuid[] not null) on commit drop", ct);
        await session.ExecuteAsync("delete from broad_class_sets", ct);
        await session.ExecuteAsync(
            $$"""
            insert into broad_class_sets (id, principals)
            select i.id, array(
                select distinct x from unnest(
                    array[$1::uuid]
                    || case when i.kind <> 'guest' then array[$2::uuid] else '{}'::uuid[] end
                    || coalesce((select array_agg(n.group_id) from core.nested_membership n join core.identities g on g.id = n.group_id
                                 where n.member_id = i.id and coalesce((g.attributes ->> 'broad')::bool, false) and g.deleted_at is null), '{}'::uuid[])) x
                order by x)
            from core.identities i
            where i.kind in {{NotGroup}} and i.deleted_at is null and ($3::uuid[] is null or i.id = any($3::uuid[]))
            """, ct, everyone, authenticated, ids?.ToArray());

        var created = new HashSet<Guid>();
        await using (var command = await session.CommandAsync(
            """
            insert into core.broad_classes (id, principal_ids)
            select gen_random_uuid(), principals from (select distinct principals from broad_class_sets) s
            on conflict (principal_ids) do nothing
            returning principal_ids
            """, ct))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                created.UnionWith(reader.GetFieldValue<Guid[]>(0));
            }
        }

        await session.ExecuteAsync(
            """
            update core.identities i set broad_class_id = c.id
            from broad_class_sets s join core.broad_classes c on c.principal_ids = s.principals
            where i.id = s.id and i.broad_class_id is distinct from c.id
            """, ct);
        return created;
    }
}

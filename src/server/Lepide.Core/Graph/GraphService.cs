using System.Text.Json.Nodes;
using Lepide.Contracts.Graph;
using Lepide.Infrastructure.Data;

namespace Lepide.Core.Graph;

/// <summary>
/// The graph's read side over <c>effective_access</c>, <c>edges</c>, <c>nested_membership</c> and <c>resources</c> (core-collection.md §9.14.6).
/// An identity's access to a root is its own row when it has one, whatever it says, else the signature row covering its broad class. The
/// owner's rights are never stored: they are added here, for the asked resource's own owner. A share's own rows hold its share permissions
/// alone; the lists of what an identity reaches leave shares out, because the folder at the share's root holds the answer with the share
/// already applied (D-M4-20). WhoCanAccess and ResourceGrants on a share still answer for it.
/// </summary>
public sealed class GraphService(TenantSession session) : IGraphService
{
    /// <summary>Read permissions and change permissions: what an owner may always do, whatever a deny entry says.</summary>
    public const long OwnerMask = 0x60000;

    public const string OwnerRightsSid = "S-1-3-4";
    private const int MaxPaths = 20;
    private const string NotGroup = "('user', 'service_account', 'computer', 'application', 'guest')";

    private sealed record Grant(Guid ResourceId, Guid Trustee, string TrusteeKind, bool Broad, string? Sid, string? Name, JsonObject Properties, DateTimeOffset GrantedAt)
    {
        public long Mask => Properties["rawMask"] is JsonValue m && m.TryGetValue<long>(out var raw) ? raw : AccessRights.MaskOf(Rights);

        public string[] Rights => Properties["rights"] is JsonArray r && r.Count > 0 ? r.Select(x => x!.GetValue<string>()).ToArray() : [];

        public string[] Named => Rights.Length > 0 ? Rights : AccessRights.Names(Mask);

        public bool Allow => Properties["allow"]?.GetValue<bool>() ?? true;

        public bool Inherited => Properties["inherited"]?.GetValue<bool>() ?? false;

        public int Ordinal => Properties["ordinal"]?.GetValue<int>() ?? 0;

        public bool AppliesToObject => Properties["appliesTo"] is not JsonArray a || a.Count == 0 || a.Any(x => x!.GetValue<string>() == "this_folder");

        public AccessEntry Access => new(Ordinal, Trustee, Allow, Mask, AppliesToObject);

        public PathEntry Path => new(ResourceId, Trustee, Named, Allow, Inherited, Ordinal);
    }

    // ----- effective access -----

    public async Task<GraphPage<AccessibleResource>> EffectiveAccess(Guid identityId, EffectiveAccessQuery query, CancellationToken ct)
    {
        var filter = new ReachableRootsFilter(query.DataSourceIds, null, query.ResourceKinds, query.MinimumLevel);
        var (total, rows) = await ReachPageAsync(identityId, filter, false, "path collate \"C\", id", query.Page, ct);
        return PageOf(rows.Select(r => new AccessibleResource(r.Resource, AccessRights.Names(r.Mask), r.BroadVia, r.Owner ? "owner" : null, r.ComputedAt)).ToList(),
            query.Page, total);
    }

    /// <summary>A resource the identity reaches, as <see cref="ReachSql"/> gives it.</summary>
    private sealed record Reached(ResourceRef Resource, long Mask, IReadOnlyList<Guid>? BroadVia, bool Owner, DateTimeOffset? ComputedAt, bool Direct);

    /// <summary>
    /// Every resource the identity ($1) reaches: its own rows with rights, the class rows where it has none, and what it owns, directly or
    /// through a group. $2 and $3 are the roots whose Owner Rights entries decide the owner's rights, with what they give. Filtered in the
    /// database, because an administrator reaches every root there is (A-COLL-14). The level is that of <c>RightsLevel.From</c>. Shares are
    /// left out.
    /// </summary>
    private const string ReachSql =
        """
        with stored as (
            select e.resource_id, e.mask, null::uuid[] as broad_via, e.computed_at
            from core.effective_access e where e.identity_id = $1 and e.mask <> 0
            union all
            select e.resource_id, e.mask, e.broad_signature, e.computed_at
            from core.effective_access e
            where e.broad_class_ids @> array[(select broad_class_id from core.identities where id = $1)]
              and not exists (select 1 from core.effective_access o where o.resource_id = e.resource_id and o.identity_id = $1)
        ),
        owned as (
            select r.id as resource_id, coalesce(o.mask, 393216) as mask
            from core.resources r left join unnest($2::uuid[], $3::bigint[]) o (root, mask) on o.root = coalesce(r.permission_root_id, r.id)
            where r.deleted_at is null and coalesce(o.mask, 393216) <> 0
              and (r.owner_identity_id = $1 or r.owner_identity_id in (select group_id from core.nested_membership where member_id = $1))
        ),
        reach as (
            select coalesce(s.resource_id, o.resource_id) as resource_id, coalesce(s.mask, 0) | coalesce(o.mask, 0) as mask, s.broad_via,
                   o.resource_id is not null as owner, s.computed_at
            from stored s full join owned o on o.resource_id = s.resource_id
        ),
        leveled as (
            select *, case when mask & x'0C0000'::bigint <> 0 then 3 when mask & x'010046'::bigint <> 0 then 2 when mask & x'21'::bigint <> 0 then 1 else 0 end as level
            from reach
        ),
        found as materialized (
            select r.id, r.kind, r.path, r.name, r.data_source_id, l.mask, l.level, l.broad_via, l.owner, l.computed_at, d.id is not null as direct
            from leveled l
            join core.resources r on r.id = l.resource_id and r.deleted_at is null and r.kind <> 'share'
            left join (select distinct to_id as id from core.edges where from_id = $1 and kind = 'has_permission' and valid_to is null) d on d.id = r.id
            where l.level >= $4
              and ($5::uuid[] is null or r.data_source_id = any($5::uuid[]))
              and ($6::text[] is null or r.data_source_id in (select id from core.data_sources where kind = any($6::text[])))
              and ($7::text[] is null or r.kind = any($7::text[]))
              and (not $8 or l.broad_via is not null)
              and (not $9 or d.id is not null)
              and (not $10 or r.permission_root_id = r.id)
        )
        """;

    private async Task<Npgsql.NpgsqlCommand> ReachCommandAsync(Guid identityId, ReachableRootsFilter filter, bool rootsOnly, string select, CancellationToken ct)
    {
        var (roots, masks) = await OwnerRightsRootsAsync(identityId, ct);
        return await session.CommandAsync(ReachSql + "\n" + select, ct, identityId, roots, masks, (int)filter.MinimumLevel,
            filter.DataSourceIds is { Count: > 0 } ids ? ids.ToArray() : null, filter.DataSourceKinds is { Count: > 0 } sourceKinds ? sourceKinds.ToArray() : null,
            filter.ResourceKinds is { Count: > 0 } kinds ? kinds.ToArray() : null, filter.ViaBroadOnly, filter.DirectOnly, rootsOnly);
    }

    /// <summary>One page of what the identity reaches in the order given, and how many there are in all.</summary>
    private async Task<(long Total, List<Reached> Rows)> ReachPageAsync(Guid identityId, ReachableRootsFilter filter, bool rootsOnly, string order, PageRequest? page,
        CancellationToken ct)
    {
        var (number, size) = Bounds(page);
        var rows = new List<Reached>();
        long total = 0;
        await using var command = await ReachCommandAsync(identityId, filter, rootsOnly,
            $"""
            select t.total, p.id, p.kind, p.path, p.name, p.data_source_id, p.mask, p.broad_via, p.owner, p.computed_at, p.direct
            from (select count(*) as total from found) t
            left join (select * from found order by {order} limit {size} offset {(number - 1L) * size}) p on true
            order by {order}
            """, ct);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            total = reader.GetInt64(0);
            if (!reader.IsDBNull(1))
            {
                rows.Add(new Reached(new ResourceRef(reader.GetGuid(1), reader.GetString(2), reader.GetString(3), reader.GetString(4), reader.GetGuid(5)),
                    reader.GetInt64(6), reader.IsDBNull(7) ? null : reader.GetFieldValue<Guid[]>(7), reader.GetBoolean(8),
                    reader.IsDBNull(9) ? null : reader.GetFieldValue<DateTimeOffset>(9), reader.GetBoolean(10)));
            }
        }

        return (total, rows);
    }

    /// <summary>The roots of what the identity owns that hold Owner Rights entries, and what those entries give the owner.</summary>
    private async Task<(Guid[] Roots, long[] Masks)> OwnerRightsRootsAsync(Guid identityId, CancellationToken ct)
    {
        var entries = new List<Grant>();
        await using (var command = await session.CommandAsync(
            """
            select e.to_id, e.from_id, i.kind, i.sid, i.name, e.properties::text, e.valid_from
            from core.identities i join core.edges e on e.from_id = i.id and e.kind = 'has_permission' and e.valid_to is null
            where i.sid = $2 and e.properties ->> 'source' <> 'share' and exists (
                select 1 from core.resources r where r.permission_root_id = e.to_id and r.deleted_at is null
                  and (r.owner_identity_id = $1 or r.owner_identity_id in (select group_id from core.nested_membership where member_id = $1)))
            """, ct, identityId, OwnerRightsSid))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                entries.Add(new Grant(reader.GetGuid(0), reader.GetGuid(1), reader.GetString(2), false, reader.GetString(3), reader.GetString(4),
                    JsonNode.Parse(reader.GetString(5))!.AsObject(), reader.GetFieldValue<DateTimeOffset>(6)));
            }
        }

        var roots = entries.GroupBy(e => e.ResourceId)
            .Select(g => (Root: g.Key, Mask: AccessWalk.Walk(g.Select(e => e.Access), g.Select(e => e.Trustee).ToHashSet()).Granted)).ToList();
        return (roots.Select(r => r.Root).ToArray(), roots.Select(r => r.Mask).ToArray());
    }

    /// <summary>
    /// The owner's rights on a resource: read and change permissions, unless the resource's root holds Owner Rights entries, which then
    /// decide them alone (§9.14.6).
    /// </summary>
    private async Task<long> OwnerRightsAsync(Guid resourceId, CancellationToken ct)
    {
        var root = await session.ScalarAsync<Guid?>("select permission_root_id from core.resources where id = $1", ct, resourceId) ?? resourceId;
        var ownerRights = (await GrantsAsync(root, false, ct)).Where(g => g.Sid == OwnerRightsSid).ToList();
        return ownerRights.Count == 0 ? OwnerMask : AccessWalk.Walk(ownerRights.Select(g => g.Access), ownerRights.Select(g => g.Trustee).ToHashSet()).Granted;
    }

    // ----- who can access -----

    public async Task<GraphPage<AccessHolder>> WhoCanAccess(Guid resourceId, WhoCanAccessQuery query, CancellationToken ct)
    {
        var root = await session.ScalarAsync<Guid?>("select coalesce(permission_root_id, id) from core.resources where id = $1", ct, resourceId);
        if (root is not { } rootId)
        {
            return Page(new List<AccessHolder>(), query.Page);
        }

        var own = new Dictionary<Guid, (long Mask, DateTimeOffset At)>();
        var signatures = new List<(Guid[] Principals, Guid[] Classes, long Mask, DateTimeOffset At)>();
        await using (var command = await session.CommandAsync(
            "select identity_id, broad_signature, broad_class_ids, mask, computed_at from core.effective_access where resource_id = $1", ct, rootId))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                if (!reader.IsDBNull(0))
                {
                    own[reader.GetGuid(0)] = (reader.GetInt64(3), reader.GetFieldValue<DateTimeOffset>(4));
                }
                else
                {
                    signatures.Add((reader.GetFieldValue<Guid[]>(1), reader.GetFieldValue<Guid[]>(2), reader.GetInt64(3), reader.GetFieldValue<DateTimeOffset>(4)));
                }
            }
        }

        // The members each signature row covers: identities of its classes without a row of their own.
        // Their names are read with them: with the broad principals expanded this is everybody, and only one page of them is shown.
        var covered = new List<(Guid Identity, int Signature)>();
        var names = new Dictionary<Guid, string>();
        for (var i = 0; i < signatures.Count; i++)
        {
            await using var command = await session.CommandAsync(
                $"""
                select i.id, i.name from core.identities i
                where i.broad_class_id = any($1::uuid[]) and i.deleted_at is null and i.kind in {NotGroup}
                  and not exists (select 1 from core.effective_access o where o.resource_id = $2 and o.identity_id = i.id)
                """, ct, signatures[i].Classes, rootId);
            await using var reader = await command.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                covered.Add((reader.GetGuid(0), i));
                names[reader.GetGuid(0)] = reader.GetString(1);
            }
        }

        // The asked resource's own owner: the identity, or a group's members that are not groups.
        var owners = await OwnerIdentitiesAsync(resourceId, ct);
        var ownerMask = owners.Count > 0 ? await OwnerRightsAsync(resourceId, ct) : 0;

        var masks = new Dictionary<Guid, (long Mask, bool Owner, DateTimeOffset? At)>();
        foreach (var (identity, row) in own.Where(o => o.Value.Mask != 0))
        {
            masks[identity] = (row.Mask, false, row.At);
        }

        if (query.ExpandBroad)
        {
            foreach (var (identity, signature) in covered)
            {
                masks[identity] = (signatures[signature].Mask, false, signatures[signature].At);
            }
        }

        foreach (var owner in owners)
        {
            var baseMask = own.TryGetValue(owner, out var row) ? row.Mask
                : covered.Where(c => c.Identity == owner).Select(c => signatures[c.Signature].Mask).FirstOrDefault();
            if ((baseMask | ownerMask) != 0)
            {
                masks[owner] = (baseMask | ownerMask, ownerMask != 0, masks.TryGetValue(owner, out var m) ? m.At : null);
            }
        }

        foreach (var (id, identity) in await IdentityRefsAsync(masks.Keys.Where(k => !names.ContainsKey(k)), ct))
        {
            names[id] = identity.Name;
        }

        // The identities by name, then, unless they were expanded, the signature rows: the page is cut from the two together.
        var (number, size) = Bounds(query.Page);
        var skip = (number - 1L) * size;
        var ordered = masks.Keys.Where(names.ContainsKey).OrderBy(k => names[k], StringComparer.OrdinalIgnoreCase).ToList();
        var shown = skip >= ordered.Count ? [] : ordered.Skip((int)skip).Take(size).ToList();
        var refs = await IdentityRefsAsync(shown.Concat(signatures.SelectMany(s => s.Principals)), ct);
        var holders = shown.Where(refs.ContainsKey).Select(k => new AccessHolder(refs[k], AccessRights.Names(masks[k].Mask), false, null, 0, masks[k].Owner ? "owner" : null, masks[k].At))
            .ToList();
        var total = ordered.Count;
        if (!query.ExpandBroad)
        {
            var rows = signatures.Select((s, i) => new AccessHolder(null, AccessRights.Names(s.Mask), true,
                s.Principals.Where(refs.ContainsKey).Select(p => refs[p]).ToList(), covered.Count(c => c.Signature == i), null, s.At));
            holders.AddRange(rows.Skip((int)Math.Clamp(skip - ordered.Count, 0, signatures.Count)).Take(size - shown.Count));
            total += signatures.Count;
        }

        return PageOf(holders, query.Page, total);
    }

    private async Task<List<Guid>> OwnerIdentitiesAsync(Guid resourceId, CancellationToken ct)
    {
        var owners = new List<Guid>();
        await using var command = await session.CommandAsync(
            $"""
            select i.id from core.resources r join core.identities i on i.id = r.owner_identity_id
            where r.id = $1 and i.kind in {NotGroup}
            union
            select m.id from core.resources r join core.nested_membership n on n.group_id = r.owner_identity_id join core.identities m on m.id = n.member_id
            where r.id = $1 and m.kind in {NotGroup} and m.deleted_at is null
            """, ct, resourceId);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            owners.Add(reader.GetGuid(0));
        }

        return owners;
    }

    // ----- resource grants -----

    public async Task<ResourceGrants?> ResourceGrants(Guid resourceId, CancellationToken ct)
    {
        Guid? root = null, parent = null, owner = null;
        var inheritanceBroken = false;
        await using (var command = await session.CommandAsync(
            "select permission_root_id, parent_id, owner_identity_id, coalesce((attributes ->> 'inheritanceDisabled')::bool, false) from core.resources where id = $1",
            ct, resourceId))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            if (!await reader.ReadAsync(ct))
            {
                return null;
            }

            root = reader.IsDBNull(0) ? null : reader.GetGuid(0);
            parent = reader.IsDBNull(1) ? null : reader.GetGuid(1);
            owner = reader.IsDBNull(2) ? null : reader.GetGuid(2);
            inheritanceBroken = reader.GetBoolean(3);
        }

        var rootId = root ?? resourceId;
        var kind = await session.ScalarAsync<string>("select kind from core.resources where id = $1", ct, rootId);
        var entries = await GrantsAsync(rootId, kind == "share", ct);
        var shareId = kind == "share" ? null : await ShareOfAsync(rootId, ct);
        var shareEntries = shareId is { } s ? await GrantsAsync(s, true, ct) : [];
        var everyone = await BroadIdsAsync(ct);

        async Task<List<GrantEntry>> ToEntriesAsync(List<Grant> grants, List<Grant>? share)
        {
            var list = new List<GrantEntry>();
            foreach (var g in grants.OrderBy(g => g.Ordinal))
            {
                var principals = new HashSet<Guid> { g.Trustee };
                principals.UnionWith(await GroupsOfAsync(g.Trustee, ct));
                long effective = 0;
                if (g.Allow)
                {
                    effective = g.Mask & AccessWalk.Walk(grants.Select(x => x.Access), principals).Granted;
                    if (share is not null)
                    {
                        effective &= AccessWalk.Walk(share.Select(x => x.Access), [.. principals, .. everyone]).Granted;
                    }
                }

                var principalKind = g.TrusteeKind == "unresolved" ? "unresolved" : g.Broad ? "broad_principal" : "identity";
                list.Add(new GrantEntry(g.Ordinal, principalKind, g.Trustee, g.Sid, g.Name, g.Named, g.Properties["rawMask"]?.GetValue<long>(),
                    g.Properties["inheritanceFlags"]?.GetValue<int>(), g.Properties["propagationFlags"]?.GetValue<int>(), AccessRights.Names(effective), g.Allow,
                    g.Inherited, g.Properties["source"]?.GetValue<string>() ?? "acl", g.GrantedAt, await MemberCountAsync(g, ct)));
            }

            return list;
        }

        var owners = owner is { } o ? (await IdentityRefsAsync([o], ct)).Values.ToList() : [];
        return new ResourceGrants(resourceId, root, await ToEntriesAsync(entries, kind == "share" ? null : shareEntries), await ToEntriesAsync(shareEntries, null),
            owners, inheritanceBroken, parent, root == resourceId);
    }

    private async Task<int?> MemberCountAsync(Grant g, CancellationToken ct)
    {
        if (g.Broad)
        {
            return (int)await session.ScalarAsync<long>(
                $"select count(*) from core.identities i join core.broad_classes c on c.id = i.broad_class_id where $1 = any(c.principal_ids) and i.deleted_at is null and i.kind in {NotGroup}",
                ct, g.Trustee);
        }

        return g.TrusteeKind is "group" or "well_known"
            ? (int)await session.ScalarAsync<long>(
                $"select count(*) from core.nested_membership n join core.identities m on m.id = n.member_id where n.group_id = $1 and m.kind in {NotGroup} and m.deleted_at is null",
                ct, g.Trustee)
            : null;
    }

    // ----- access path -----

    public async Task<IReadOnlyList<AccessPath>> AccessPath(Guid identityId, Guid resourceId, CancellationToken ct)
    {
        var rootId = await session.ScalarAsync<Guid?>("select coalesce(permission_root_id, id) from core.resources where id = $1", ct, resourceId);
        if (rootId is not { } root)
        {
            return [];
        }

        var kind = await session.ScalarAsync<string>("select kind from core.resources where id = $1", ct, root);
        var entries = await GrantsAsync(root, kind == "share", ct);
        var shareId = kind == "share" ? null : await ShareOfAsync(root, ct);
        var share = shareId is { } s ? await GrantsAsync(s, true, ct) : [];

        // The groups above the identity, each with the chain that reaches it, shortest first.
        var chains = await ChainsAsync(identityId, ct);
        var classPrincipals = await session.ScalarAsync<Guid[]>(
            "select c.principal_ids from core.identities i join core.broad_classes c on c.id = i.broad_class_id where i.id = $1", ct, identityId) ?? [];
        foreach (var p in classPrincipals.Where(p => !chains.ContainsKey(p)))
        {
            chains[p] = [p, identityId];
        }

        var principals = chains.Keys.ToHashSet();
        var bestShare = share.Where(g => g.Allow && g.AppliesToObject && principals.Contains(g.Trustee)).OrderByDescending(g => g.Mask).FirstOrDefault();
        var denies = entries.Concat(share).Where(g => !g.Allow && g.AppliesToObject && principals.Contains(g.Trustee)).ToList();
        return entries.Where(g => g.Allow && g.AppliesToObject && principals.Contains(g.Trustee))
            .Select(g => new AccessPath(g.Path, chains[g.Trustee], g.Inherited, bestShare?.Path, denies.Where(d => (d.Mask & g.Mask) != 0).Select(d => d.Path).ToList()))
            .OrderBy(p => p.Groups.Count).ThenBy(p => p.Entry.Ordinal)
            .Take(MaxPaths)
            .ToList();
    }

    /// <summary>A breadth-first walk up current <c>member_of</c> edges: for the identity and each group above it, the chain from that group down to the identity.</summary>
    private async Task<Dictionary<Guid, IReadOnlyList<Guid>>> ChainsAsync(Guid identityId, CancellationToken ct)
    {
        var chains = new Dictionary<Guid, IReadOnlyList<Guid>> { [identityId] = [identityId] };
        var frontier = new List<Guid> { identityId };
        for (var depth = 0; depth < Collection.Ingestion.Closure.MaxDepth && frontier.Count > 0; depth++)
        {
            var next = new List<Guid>();
            await using (var command = await session.CommandAsync(
                "select from_id, to_id from core.edges where kind = 'member_of' and valid_to is null and from_id = any($1::uuid[])", ct, frontier.ToArray()))
            await using (var reader = await command.ExecuteReaderAsync(ct))
            {
                while (await reader.ReadAsync(ct))
                {
                    var (member, group) = (reader.GetGuid(0), reader.GetGuid(1));
                    if (!chains.ContainsKey(group))
                    {
                        chains[group] = [group, .. chains[member]];
                        next.Add(group);
                    }
                }
            }

            frontier = next;
        }

        return chains;
    }

    // ----- memberships -----

    public async Task<GraphPage<NestedMember>> NestedMembers(Guid groupId, NestedMembersQuery query, CancellationToken ct)
    {
        var (number, size) = Bounds(query.Page);
        var rows = new List<NestedMember>();
        long total = 0;
        await using var command = await session.CommandAsync(
            """
            with found as materialized (
                select n.member_id as id, n.depth, upper(i.name) collate "C" as sort_name
                from core.nested_membership n join core.identities i on i.id = n.member_id
                where n.group_id = $1 and i.deleted_at is null and ($2::text[] is null or i.kind = any($2::text[]))
                  and ($3::int is null or n.depth <= $3) and (not $4 or n.depth = 1)
            )
            select t.total, i.id, i.name, i.display_name, i.kind, i.sid, i.data_source_id, p.depth
            from (select count(*) as total from found) t
            left join (select * from found order by depth, sort_name, id limit $5 offset $6) p on true
            left join core.identities i on i.id = p.id
            order by p.depth, p.sort_name, p.id
            """, ct, groupId, query.Kinds is { Count: > 0 } k ? k.ToArray() : null, query.MaxDepth, query.DirectOnly, size, (number - 1L) * size);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            total = reader.GetInt64(0);
            if (!reader.IsDBNull(1))
            {
                rows.Add(new NestedMember(new IdentityRef(reader.GetGuid(1), reader.GetString(2), reader.IsDBNull(3) ? null : reader.GetString(3), reader.GetString(4),
                    reader.IsDBNull(5) ? null : reader.GetString(5), reader.IsDBNull(6) ? null : reader.GetGuid(6)), reader.GetInt32(7)));
            }
        }

        return PageOf(rows, query.Page, total);
    }

    public async Task<GraphPage<GroupMembership>> GroupMemberships(Guid identityId, PageRequest page, CancellationToken ct)
    {
        var rows = new List<(Guid Id, int Depth)>();
        await using (var command = await session.CommandAsync(
            "select n.group_id, n.depth from core.nested_membership n join core.identities g on g.id = n.group_id where n.member_id = $1 and g.deleted_at is null",
            ct, identityId))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                rows.Add((reader.GetGuid(0), reader.GetInt32(1)));
            }
        }

        var refs = await IdentityRefsAsync(rows.Select(r => r.Id), ct);
        return Page(rows.Select(r => new GroupMembership(refs[r.Id], r.Depth)).OrderBy(m => m.Depth).ThenBy(m => m.Group.Name, StringComparer.OrdinalIgnoreCase).ToList(),
            page);
    }

    // ----- blast radius and reachable roots -----

    public async Task<BlastRadius?> BlastRadius(Guid identityId, BlastRadiusQuery query, CancellationToken ct)
    {
        var privileged = await session.ScalarAsync<bool?>("select coalesce(privileged, false) from core.identities where id = $1", ct, identityId);
        if (privileged is null)
        {
            return null;
        }

        // Counted in the database by everything the answer is broken down by; the sums are made here.
        var roots = new List<(string Kind, Guid Source, int Level, bool Broad, bool Direct, int Count)>();
        await using (var command = await ReachCommandAsync(identityId, new ReachableRootsFilter(DataSourceKinds: query.DataSourceKinds), true,
            "select kind, data_source_id, level, broad_via is not null, direct, count(*)::int from found group by 1, 2, 3, 4, 5 order by 1, 2, 3, 4, 5", ct))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                roots.Add((reader.GetString(0), reader.GetGuid(1), reader.GetInt32(2), reader.GetBoolean(3), reader.GetBoolean(4), reader.GetInt32(5)));
            }
        }

        int Level(RightsLevel level) => roots.Where(r => r.Level == (int)level).Sum(r => r.Count);
        var groups = await session.ScalarAsync<long[]>(
            "select array[count(*) filter (where depth = 1), count(*) filter (where depth > 1)] from core.nested_membership where member_id = $1", ct, identityId) ?? [0, 0];
        return new BlastRadius(
            roots.Sum(r => r.Count),
            roots.GroupBy(r => r.Kind).ToDictionary(g => g.Key, g => g.Sum(r => r.Count)),
            roots.GroupBy(r => r.Source).Select(g => new DataSourceRoots(g.Key, g.Sum(r => r.Count))).ToList(),
            new RightCounts(Level(RightsLevel.Read), Level(RightsLevel.Write), Level(RightsLevel.Full)),
            null,
            roots.Where(r => r.Broad).Sum(r => r.Count),
            roots.Where(r => r.Direct).Sum(r => r.Count),
            new GroupCounts((int)groups[0], (int)groups[1]),
            (int)await session.ScalarAsync<long>("select count(*) from core.edges where kind = 'manages' and from_id = $1 and valid_to is null", ct, identityId),
            (int)await session.ScalarAsync<long>("select count(*) from core.resources where owner_identity_id = $1 and deleted_at is null", ct, identityId),
            privileged.Value);
    }

    /// <summary>The roots in the identity's effective access (owned resources beneath a root are not roots), sorted by data source and path.</summary>
    public async Task<GraphPage<ReachableRoot>> ReachableRoots(Guid identityId, ReachableRootsFilter filter, PageRequest page, CancellationToken ct)
    {
        var (total, rows) = await ReachPageAsync(identityId, filter, true, "data_source_id, path collate \"C\", id", page, ct);
        return PageOf(rows.Select(r =>
        {
            var rights = AccessRights.Names(r.Mask);
            return new ReachableRoot(r.Resource.Id, r.Resource.DataSourceId, r.Resource.Kind, r.Resource.Path, rights,
                RightsLevel.From(rights).ToString().ToLowerInvariant(), r.BroadVia, r.Direct);
        }).ToList(), page, total);
    }

    // ----- reporting lines -----

    public async Task<GraphPage<ReportingLine>> ReportingLines(IReadOnlyList<Guid> dataSourceIds, PageRequest page, CancellationToken ct)
    {
        var lines = new List<ReportingLine>();
        await using (var command = await session.CommandAsync(
            """
            select i.id, e.from_id, i.display_name, i.attributes ->> 'department', i.attributes ->> 'jobTitle', i.email, i.data_source_id
            from core.edges e join core.identities i on i.id = e.to_id
            where e.kind = 'manages' and e.valid_to is null and e.to_kind = 'identity' and i.kind = 'user' and i.deleted_at is null
              and (cardinality($1::uuid[]) = 0 or i.data_source_id = any($1::uuid[]))
            order by i.display_name, i.id
            """, ct, dataSourceIds.ToArray()))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                string? S(int i) => reader.IsDBNull(i) ? null : reader.GetString(i);
                lines.Add(new ReportingLine(reader.GetGuid(0), reader.GetGuid(1), S(2), S(3), S(4), S(5), reader.IsDBNull(6) ? null : reader.GetGuid(6)));
            }
        }

        return Page(lines, page);
    }

    // ----- shared reads -----

    private static (int Number, int Size) Bounds(PageRequest? page)
    {
        var p = page ?? new PageRequest();
        return (Math.Max(1, p.Page), Math.Clamp(p.PageSize, 1, 500));
    }

    private static GraphPage<T> Page<T>(List<T> all, PageRequest? page)
    {
        var (number, size) = Bounds(page);
        return new GraphPage<T>(all.Skip((number - 1) * size).Take(size).ToList(), number, size, all.Count);
    }

    /// <summary>A page the database has already cut out.</summary>
    private static GraphPage<T> PageOf<T>(List<T> rows, PageRequest? page, long total)
    {
        var (number, size) = Bounds(page);
        return new GraphPage<T>(rows, number, size, total);
    }

    private async Task<List<Grant>> GrantsAsync(Guid resourceId, bool share, CancellationToken ct)
    {
        var grants = new List<Grant>();
        await using var command = await session.CommandAsync(
            """
            select e.from_id, i.kind, coalesce((i.attributes ->> 'broad')::bool, false), i.sid, coalesce(i.display_name, i.name), e.properties::text, e.valid_from
            from core.edges e join core.identities i on i.id = e.from_id
            where e.kind = 'has_permission' and e.to_id = $1 and e.valid_to is null and ($2 = (e.properties ->> 'source' = 'share'))
            """, ct, resourceId, share);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            grants.Add(new Grant(resourceId, reader.GetGuid(0), reader.GetString(1), reader.GetBoolean(2), reader.IsDBNull(3) ? null : reader.GetString(3),
                reader.GetString(4), JsonNode.Parse(reader.GetString(5))!.AsObject(), reader.GetFieldValue<DateTimeOffset>(6)));
        }

        return grants;
    }

    private Task<Guid?> ShareOfAsync(Guid resourceId, CancellationToken ct) => session.ScalarAsync<Guid?>(
        """
        with recursive up (id, parent_id, kind, d) as (
            select id, parent_id, kind, 0 from core.resources where id = $1
            union all
            select r.id, r.parent_id, r.kind, up.d + 1 from core.resources r join up on r.id = up.parent_id where up.d < 100
        )
        select id from up where kind = 'share' and d > 0 order by d limit 1
        """, ct, resourceId);

    private async Task<Guid[]> GroupsOfAsync(Guid identityId, CancellationToken ct) =>
        await session.ScalarAsync<Guid[]>("select coalesce(array_agg(group_id), '{}') from core.nested_membership where member_id = $1", ct, identityId) ?? [];

    /// <summary>Everyone and Authenticated Users: every member of a group is in both, so a group's share walk includes them.</summary>
    private async Task<Guid[]> BroadIdsAsync(CancellationToken ct) =>
        await session.ScalarAsync<Guid[]>(
            "select coalesce(array_agg(id), '{}') from core.identities where sid in ($1, $2) and kind = 'well_known' and data_source_id is null", ct,
            BroadClasses.Everyone, BroadClasses.AuthenticatedUsers) ?? [];

    private async Task<Dictionary<Guid, IdentityRef>> IdentityRefsAsync(IEnumerable<Guid> ids, CancellationToken ct)
    {
        var refs = new Dictionary<Guid, IdentityRef>();
        await using var command = await session.CommandAsync(
            "select id, name, display_name, kind, sid, data_source_id from core.identities where id = any($1::uuid[])", ct, ids.Distinct().ToArray());
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            refs[reader.GetGuid(0)] = new IdentityRef(reader.GetGuid(0), reader.GetString(1), reader.IsDBNull(2) ? null : reader.GetString(2), reader.GetString(3),
                reader.IsDBNull(4) ? null : reader.GetString(4), reader.IsDBNull(5) ? null : reader.GetGuid(5));
        }

        return refs;
    }
}

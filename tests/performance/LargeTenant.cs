using Lepide.Tests.Integration.Infrastructure;
using Npgsql;

namespace Lepide.Tests.Performance;

/// <summary>
/// Tenant A filled with made-up data at the size of BD-72: 100,000 directory objects (90,000 users, 5,000 computers, 5,000 groups) and a file
/// server with 100,000 permission roots. 90,000 roots are home folders under a Creator Owner tree, each with its own owner (the worst common
/// case of core-collection.md §9.9.3 step 5); 10,000 are department folders, owned by the administrators group, naming two or three groups of 20, 100 and 500 members.
/// The rows are written straight into the tables, as ingestion would leave them.
/// </summary>
public sealed class LargeTenant : ServerFixture, IAsyncLifetime
{
    public const int Users = 90_000;
    public const int Homes = 90_000;
    public const int Departments = 10_000;

    public Guid Source { get; } = Guid.Parse("01900000-0001-7000-8000-000000000001");

    async Task IAsyncLifetime.InitializeAsync()
    {
        await InitializeAsync();
        await using var connection = await TestInstallation.OpenAsSuperuserAsync(TenantA.DatabaseName);
        await using var command = new NpgsqlCommand(Seed, connection) { CommandTimeout = 600 };
        await command.ExecuteNonQueryAsync();

        // As autovacuum would have left the table by the time anybody reads it.
        await using var vacuum = new NpgsqlCommand("vacuum core.effective_access", connection) { CommandTimeout = 600 };
        await vacuum.ExecuteNonQueryAsync();

        // The load itself is written out before anything is timed.
        await using var checkpoint = new NpgsqlCommand("checkpoint", connection) { CommandTimeout = 600 };
        await checkpoint.ExecuteNonQueryAsync();
    }

    async Task IAsyncLifetime.DisposeAsync()
    {
        // Emptying the big table first stops a vacuum of it, which would keep the database from being dropped.
        await using (var connection = await TestInstallation.OpenAsSuperuserAsync(TenantA.DatabaseName))
        {
            await using var truncate = new NpgsqlCommand("truncate core.effective_access", connection);
            await truncate.ExecuteNonQueryAsync();
        }

        await DisposeAsync();
    }

    public static Guid Id(int kind, int n) => Guid.Parse($"01900000-{kind:x4}-7000-8000-{n:x12}");

    public static Guid User(int n) => Id(0x10, n);

    /// <summary>Groups 1 to 4000 have 20 members, 4001 to 4900 have 100, 4901 to 4990 have 500 and 4991 to 5000 have 1,000 (the most that is not broad).</summary>
    public static Guid Group(int n) => Id(0x12, n);

    public static Guid Home(int n) => Id(0x20, n);

    public static Guid Department(int n) => Id(0x21, n);

    private const string Seed =
        """
        -- The rows are consistent by construction: the reference checks and the indexes of the biggest table wait until it is filled.
        set local session_replication_role = replica;
        set local work_mem = '256MB';
        set local maintenance_work_mem = '512MB';
        create function pg_temp.pid(kind int, n bigint) returns uuid language sql immutable as
            $f$ select ('01900000-' || lpad(to_hex(kind), 4, '0') || '-7000-8000-' || lpad(to_hex(n), 12, '0'))::uuid $f$;

        insert into core.data_sources (id, kind, name, status) values
            (pg_temp.pid(1, 1), 'windows_file_server', 'fs01.lab.lepide.test', 'healthy'),
            (pg_temp.pid(1, 2), 'active_directory', 'lab.lepide.test', 'healthy');

        -- The two well-known principals, Domain Users (broad), users, computers and groups.
        insert into core.identities (id, data_source_id, source_key, kind, sid, name, attributes, first_seen_at, last_seen_at) values
            (pg_temp.pid(19, 1), null, 'wellknown:S-1-1-0', 'well_known', 'S-1-1-0', 'Everyone', '{"broad": true}', now(), now()),
            (pg_temp.pid(19, 2), null, 'wellknown:S-1-5-11', 'well_known', 'S-1-5-11', 'Authenticated Users', '{"broad": true}', now(), now()),
            (pg_temp.pid(19, 3), pg_temp.pid(1, 2), 'domain-users', 'well_known', 'S-1-5-21-1-2-3-513', 'Domain Users', '{"broad": true}', now(), now());
        insert into core.broad_classes (id, principal_ids) values
            (pg_temp.pid(20, 1), array[pg_temp.pid(19, 1), pg_temp.pid(19, 2), pg_temp.pid(19, 3)]),
            (pg_temp.pid(20, 2), array[pg_temp.pid(19, 1), pg_temp.pid(19, 2)]);
        insert into core.identities (id, data_source_id, source_key, kind, sid, name, enabled, broad_class_id, first_seen_at, last_seen_at)
        select pg_temp.pid(16, n), pg_temp.pid(1, 2), 'u-' || n, 'user', 'S-1-5-21-1-2-3-' || 100000 + n, 'user' || n, true, pg_temp.pid(20, 1), now(), now()
        from generate_series(1, 90000) n;
        insert into core.identities (id, data_source_id, source_key, kind, sid, name, enabled, broad_class_id, first_seen_at, last_seen_at)
        select pg_temp.pid(17, n), pg_temp.pid(1, 2), 'c-' || n, 'computer', 'S-1-5-21-1-2-3-' || 200000 + n, 'pc' || n, true, pg_temp.pid(20, 2), now(), now()
        from generate_series(1, 5000) n;
        insert into core.identities (id, data_source_id, source_key, kind, sid, name, first_seen_at, last_seen_at)
        select pg_temp.pid(18, n), pg_temp.pid(1, 2), 'g-' || n, 'group', 'S-1-5-21-1-2-3-' || 300000 + n, 'group' || n, now(), now()
        from generate_series(1, 5000) n;

        -- Members, spread over the users with a stride so that a group's members are not neighbours; the closure is the same set (depth 1).
        create temporary table members (group_id uuid, member_id uuid) on commit drop;
        insert into members
        select pg_temp.pid(18, g), pg_temp.pid(16, 1 + (g::bigint * 7919 + m * 104729::bigint) % 90000)
        from generate_series(1, 5000) g
        cross join lateral generate_series(1, case when g <= 4000 then 20 when g <= 4900 then 100 when g <= 4990 then 500 else 1000 end) m;
        insert into members select pg_temp.pid(19, 3), pg_temp.pid(16, n) from generate_series(1, 90000) n;
        insert into core.edges (id, kind, from_kind, from_id, to_kind, to_id, valid_from)
        select gen_random_uuid(), 'member_of', 'identity', member_id, 'identity', group_id, now() from members;
        insert into core.nested_membership (group_id, member_id, depth) select group_id, member_id, 1 from members;

        -- The share, its folder, the home folders and the department folders; every one is a permission root.
        insert into core.resources (id, data_source_id, source_key, kind, parent_id, path, name, permission_root_id, first_seen_at, last_seen_at) values
            (pg_temp.pid(34, 1), pg_temp.pid(1, 1), 'share:data', 'share', null, '\\fs01\Data', 'Data', pg_temp.pid(34, 1), now(), now()),
            (pg_temp.pid(34, 2), pg_temp.pid(1, 1), 'v:top', 'folder', pg_temp.pid(34, 1), '\\fs01\Data', 'Data', pg_temp.pid(34, 2), now(), now());
        insert into core.resources (id, data_source_id, source_key, kind, parent_id, path, name, owner_identity_id, permission_root_id, first_seen_at, last_seen_at)
        select pg_temp.pid(32, n), pg_temp.pid(1, 1), 'v:h' || n, 'folder', pg_temp.pid(34, 2), '\\fs01\Data\home' || n, 'home' || n, pg_temp.pid(16, n),
               pg_temp.pid(32, n), now(), now()
        from generate_series(1, 90000) n;
        insert into core.resources (id, data_source_id, source_key, kind, parent_id, path, name, owner_identity_id, permission_root_id, first_seen_at, last_seen_at)
        select pg_temp.pid(33, n), pg_temp.pid(1, 1), 'v:d' || n, 'folder', pg_temp.pid(34, 2), '\\fs01\Data\dept' || n, 'dept' || n, pg_temp.pid(18, 1), pg_temp.pid(33, n), now(), now()
        from generate_series(1, 10000) n;

        create temporary table grants (resource_id uuid, trustee uuid, ordinal int, mask bigint, source text) on commit drop;
        insert into grants values (pg_temp.pid(34, 1), pg_temp.pid(19, 1), 0, 2032127, 'share'), (pg_temp.pid(34, 2), pg_temp.pid(18, 1), 0, 2032127, 'acl');
        -- Home: full control for an administrators group of 20, modify for the owner. Department: a team of 20 and a department of 100;
        -- one in ten also a division of 500; three in ten also Domain Users read.
        insert into grants select pg_temp.pid(32, n), pg_temp.pid(18, 1), 0, 2032127, 'acl' from generate_series(1, 90000) n;
        insert into grants select pg_temp.pid(32, n), pg_temp.pid(16, n), 1, 1245631, 'acl' from generate_series(1, 90000) n;
        insert into grants select pg_temp.pid(33, n), pg_temp.pid(18, 1 + n % 4000), 0, 1245631, 'acl' from generate_series(1, 10000) n;
        insert into grants select pg_temp.pid(33, n), pg_temp.pid(18, 4001 + n % 900), 1, 1179817, 'acl' from generate_series(1, 10000) n;
        insert into grants select pg_temp.pid(33, n), pg_temp.pid(18, 4901 + (n / 10) % 90), 2, 1179785, 'acl' from generate_series(10, 10000, 10) n;
        insert into grants select pg_temp.pid(33, n), pg_temp.pid(19, 3), 3, 1179785, 'acl' from generate_series(1, 10000) n where n % 10 < 3;
        insert into core.edges (id, kind, from_kind, from_id, to_kind, to_id, valid_from, properties)
        select gen_random_uuid(), 'has_permission', 'identity', trustee, 'resource', resource_id, now(),
               jsonb_build_object('source', source, 'entryKey', trustee::text || ':A', 'ordinal', ordinal, 'rawMask', mask, 'allow', true, 'inherited', false,
                   'inheritanceFlags', 3, 'propagationFlags', 0, 'rights', '["read"]'::jsonb, 'appliesTo', '["this_folder", "subfolders", "files"]'::jsonb)
        from grants;

        -- What the refresh stores for them (about 3.1 million rows), so that both the refresh and the reads meet a full table.
        create temporary table later on commit drop as select indexrelid::regclass::text as name, pg_get_indexdef(indexrelid) as definition
        from pg_index where indrelid = 'core.effective_access'::regclass and not indisprimary;
        do $$ declare i record; begin for i in select * from pg_temp.later loop execute 'drop index ' || i.name; end loop; end $$;
        insert into core.effective_access (id, resource_id, identity_id, rights, mask, via, computed_at)
        select pg_temp.pid(48, row_number() over ()), g.resource_id, coalesce(m.member_id, g.trustee), '{read}', bit_or(g.mask),
               jsonb_build_object('paths', jsonb_agg(jsonb_build_object('entry', jsonb_build_object('resourceId', g.resource_id, 'trusteeId', g.trustee, 'rights', '["read"]'::jsonb,
                   'allow', true, 'inherited', false, 'ordinal', g.ordinal), 'groups', '[]'::jsonb, 'share', false))), now()
        from grants g left join members m on m.group_id = g.trustee
        where g.source = 'acl' and g.trustee <> pg_temp.pid(19, 3)
        group by g.resource_id, coalesce(m.member_id, g.trustee);
        insert into core.effective_access (id, resource_id, broad_signature, broad_class_ids, rights, mask, computed_at)
        select pg_temp.pid(49, row_number() over ()), resource_id, array[trustee],
               case when source = 'share' then array[pg_temp.pid(20, 1), pg_temp.pid(20, 2)] else array[pg_temp.pid(20, 1)] end, '{read}', mask, now()
        from grants where trustee in (pg_temp.pid(19, 1), pg_temp.pid(19, 3));
        do $$ declare i record; begin for i in select * from pg_temp.later loop execute i.definition; end loop; end $$;
        analyze core.effective_access, core.identities, core.edges, core.resources, core.nested_membership, core.broad_classes;
        """;
}

using Lepide.Tests.Integration.Infrastructure;
using static Lepide.Tests.Integration.Collection.CollectionSetup;

namespace Lepide.Tests.Integration.Collection;

/// <summary>
/// The server's side of a Windows file server source (core-collection.md §9.7.3 steps 3-5, §9.7.5, §9.9.3-§9.9.5, §9.14.1, §9.14.3):
/// <c>permissions</c> records become <c>has_permission</c> edges, permission roots, owners and the inheritance flag; local accounts stay in
/// their server; a renamed folder carries its descendants; a file event names its nearest folder.
/// </summary>
[Collection(DatabaseCollection.Name)]
public sealed class FileServerIngestionTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private const string Host = "fs01.corp.example.com";
    private const string Domain = "S-1-5-21-1111111111-2222222222-3333333333";
    private const string Machine = "S-1-5-21-7000000001-7000000002-7000000003";
    private const string Ann = Domain + "-1105";
    private const string Bob = Domain + "-1106";
    private const string FinanceModify = Domain + "-2201";

    private DateTimeOffset Now => server.Time.GetUtcNow();

    private Task<long> CountAsync(string sql, params object[] values) => TestUsers.Scalar<long>(server, server.TenantA, sql, values);

    private Task<T> ScalarAsync<T>(string sql, params object[] values) => TestUsers.Scalar<T>(server, server.TenantA, sql, values);

    private static object Share(string name, DateTimeOffset at) => new
    {
        op = "upsert", sourceKey = "share:" + name.ToLowerInvariant(), kind = "share", parentKey = (string?)null, path = $@"\\{Host}\{name}", name,
        attributes = new { localPath = $@"D:\{name}", remark = "" }, observedAt = at,
    };

    private static object Folder(string key, string parentKey, string path, string name, DateTimeOffset at, string? owner = null) => new
    {
        op = "upsert", sourceKey = key, kind = "folder", parentKey, path, name, ownerSid = owner, sizeBytes = 0, modifiedAt = at,
        attributes = new { localPath = "D:" + path[(Host.Length + 2)..], fileCount = 0, depth = path.Count(c => c == '\\') - 3, reparsePoint = false },
        observedAt = at,
    };

    private static object Entry(int ordinal, string sid, bool allow, long mask, string[] rights, bool inherited, int inheritance = 3, int propagation = 0) => new
    {
        ordinal,
        entryKey = $"{sid}:{(allow ? "A" : "D")}:{mask:x}:{inheritance}:{propagation}:{(inherited ? "I" : "E")}",
        trustee = new { sid },
        rights,
        rawMask = mask,
        inheritanceFlags = inheritance,
        propagationFlags = propagation,
        allow,
        inherited,
        appliesTo = new[] { "this_folder", "subfolders", "files" },
    };

    private static object Permissions(string key, string source, bool root, object[] entries, DateTimeOffset at, bool @protected = false, string? owner = null) => new
    {
        op = "replace", resourceKey = key, source, @protected, ownerSid = owner, permissionRoot = root, entries, observedAt = at,
    };

    /// <summary>A share <c>Finance</c>, its root folder, a child folder that is a root (it adds Bob) and a grandchild that is not.</summary>
    private async Task<(FakeCollector Collector, Guid Source)> FinanceTreeAsync(DateTimeOffset at)
    {
        var (collector, source) = await EnrolledWithSourceAsync(server, "windows_file_server");
        await StageAsync(collector, source, "resources", 1,
        [
            Share("Finance", at),
            Folder("v1:10", "share:finance", $@"\\{Host}\Finance", "Finance", at, Ann),
            Folder("v1:11", "v1:10", $@"\\{Host}\Finance\Payroll", "Payroll", at, Ann),
            Folder("v1:12", "v1:11", $@"\\{Host}\Finance\Payroll\2026", "2026", at, Ann),
        ]);
        await StageAsync(collector, source, "permissions", 1,
        [
            Permissions("share:finance", "share", true, [Entry(0, "S-1-1-0", true, 0x1F01FF, ["full_control"], false, 0)], at),
            Permissions("v1:10", "acl", true,
                [Entry(0, FinanceModify, true, 0x1301BF, ["modify"], false), Entry(1, "S-1-5-32-544", true, 0x1F01FF, ["full_control"], true)], at, owner: Ann),
            Permissions("v1:11", "acl", true,
                [Entry(0, Bob, true, 0x120089, ["read"], false), Entry(1, FinanceModify, true, 0x1301BF, ["modify"], true),
                 Entry(2, "S-1-5-32-544", true, 0x1F01FF, ["full_control"], true)], at, owner: Ann),
            Permissions("v1:12", "acl", false, [], at, owner: Bob),
        ]);
        await StateAsync(server, source);
        return (collector, source);
    }

    private Task<Guid> ResourceAsync(Guid source, string key) =>
        ScalarAsync<Guid>("select id from core.resources where data_source_id = $1 and source_key = $2", source, key);

    private Task<long> EdgesAsync(Guid resource, string source = "acl") => CountAsync(
        "select count(*) from core.edges where kind = 'has_permission' and to_id = $1 and properties ->> 'source' = $2 and valid_to is null", resource, source);

    [Fact]
    public async Task A_root_s_entries_become_has_permission_edges_with_their_properties_and_a_non_root_has_none()
    {
        var (collector, source) = await FinanceTreeAsync(Now.AddMinutes(-10));
        using var _ = collector;

        Assert.Equal(0L, await CountAsync("select count(*) from core.ingestion_batches where data_source_id = $1 and status <> 'processed'", source));
        var share = await ResourceAsync(source, "share:finance");
        var finance = await ResourceAsync(source, "v1:10");
        var payroll = await ResourceAsync(source, "v1:11");
        var year = await ResourceAsync(source, "v1:12");
        Assert.Equal(1L, await EdgesAsync(share, "share"));
        Assert.Equal(2L, await EdgesAsync(finance));
        Assert.Equal(3L, await EdgesAsync(payroll));
        Assert.Equal(0L, await EdgesAsync(year));

        // Every property of §9.9.3 step 5 is kept, inherited entries included.
        Assert.Equal("modify|1245631|3|0|true|true|1|subfolders", await ScalarAsync<string>(
            """
            select concat_ws('|', e.properties -> 'rights' ->> 0, e.properties ->> 'rawMask', e.properties ->> 'inheritanceFlags', e.properties ->> 'propagationFlags',
                             e.properties ->> 'allow', e.properties ->> 'inherited', e.properties ->> 'ordinal', e.properties -> 'appliesTo' ->> 1)
            from core.edges e join core.identities i on i.id = e.from_id
            where e.to_id = $1 and e.kind = 'has_permission' and i.sid = $2 and e.valid_to is null
            """, payroll, FinanceModify));
        Assert.Equal(1L, await CountAsync(
            "select count(*) from core.edges where to_id = $1 and kind = 'has_permission' and properties ->> 'entryKey' = $2 and valid_to is null",
            payroll, $"{Bob}:A:120089:3:0:E"));

        // Permission roots: a root is its own, a folder that is not one has its nearest root's.
        Assert.Equal(share, await ScalarAsync<Guid>("select permission_root_id from core.resources where id = $1", share));
        Assert.Equal(finance, await ScalarAsync<Guid>("select permission_root_id from core.resources where id = $1", finance));
        Assert.Equal(payroll, await ScalarAsync<Guid>("select permission_root_id from core.resources where id = $1", payroll));
        Assert.Equal(payroll, await ScalarAsync<Guid>("select permission_root_id from core.resources where id = $1", year));

        // The owner comes from the permissions record; protected sets attributes.inheritanceDisabled.
        Assert.Equal(Bob, await ScalarAsync<string>(
            "select i.sid from core.resources r join core.identities i on i.id = r.owner_identity_id where r.id = $1", year));
        Assert.Equal("false", await ScalarAsync<string>("select attributes ->> 'inheritanceDisabled' from core.resources where id = $1", finance));
    }

    [Fact]
    public async Task A_new_replace_closes_and_opens_only_the_entries_that_changed_and_publishes_each_change()
    {
        var (collector, source) = await FinanceTreeAsync(Now.AddMinutes(-30));
        using var _ = collector;
        var payroll = await ResourceAsync(source, "v1:11");
        var year = await ResourceAsync(source, "v1:12");
        var before = await ScalarAsync<Guid>(
            "select id from core.edges where to_id = $1 and kind = 'has_permission' and properties ->> 'entryKey' like $2 and valid_to is null", payroll, FinanceModify + ":%");

        // Bob's read becomes modify and inheritance is switched off; the other two entries stay as they were.
        await StageAsync(collector, source, "permissions", 2,
        [
            Permissions("v1:11", "acl", true,
                [Entry(0, Bob, true, 0x1301BF, ["modify"], false), Entry(1, FinanceModify, true, 0x1301BF, ["modify"], false),
                 Entry(2, "S-1-5-32-544", true, 0x1F01FF, ["full_control"], false)], Now.AddMinutes(-5), @protected: true, owner: Ann),
        ]);
        await StateAsync(server, source);

        Assert.Equal(3L, await EdgesAsync(payroll));
        Assert.Equal(1L, await CountAsync(
            "select count(*) from core.edges where to_id = $1 and kind = 'has_permission' and properties ->> 'entryKey' = $2 and valid_to is not null",
            payroll, $"{Bob}:A:120089:3:0:E"));
        Assert.Equal(1L, await CountAsync(
            "select count(*) from core.edges where to_id = $1 and kind = 'has_permission' and properties ->> 'entryKey' = $2 and valid_to is null",
            payroll, $"{Bob}:A:1301bf:3:0:E"));
        Assert.Equal("true", await ScalarAsync<string>("select attributes ->> 'inheritanceDisabled' from core.resources where id = $1", payroll));

        // The inherited entries became explicit: new entry keys, so the old edges closed and new ones opened.
        Assert.False(await ScalarAsync<bool>("select valid_to is null from core.edges where id = $1", before));
        // Three added when the tree arrived, then three closed and three opened.
        Assert.Equal(9L, await CountAsync(
            """
            select count(*) from core.outbox_events
            where type = 'core.permission.changed.v1' and payload -> 'data' ->> 'edgeKind' = 'has_permission' and payload -> 'data' ->> 'resourceId' = $1
            """, payroll.ToString()));

        // A folder stops being a root: its edges close and it takes its parent's root.
        await StageAsync(collector, source, "permissions", 3, [Permissions("v1:11", "acl", false, [], Now.AddMinutes(-2), owner: Ann)]);
        await StateAsync(server, source);
        Assert.Equal(0L, await EdgesAsync(payroll));
        var finance = await ResourceAsync(source, "v1:10");
        Assert.Equal(finance, await ScalarAsync<Guid>("select permission_root_id from core.resources where id = $1", payroll));
        Assert.Equal(finance, await ScalarAsync<Guid>("select permission_root_id from core.resources where id = $1", year));
    }

    [Fact]
    public async Task A_completed_permissions_scan_closes_the_entries_of_resources_it_did_not_send()
    {
        var (collector, source) = await FinanceTreeAsync(Now.AddHours(-2));
        using var _ = collector;
        var finance = await ResourceAsync(source, "v1:10");
        var payroll = await ResourceAsync(source, "v1:11");

        var run = Guid.CreateVersion7();
        await StageAsync(collector, source, "health", 1, [new { kind = "scan_started", scanRunId = run, scanKind = "permissions", observedAt = Now.AddMinutes(-30) }]);
        await StageAsync(collector, source, "permissions", 2,
        [
            Permissions("share:finance", "share", true, [Entry(0, "S-1-1-0", true, 0x1F01FF, ["full_control"], false, 0)], Now.AddMinutes(-25)),
            Permissions("v1:10", "acl", true,
                [Entry(0, FinanceModify, true, 0x1301BF, ["modify"], false), Entry(1, "S-1-5-32-544", true, 0x1F01FF, ["full_control"], true)], Now.AddMinutes(-25), owner: Ann),
        ], run);
        await StageAsync(collector, source, "health", 2,
        [
            new
            {
                kind = "scan_finished", scanRunId = run, scanKind = "permissions", outcome = "succeeded", complete = true,
                lastSequences = new Dictionary<string, long> { ["permissions"] = 2 }, observedAt = Now.AddMinutes(-20),
            },
        ]);
        await EventsAsync(server, source);
        await StateAsync(server, source);

        Assert.Equal("succeeded", await ScalarAsync<string>("select status from core.scan_runs where id = $1", run));
        Assert.Equal(2L, await EdgesAsync(finance));
        Assert.Equal(0L, await EdgesAsync(payroll));
    }

    [Fact]
    public async Task Local_accounts_stay_in_their_server_and_builtin_trustees_resolve_to_that_server_s_group()
    {
        var at = Now.AddMinutes(-10);
        var (collector, source) = await EnrolledWithSourceAsync(server, "windows_file_server");
        using var _ = collector;
        var other = await NewSourceAsync(server, server.TenantA, collector.CollectorId, "windows_file_server");
        // The tenant's well-known rows exist before any server sends its own local group with the same SID.
        await TestUsers.ExecOn(server, server.TenantA,
            """
            insert into core.identities (id, data_source_id, source_key, kind, sid, name, attributes, first_seen_at, last_seen_at)
            values (gen_random_uuid(), null, 'wellknown:S-1-5-32-545', 'well_known', 'S-1-5-32-545', 'BUILTIN\Users', '{"broad":true}', now(), now()),
                   (gen_random_uuid(), null, 'wellknown:S-1-5-32-544', 'well_known', 'S-1-5-32-544', 'BUILTIN\Administrators', '{}', now(), now())
            on conflict do nothing
            """);
        object Local(string sid, string kind, string name) => new { op = "upsert", sourceKey = sid, kind, sid, name, enabled = true, attributes = new { local = true }, observedAt = at };

        foreach (var (s, prefix) in new[] { (source, "a"), (other, "b") })
        {
            await StageAsync(collector, s, "identities", 1,
                [Local("S-1-5-32-544", "group", "Administrators"), Local("S-1-5-32-545", "group", "Users"), Local(Machine + "-513", "group", "None"),
                 Local(Machine + "-500", "user", prefix + "admin")]);
            await StageAsync(collector, s, "memberships", 1,
                [new { op = "replace", groupKey = "S-1-5-32-544", members = new object[] { new { sid = Machine + "-500" }, new { sid = FinanceModify } }, observedAt = at }]);
            await StageAsync(collector, s, "resources", 1, [Share("Data", at)]);
            await StageAsync(collector, s, "permissions", 1,
                [Permissions("share:data", "share", true, [Entry(0, "S-1-5-32-544", true, 0x1F01FF, ["full_control"], false, 0)], at)]);
            await StateAsync(server, s);
        }

        // Each server has its own BUILTIN\Administrators; the tenant's well-known BUILTIN\Users keeps its row and stays broad.
        Assert.Equal(1L, await CountAsync("select count(*) from core.identities where data_source_id = $1 and sid = 'S-1-5-32-544' and kind = 'group'", source));
        Assert.Equal(1L, await CountAsync("select count(*) from core.identities where data_source_id = $1 and sid = 'S-1-5-32-544' and kind = 'group'", other));
        Assert.True(await ScalarAsync<bool>(
            "select (attributes ->> 'broad')::bool from core.identities where sid = 'S-1-5-32-545' and kind = 'well_known' and data_source_id is null"));
        Assert.Equal(1L, await CountAsync("select count(*) from core.identities where sid = 'S-1-5-32-544' and kind = 'well_known' and data_source_id is null"));

        // A machine's local "None" group (RID 513) is not a domain's Domain Users.
        Assert.Equal("group|", await ScalarAsync<string>(
            "select kind || '|' || coalesce(attributes ->> 'broad', '') from core.identities where data_source_id = $1 and sid = $2", source, Machine + "-513"));

        // The trustee of each server's share entry is that server's own group, and local memberships are marked local.
        foreach (var s in new[] { source, other })
        {
            Assert.Equal(s, await ScalarAsync<Guid>(
                """
                select i.data_source_id from core.edges e join core.identities i on i.id = e.from_id join core.resources r on r.id = e.to_id
                where e.kind = 'has_permission' and e.valid_to is null and r.data_source_id = $1
                """, s));
            Assert.Equal(2L, await CountAsync(
                """
                select count(*) from core.edges e join core.identities g on g.id = e.to_id
                where e.kind = 'member_of' and e.valid_to is null and g.data_source_id = $1 and e.properties ->> 'origin' = 'local'
                """, s));
        }
    }

    [Fact]
    public async Task A_renamed_folder_carries_its_descendants_paths_and_a_file_event_names_its_nearest_folder()
    {
        var (collector, source) = await FinanceTreeAsync(Now.AddMinutes(-30));
        using var _ = collector;
        var payroll = await ResourceAsync(source, "v1:11");
        var year = await ResourceAsync(source, "v1:12");

        await StageAsync(collector, source, "resources", 2, [Folder("v1:11", "v1:10", $@"\\{Host}\Finance\Salaries", "Salaries", Now.AddMinutes(-20), Ann)]);
        await StateAsync(server, source);
        Assert.Equal($@"\\{Host}\Finance\Salaries\2026", await ScalarAsync<string>("select path from core.resources where id = $1", year));

        object FileEvent(string key, string kind, string path, string? sourceKey) => new
        {
            sourceEventId = "4663", occurredAt = Now.AddMinutes(-5), category = "file_activity", operation = "read", outcome = "success",
            actor = new { sid = Ann, name = @"CORP\ann" }, target = new { kind, sourceKey, path, name = path[(path.LastIndexOf('\\') + 1)..] },
            whereHost = Host, dedupeKey = key, sourceRecords = new[] { "1" }, extra = new { process = "explorer.exe" },
        };
        await StageAsync(collector, source, "events", 1,
        [
            FileEvent($"f1-{source:N}", "file", $@"\\{Host}\Finance\Salaries\2026\q1.xlsx", null),
            FileEvent($"f2-{source:N}", "folder", $@"\\{Host}\Finance\Salaries", "v1:11"),
            FileEvent($"f3-{source:N}", "file", $@"\\{Host}\Finance\Salaries2\x.txt", null),
        ]);
        await EventsAsync(server, source);

        Assert.Equal(year.ToString(), await ScalarAsync<string>(
            "select what -> 'extra' ->> 'folderResourceId' from auditor.audit_events where dedupe_key = $1", $"f1-{source:N}"));
        Assert.Equal("explorer.exe", await ScalarAsync<string>(
            "select what -> 'extra' ->> 'process' from auditor.audit_events where dedupe_key = $1", $"f1-{source:N}"));
        Assert.Equal(payroll + "|" + payroll, await ScalarAsync<string>(
            "select target_resource_id || '|' || (what -> 'extra' ->> 'folderResourceId') from auditor.audit_events where dedupe_key = $1", $"f2-{source:N}"));

        // A path that only starts with a folder's name is not under it: the nearest folder is the share's root.
        Assert.Equal((await ResourceAsync(source, "v1:10")).ToString(), await ScalarAsync<string>(
            "select what -> 'extra' ->> 'folderResourceId' from auditor.audit_events where dedupe_key = $1", $"f3-{source:N}"));
    }
}

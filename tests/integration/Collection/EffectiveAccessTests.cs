using Lepide.Tests.Integration.Infrastructure;
using static Lepide.Tests.Integration.Collection.CollectionSetup;

namespace Lepide.Tests.Integration.Collection;

/// <summary>
/// Effective access of permission roots (core-collection.md §9.14.4, §9.14.5), end to end from collected records: the worked examples of
/// §9.14.4 built from a directory source and a file server source, refreshed by <c>core.graph.refresh_effective_access</c>, and kept current
/// after a membership change.
/// </summary>
[Collection(DatabaseCollection.Name)]
public sealed class EffectiveAccessTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private const string RefreshJob = "core.graph.refresh_effective_access";
    private const string Host = "fs01.lab.lepide.test";

    private DateTimeOffset Now => server.Time.GetUtcNow();

    private Task<T> ScalarAsync<T>(string sql, params object[] values) => TestUsers.Scalar<T>(server, server.TenantA, sql, values);

    private sealed record Lab(FakeCollector Collector, Guid Directory, Guid Files, string Domain);

    /// <summary>The users, groups and folders of the worked examples, ingested and refreshed.</summary>
    private async Task<Lab> BuildAsync()
    {
        var at = Now.AddMinutes(-30);
        var (collector, directory) = await EnrolledWithSourceAsync(server);
        var files = await NewSourceAsync(server, server.TenantA, collector.CollectorId, "windows_file_server");
        var domain = $"S-1-5-21-{Random.Shared.Next(100_000_000, 999_999_999)}-{Random.Shared.Next(100_000_000, 999_999_999)}-1";
        object User(string name, int rid, string kind = "user") =>
            new { op = "upsert", sourceKey = "guid-" + name, kind, sid = $"{domain}-{rid}", name, enabled = true, observedAt = at };
        object Group(string name, int rid) => new { op = "upsert", sourceKey = "guid-" + name, kind = "group", sid = $"{domain}-{rid}", name, observedAt = at };
        object Members(string group, params string[] members) =>
            new { op = "replace", groupKey = "guid-" + group, members = members.Select(m => new { sourceKey = "guid-" + m }).ToArray(), observedAt = at };

        await StageAsync(collector, directory, "identities", 1,
        [
            User("ann", 1101), User("okafor", 1102), User("dsilva", 1103), User("comp1", 1104, "computer"),
            Group("Domain Users", 513), Group("Finance-All", 2001), Group("Payroll-Team", 2002),
        ]);
        await StageAsync(collector, directory, "memberships", 1,
        [
            Members("Domain Users", "ann", "okafor", "dsilva"), Members("Finance-All", "ann"), Members("Payroll-Team", "ann", "okafor"),
        ]);
        await StateAsync(server, directory);

        object Folder(string key, string parent, string name) => new
        {
            op = "upsert", sourceKey = key, kind = "folder", parentKey = parent, path = parent == "share:finance" ? $@"\\{Host}\Finance" : $@"\\{Host}\Finance\{name}",
            name, observedAt = at,
        };
        object Entry(int ordinal, string sid, bool allow, long mask) => new
        {
            ordinal, entryKey = $"{sid}:{(allow ? "A" : "D")}:{mask:x}:3:0:E", trustee = new { sid }, rights = Array.Empty<string>(), rawMask = mask,
            inheritanceFlags = 3, propagationFlags = 0, allow, inherited = false, appliesTo = new[] { "this_folder", "subfolders", "files" },
        };
        object Acl(string key, string source, params object[] entries) =>
            new { op = "replace", resourceKey = key, source, @protected = true, permissionRoot = true, entries, observedAt = at };

        await StageAsync(collector, files, "resources", 1,
        [
            new { op = "upsert", sourceKey = "share:finance", kind = "share", path = $@"\\{Host}\Finance", name = "Finance", observedAt = at },
            Folder("v:1", "share:finance", "Finance"), Folder("v:2", "v:1", "Payroll"), Folder("v:3", "v:1", "Public"), Folder("v:4", "v:1", "Notices"),
        ]);
        await StageAsync(collector, files, "permissions", 1,
        [
            Acl("share:finance", "share", Entry(0, "S-1-1-0", true, 0x1F01FF)),
            Acl("v:1", "acl", Entry(0, $"{domain}-2001", true, 0x1301BF), Entry(1, $"{domain}-513", true, 0x120089)),
            Acl("v:2", "acl", Entry(0, $"{domain}-1102", false, 0x116), Entry(1, $"{domain}-2002", true, 0x1301BF)),
            Acl("v:3", "acl", Entry(0, $"{domain}-1102", false, 0x1F01FF), Entry(1, $"{domain}-513", true, 0x1301BF)),
            Acl("v:4", "acl", Entry(0, $"{domain}-513", false, 0x116), Entry(1, "S-1-5-11", true, 0x1301BF)),
        ]);
        await StateAsync(server, files);
        await RunLaneAsync(server, RefreshJob, files);
        return new Lab(collector, directory, files, domain);
    }

    /// <summary>The identity's own row on the root, else the signature row covering its broad class; "-" when neither exists.</summary>
    private Task<string> AccessAsync(Lab lab, string folderKey, string user) => ScalarAsync<string>(
        """
        with r as (select id from core.resources where data_source_id = $1 and source_key = $2),
             i as (select id, broad_class_id from core.identities where data_source_id = $3 and source_key = $4)
        select coalesce(
            (select 'own:' || array_to_string(e.rights, ',') from core.effective_access e, r, i where e.resource_id = r.id and e.identity_id = i.id),
            (select 'broad:' || array_to_string(e.rights, ',') from core.effective_access e, r, i
             where e.resource_id = r.id and e.identity_id is null and i.broad_class_id = any(e.broad_class_ids)),
            '-')
        """, lab.Files, folderKey, lab.Directory, "guid-" + user);

    [Fact]
    public async Task The_worked_examples_store_one_row_per_named_identity_and_one_per_broad_signature()
    {
        var lab = await BuildAsync();
        using var _ = lab.Collector;

        // Example 1, Finance: ann through Finance-All; everyone else in Domain Users through the signature row; the computer has nothing.
        Assert.Equal("own:modify", await AccessAsync(lab, "v:1", "ann"));
        Assert.Equal("broad:read", await AccessAsync(lab, "v:1", "dsilva"));
        Assert.Equal("broad:read", await AccessAsync(lab, "v:1", "okafor"));
        Assert.Equal("-", await AccessAsync(lab, "v:1", "comp1"));
        Assert.Equal(1L, await ScalarAsync<long>(
            "select count(*) from core.effective_access e join core.resources r on r.id = e.resource_id where r.data_source_id = $1 and r.source_key = 'v:1' and e.identity_id is null",
            lab.Files));

        // Example 1, Payroll: the deny before the group's Modify leaves okafor read, execute, delete; no broad row.
        Assert.Equal("own:modify", await AccessAsync(lab, "v:2", "ann"));
        Assert.Equal("own:delete,read,execute", await AccessAsync(lab, "v:2", "okafor"));
        Assert.Equal("-", await AccessAsync(lab, "v:2", "dsilva"));

        // Example 2, Public: okafor's own row holds no rights and wins over the signature row.
        Assert.Equal("own:", await AccessAsync(lab, "v:3", "okafor"));
        Assert.Equal("broad:modify", await AccessAsync(lab, "v:3", "dsilva"));

        // Example 3, Notices: domain users end with read, execute, delete; the computer account keeps modify.
        Assert.Equal("broad:delete,read,execute", await AccessAsync(lab, "v:4", "dsilva"));
        Assert.Equal("broad:modify", await AccessAsync(lab, "v:4", "comp1"));

        // Only roots have rows, and the queue is empty after the run.
        Assert.Equal(0L, await ScalarAsync<long>("select count(*) from core.effective_access_queue"));
        Assert.Equal(1L, await ScalarAsync<long>(
            "select count(*) from core.outbox_events where type = 'core.effective_access.refreshed.v1' and payload -> 'data' -> 'resourceIds' @> jsonb_build_array($1::text)",
            (await ScalarAsync<Guid>("select id from core.resources where data_source_id = $1 and source_key = 'v:2'", lab.Files)).ToString()));
    }

    [Fact]
    public async Task A_membership_change_queues_the_roots_that_name_the_group_and_the_next_run_brings_them_up_to_date()
    {
        var lab = await BuildAsync();
        using var _ = lab.Collector;

        await StageAsync(lab.Collector, lab.Directory, "memberships", 2,
            [new { op = "remove", groupKey = "guid-Payroll-Team", member = new { sourceKey = "guid-okafor" }, observedAt = Now.AddMinutes(-5) }]);
        await StateAsync(server, lab.Directory);
        Assert.Equal(1L, await ScalarAsync<long>(
            "select count(*) from core.effective_access_queue q join core.resources r on r.id = q.resource_id where r.data_source_id = $1 and r.source_key = 'v:2'",
            lab.Files));

        await RunLaneAsync(server, RefreshJob, lab.Files);

        // okafor is still named by the deny entry, so their row stays, with nothing in it.
        Assert.Equal("own:", await AccessAsync(lab, "v:2", "okafor"));
        Assert.Equal("own:modify", await AccessAsync(lab, "v:2", "ann"));
    }
}

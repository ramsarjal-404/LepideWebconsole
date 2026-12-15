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

    private DateTimeOffset Now => server.Time.GetUtcNow();

    private Task<T> ScalarAsync<T>(string sql, params object[] values) => TestUsers.Scalar<T>(server, server.TenantA, sql, values);

    /// <summary>The identity's own row on the root, else the signature row covering its broad class; "-" when neither exists.</summary>
    private Task<string> AccessAsync(GraphLab lab, string folderKey, string user) => ScalarAsync<string>(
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
        var lab = await GraphLab.BuildAsync(server);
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
        var lab = await GraphLab.BuildAsync(server);
        using var _ = lab.Collector;

        await StageAsync(lab.Collector, lab.Directory, "memberships", 2,
            [new { op = "remove", groupKey = "guid-Payroll-Team", member = new { sourceKey = "guid-okafor" }, observedAt = Now.AddMinutes(-5) }]);
        await StateAsync(server, lab.Directory);
        Assert.Equal(1L, await ScalarAsync<long>(
            "select count(*) from core.effective_access_queue q join core.resources r on r.id = q.resource_id where r.data_source_id = $1 and r.source_key = 'v:2'",
            lab.Files));

        await RunLaneAsync(server, GraphLab.RefreshJob, lab.Files);

        // okafor is still named by the deny entry, so their row stays, with nothing in it.
        Assert.Equal("own:", await AccessAsync(lab, "v:2", "okafor"));
        Assert.Equal("own:modify", await AccessAsync(lab, "v:2", "ann"));
    }
}

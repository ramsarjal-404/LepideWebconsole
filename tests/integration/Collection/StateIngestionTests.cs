using Lepide.Tests.Integration.Infrastructure;
using static Lepide.Tests.Integration.Collection.CollectionSetup;

namespace Lepide.Tests.Integration.Collection;

/// <summary>The state lane (core-collection.md §9.7.3, §9.7.5, §9.14.2): TC-COLL-06d, TC-COLL-15, TC-COLL-16.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class StateIngestionTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private DateTimeOffset Now => server.Time.GetUtcNow();

    private Task<long> CountAsync(string sql, params object[] values) => TestUsers.Scalar<long>(server, server.TenantA, sql, values);

    private static object User(int i, DateTimeOffset at) => new
    {
        op = "upsert",
        sourceKey = $"guid-u{i}",
        kind = "user",
        sid = $"S-1-5-21-7777777777-8888888888-9999999999-{10_000 + i}",
        name = $"u{i}",
        upn = $"u{i}@corp.example.com",
        enabled = true,
        observedAt = at,
    };

    private static object Group(string key, DateTimeOffset at) => new { op = "upsert", sourceKey = key, kind = "group", name = key, observedAt = at };

    private static object Finished(Guid run, DateTimeOffset at, string outcome, bool complete, long throughIdentities) =>
        new { kind = "scan_finished", scanRunId = run, scanKind = "identities", outcome, complete, lastSequences = new Dictionary<string, long> { ["identities"] = throughIdentities }, observedAt = at };

    private static object Started(Guid run, DateTimeOffset at) => new { kind = "scan_started", scanRunId = run, scanKind = "identities", observedAt = at };

    [Fact]
    public async Task TC_COLL_06d_a_state_batch_with_a_malformed_record_is_rejected_and_kept()
    {
        var (collector, source) = await EnrolledWithSourceAsync(server);
        using var _ = collector;
        var batch = await StageAsync(collector, source, "identities", 1, [User(1, Now), new { op = "upsert", sourceKey = "guid-x" }, User(2, Now)]);

        await StateAsync(server, source);

        Assert.Equal("rejected", await TestUsers.Scalar<string>(server, server.TenantA, "select status from core.ingestion_batches where batch_id = $1", batch));
        Assert.Equal(1L, await CountAsync("select count(*) from core.ingestion_batch_payloads where batch_id = $1", batch));
        Assert.Equal(0L, await CountAsync("select count(*) from core.identities where data_source_id = $1", source));
        Assert.Equal(1L, await CountAsync("select count(*) from core.source_health_events where data_source_id = $1 and kind = 'ingestion_failed' and cleared_at is null", source));

        // The lane continues with the next batch.
        await StageAsync(collector, source, "identities", 2, [User(3, Now)]);
        await StateAsync(server, source);
        Assert.Equal(1L, await CountAsync("select count(*) from core.identities where data_source_id = $1", source));
    }

    /// <summary>A source with 1,000 identities seen two hours ago, ready for a scan.</summary>
    private async Task<(FakeCollector Collector, Guid Source)> SourceWithThousandAsync()
    {
        var (collector, source) = await EnrolledWithSourceAsync(server);
        await StageAsync(collector, source, "identities", 1, Enumerable.Range(1, 1000).Select(i => User(i, Now.AddHours(-2))).ToArray());
        await StateAsync(server, source);
        Assert.Equal(1000L, await CountAsync("select count(*) from core.identities where data_source_id = $1 and deleted_at is null", source));
        return (collector, source);
    }

    private Task<string> RunStatusAsync(Guid run) =>
        TestUsers.Scalar<string>(server, server.TenantA, "select status || coalesce(':' || (error ->> 'code'), '') from core.scan_runs where id = $1", run);

    [Fact]
    public async Task TC_COLL_15_a_scan_deletes_only_when_it_completed_and_after_every_named_batch_is_processed()
    {
        // (1) A full scan that omits 40% of 1,000 identities: nothing deleted, scan_suspicious_deletion.
        var (collector, source) = await SourceWithThousandAsync();
        using var _ = collector;
        var run = Guid.CreateVersion7();
        await StageAsync(collector, source, "health", 1, [Started(run, Now.AddHours(-1))]);
        await StageAsync(collector, source, "identities", 2, Enumerable.Range(1, 600).Select(i => User(i, Now.AddMinutes(-30))).ToArray(), run);
        await StageAsync(collector, source, "health", 2, [Finished(run, Now.AddMinutes(-20), "succeeded", true, 2)]);
        await EventsAsync(server, source);
        await StateAsync(server, source);
        Assert.Equal("failed:scan.suspicious_deletion", await RunStatusAsync(run));
        Assert.Equal(1000L, await CountAsync("select count(*) from core.identities where data_source_id = $1 and deleted_at is null", source));
        Assert.Equal(1L, await CountAsync("select count(*) from core.source_health_events where data_source_id = $1 and kind = 'scan_suspicious_deletion' and cleared_at is null", source));

        // (2) A failed scan and (3) an incomplete one delete nothing.
        var failed = Guid.CreateVersion7();
        await StageAsync(collector, source, "health", 3, [Started(failed, Now.AddMinutes(-15))]);
        await StageAsync(collector, source, "identities", 3, [User(1, Now.AddMinutes(-14))], failed);
        await StageAsync(collector, source, "health", 4, [Finished(failed, Now.AddMinutes(-13), "failed", false, 3)]);
        var incomplete = Guid.CreateVersion7();
        await StageAsync(collector, source, "health", 5, [Started(incomplete, Now.AddMinutes(-12))]);
        await StageAsync(collector, source, "identities", 4, [User(1, Now.AddMinutes(-11))], incomplete);
        await StageAsync(collector, source, "health", 6, [Finished(incomplete, Now.AddMinutes(-10), "succeeded", false, 4)]);
        await StateAsync(server, source);
        await EventsAsync(server, source);
        Assert.Equal("failed", await RunStatusAsync(failed));
        Assert.Equal("failed", await RunStatusAsync(incomplete));
        Assert.Equal(1000L, await CountAsync("select count(*) from core.identities where data_source_id = $1 and deleted_at is null", source));

        // (4) The finish marker is processed while the scan's state batch is still staged: the run stays running until it is processed.
        var last = Guid.CreateVersion7();
        await StageAsync(collector, source, "health", 7, [Started(last, Now.AddMinutes(-5))]);
        await StageAsync(collector, source, "identities", 5, Enumerable.Range(1, 997).Select(i => User(i, Now.AddMinutes(-4))).ToArray(), last);
        await StageAsync(collector, source, "health", 8, [Finished(last, Now.AddMinutes(-3), "succeeded", true, 5)]);
        await EventsAsync(server, source);
        Assert.Equal("running", await RunStatusAsync(last));
        Assert.Equal(1000L, await CountAsync("select count(*) from core.identities where data_source_id = $1 and deleted_at is null", source));

        await StateAsync(server, source);
        Assert.Equal("succeeded", await RunStatusAsync(last));
        Assert.Equal(997L, await CountAsync("select count(*) from core.identities where data_source_id = $1 and deleted_at is null", source));
        Assert.Equal(1L, await CountAsync(
            "select count(*) from core.outbox_events where type = 'core.scan.completed.v1' and payload -> 'data' ->> 'scanRunId' = $1 and (payload -> 'data' -> 'counts' ->> 'deleted')::int = 3",
            last.ToString()));
    }

    private Task<long> ClosureDifferenceAsync(Guid source) => CountAsync(
        """
        with recursive walk (g, m, d, path) as (
            select e.to_id, e.from_id, 1, array[e.to_id, e.from_id]
            from core.edges e join core.identities i on i.id = e.to_id
            where e.kind = 'member_of' and e.valid_to is null and i.data_source_id = $1
            union all
            select w.g, e.from_id, w.d + 1, w.path || e.from_id
            from walk w join core.edges e on e.kind = 'member_of' and e.valid_to is null and e.to_id = w.m
            where not e.from_id = any(w.path)
        ),
        expected as (select g, m, min(d) as d from walk where g <> m group by g, m),
        actual as (select n.group_id as g, n.member_id as m, n.depth as d from core.nested_membership n join core.identities i on i.id = n.group_id
                   where i.data_source_id = $1)
        select count(*) from ((select * from expected except select * from actual) union all (select * from actual except select * from expected)) x
        """, source);

    private static object Add(string group, string member, DateTimeOffset at) => new { op = "add", groupKey = group, member = new { sourceKey = member }, observedAt = at };

    private static object Remove(string group, string member, DateTimeOffset at) => new { op = "remove", groupKey = group, member = new { sourceKey = member }, observedAt = at };

    [Fact]
    public async Task TC_COLL_16_the_incremental_closure_equals_a_full_rebuild_after_every_step()
    {
        var (collector, source) = await EnrolledWithSourceAsync(server);
        using var _ = collector;
        var t = Now;
        var groups = Enumerable.Range(1, 7).Select(i => Group($"g{i}", t)).Concat([Group("ca", t), Group("cb", t)]).ToList();
        await StageAsync(collector, source, "identities", 1, [.. groups, User(1, t), User(2, t)]);
        await StateAsync(server, source);
        long sequence = 0;

        async Task StepAsync(params object[] records)
        {
            await StageAsync(collector, source, "memberships", ++sequence, records);
            await StateAsync(server, source);
            Assert.Equal(0L, await ClosureDifferenceAsync(source));
        }

        // A chain seven deep: u1 in g7, g7 in g6, ..., g2 in g1.
        await StepAsync([Add("g7", "guid-u1", t), .. Enumerable.Range(2, 6).Select(i => Add($"g{i - 1}", $"g{i}", t))]);
        Assert.Equal(7, await TestUsers.Scalar<int>(server, server.TenantA,
            "select n.depth from core.nested_membership n join core.identities g on g.id = n.group_id join core.identities m on m.id = n.member_id where g.source_key = 'g1' and m.source_key = 'guid-u1' and g.data_source_id = $1",
            source));

        // A circular nesting, with a user inside it, joined to the chain.
        await StepAsync(Add("ca", "cb", t), Add("cb", "ca", t), Add("cb", "guid-u2", t), Add("g3", "ca", t));

        // Remove an edge in the middle of the chain, then put it back.
        await StepAsync(Remove("g3", "g4", t));
        Assert.Equal(0L, await CountAsync(
            "select count(*) from core.nested_membership n join core.identities g on g.id = n.group_id join core.identities m on m.id = n.member_id where g.source_key = 'g1' and m.source_key = 'guid-u1' and g.data_source_id = $1",
            source));
        await StepAsync(Add("g3", "g4", t));

        // Delete an identity in the middle of the chain.
        await StageAsync(collector, source, "identities", 2, [new { op = "delete", sourceKey = "g5", observedAt = t }]);
        await StateAsync(server, source);
        Assert.Equal(0L, await ClosureDifferenceAsync(source));
        Assert.Equal(0L, await CountAsync(
            "select count(*) from core.nested_membership n join core.identities i on i.id in (n.group_id, n.member_id) where i.source_key = 'g5' and i.data_source_id = $1", source));
        Assert.Equal(0L, await CountAsync(
            "select count(*) from core.edges e join core.identities i on i.id in (e.from_id, e.to_id) where i.source_key = 'g5' and i.data_source_id = $1 and e.valid_to is null", source));
    }
}

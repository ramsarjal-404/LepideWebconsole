using System.Text.Json;
using Lepide.Tests.Integration.Infrastructure;
using static Lepide.Tests.Integration.Collection.CollectionSetup;

namespace Lepide.Tests.Integration.Collection;

/// <summary>The events lane (core-collection.md §9.7.3): TC-COLL-06 (a, b, c, f), TC-COLL-31 and the events part of TC-COLL-33.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class IngestionTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private const string AdminSid = "S-1-5-21-1111111111-2222222222-3333333333-1105";

    private DateTimeOffset Now => server.Time.GetUtcNow();

    private static object Event(string key, DateTimeOffset at, string operation = "modify", object? actor = null, string category = "directory_change") => new
    {
        sourceEventId = key,
        occurredAt = at,
        category,
        operation,
        outcome = "success",
        actor = actor ?? new { sid = AdminSid, name = "CORP\\a.admin" },
        target = new { kind = "user", sourceKey = "guid-j-doe", name = "j.doe", @class = "user" },
        what = new[] { new { attribute = "description", old = "a", @new = "b" } },
        whereHost = "dc01.corp.example.com",
        dedupeKey = key,
        sourceRecords = new[] { key },
        extra = new { },
    };

    private Task<long> CountAsync(string sql, params object[] values) => TestUsers.Scalar<long>(server, server.TenantA, sql, values);

    private Task<string> StatusOfAsync(Guid batchId) =>
        TestUsers.Scalar<string>(server, server.TenantA, "select status || coalesce(':' || stuck_reason, '') from core.ingestion_batches where batch_id = $1", batchId);

    [Fact]
    public async Task TC_COLL_06a_a_malformed_record_and_one_two_months_ahead_are_quarantined_alone()
    {
        var (collector, source) = await EnrolledWithSourceAsync(server);
        using var _ = collector;
        var records = Enumerable.Range(1, 100).Select(i => (object)Event($"k{i:D3}-{source:N}", Now.AddMinutes(-i))).ToArray();
        records[9] = "{\"sourceEventId\":\"bad\",\u0000 not json";
        records[49] = Event($"k050-{source:N}", Now.AddMonths(2));
        var batch = await StageAsync(collector, source, "events", 1, records);

        await EventsAsync(server, source);

        Assert.Equal("processed", await StatusOfAsync(batch));
        Assert.Equal(98L, await CountAsync("select count(*) from auditor.audit_events where data_source_id = $1", source));
        Assert.Equal("10:schema_invalid,50:time_in_future", await TestUsers.Scalar<string>(server, server.TenantA,
            "select string_agg(ordinal || ':' || reason, ',' order by ordinal) from core.ingestion_quarantine where batch_id = $1", batch));
        Assert.True(await TestUsers.Scalar<bool>(server, server.TenantA,
            "select position('\\x00'::bytea in raw_record) > 0 from core.ingestion_quarantine where batch_id = $1 and ordinal = 10", batch));
        Assert.Equal(0L, await CountAsync("select count(*) from core.ingestion_batch_payloads where batch_id = $1", batch));
        Assert.Equal("warning:2", await TestUsers.Scalar<string>(server, server.TenantA,
            "select severity || ':' || (data ->> 'count') from core.source_health_events where data_source_id = $1 and kind = 'events_quarantined' and cleared_at is null", source));
    }

    [Fact]
    public async Task TC_COLL_06f_a_record_the_sink_refuses_is_quarantined_with_the_sinks_reason()
    {
        var (collector, source) = await EnrolledWithSourceAsync(server);
        using var _ = collector;
        var batch = await StageAsync(collector, source, "events", 1,
            [Event($"a-{source:N}", Now.AddMinutes(-3)), Event($"b-{source:N}", Now.AddMinutes(-2), "teleport"), Event($"c-{source:N}", Now.AddMinutes(-1))]);

        await EventsAsync(server, source);

        Assert.Equal("processed", await StatusOfAsync(batch));
        Assert.Equal(2L, await CountAsync("select count(*) from auditor.audit_events where data_source_id = $1", source));
        var detail = JsonDocument.Parse(await TestUsers.Scalar<string>(server, server.TenantA,
            "select detail::text from core.ingestion_quarantine where batch_id = $1 and reason = 'sink_refused' and ordinal = 2", batch)).RootElement;
        Assert.Equal("unknown_operation", detail.GetProperty("reason").GetString());
        Assert.False(string.IsNullOrEmpty(detail.GetProperty("message").GetString()));
    }

    [Fact]
    public async Task TC_COLL_06b_a_batch_the_store_cannot_take_stays_staged_and_is_retried_until_it_is_stored()
    {
        var (collector, source) = await EnrolledWithSourceAsync(server);
        using var _ = collector;
        var batch = await StageAsync(collector, source, "events", 1, [Event($"x-{source:N}", Now.AddMinutes(-2)), Event($"y-{source:N}", Now.AddMinutes(-1))]);
        // Every role that may insert is revoked and restored, so the test does not depend on which one the grants query lists first.
        var grantees = (await TestUsers.Scalar<string>(server, server.TenantA,
            "select string_agg(distinct grantee, ',') from information_schema.role_table_grants where table_schema = 'auditor' and table_name = 'audit_events' and privilege_type = 'INSERT'"))
            .Split(',');
        foreach (var grantee in grantees)
        {
            await TestUsers.ExecOn(server, server.TenantA, $"revoke insert on auditor.audit_events from \"{grantee}\"");
        }

        try
        {
            for (var attempt = 1; attempt <= 3; attempt++)
            {
                await EventsAsync(server, source);
                Assert.Equal("staged", await StatusOfAsync(batch));
                Assert.Equal(attempt, await TestUsers.Scalar<int>(server, server.TenantA, "select attempts from core.ingestion_batches where batch_id = $1", batch));
                Assert.Equal(attempt >= 3 ? 1L : 0L, await CountAsync(
                    "select count(*) from core.source_health_events where data_source_id = $1 and kind = 'ingestion_failed' and cleared_at is null", source));
                // The retry waits 1, 2, 4 minutes; the test makes it due now rather than moving the shared clock.
                await TestUsers.ExecOn(server, server.TenantA, "update core.ingestion_batches set next_attempt_at = null where batch_id = $1", batch);
            }

            Assert.Equal(1L, await CountAsync("select count(*) from core.ingestion_batch_payloads where batch_id = $1", batch));
        }
        finally
        {
            foreach (var grantee in grantees)
            {
                await TestUsers.ExecOn(server, server.TenantA, $"grant insert on auditor.audit_events to \"{grantee}\"");
            }
        }

        await EventsAsync(server, source);
        Assert.Equal("processed", await StatusOfAsync(batch));
        Assert.Equal(2L, await CountAsync("select count(*) from auditor.audit_events where data_source_id = $1", source));
        Assert.Equal(0L, await CountAsync("select count(*) from core.source_health_events where data_source_id = $1 and kind = 'ingestion_failed' and cleared_at is null", source));
    }

    [Fact]
    public async Task TC_COLL_06c_a_batch_corrupted_in_storage_stays_staged_and_is_marked_stuck()
    {
        var (collector, source) = await EnrolledWithSourceAsync(server);
        using var _ = collector;
        var batch = await StageAsync(collector, source, "events", 1, [Event($"s-{source:N}", Now.AddMinutes(-1))]);
        await TestUsers.ExecOn(server, server.TenantA, "update core.ingestion_batch_payloads set payload = '\\x1f8b0000dead'::bytea where batch_id = $1", batch);

        await EventsAsync(server, source);
        await EventsAsync(server, source);

        Assert.Equal("staged:undecodable", await StatusOfAsync(batch));
        Assert.Equal(1L, await CountAsync("select count(*) from core.ingestion_batch_payloads where batch_id = $1", batch));
        Assert.Equal(1L, await CountAsync("select count(*) from core.source_health_events where data_source_id = $1 and kind = 'ingestion_failed' and cleared_at is null", source));
    }

    [Fact]
    public async Task TC_COLL_31_time_rules_keep_the_sources_time()
    {
        var (collector, source) = await EnrolledWithSourceAsync(server);
        using var _ = collector;
        var old = Now.AddMonths(-13);
        var threeMonths = Now.AddMonths(-3);
        var soon = Now.AddDays(10);
        var far = Now.AddDays(40);
        var batch = await StageAsync(collector, source, "events", 1,
            [Event($"old-{source:N}", old), Event($"three-{source:N}", threeMonths), Event($"soon-{source:N}", soon), Event($"far-{source:N}", far)]);

        await EventsAsync(server, source);

        Assert.Equal("processed", await StatusOfAsync(batch));
        Assert.Equal(0L, await CountAsync("select count(*) from auditor.audit_events where dedupe_key = $1", $"old-{source:N}"));
        Assert.Equal(1L, await CountAsync("select count(*) from core.source_health_events where data_source_id = $1 and kind = 'events_older_than_retention' and data ->> 'count' = '1'", source));
        Assert.True(await TestUsers.Scalar<bool>(server, server.TenantA, "select occurred_at = $2 from auditor.audit_events where dedupe_key = $1",
            $"three-{source:N}", threeMonths));
        var month = new DateTime(threeMonths.Year, threeMonths.Month, 1);
        Assert.Equal($"audit_events_y{month:yyyy}m{month:MM}", await TestUsers.Scalar<string>(server, server.TenantA,
            "select tableoid::regclass::text from auditor.audit_events where dedupe_key = $1", $"three-{source:N}") is { } table ? table.Split('.')[^1] : null);
        Assert.True(await TestUsers.Scalar<bool>(server, server.TenantA, "select time_suspect from auditor.audit_events where dedupe_key = $1", $"soon-{source:N}"));
        Assert.False(await TestUsers.Scalar<bool>(server, server.TenantA, "select time_suspect from auditor.audit_events where dedupe_key = $1", $"three-{source:N}"));
        Assert.Equal("time_in_future", await TestUsers.Scalar<string>(server, server.TenantA, "select reason from core.ingestion_quarantine where batch_id = $1", batch));
    }

    [Fact]
    public async Task TC_COLL_33_an_unknown_sid_becomes_a_placeholder_the_real_identity_takes_over()
    {
        var (collector, source) = await EnrolledWithSourceAsync(server);
        using var _ = collector;
        var sid = $"S-1-5-21-4444444444-5555555555-6666666666-{Random.Shared.Next(2000, 90000)}";
        await StageAsync(collector, source, "events", 1, [Event($"p-{source:N}", Now.AddMinutes(-5), actor: new { sid, name = "CORP\\later" })]);
        await StageAsync(collector, source, "memberships", 1,
            [new { op = "add", groupKey = "guid-team", member = new { sid }, observedAt = Now.AddMinutes(-5) },
             new { op = "add", groupKey = "guid-team", member = new { sid = "S-1-1-0" }, observedAt = Now.AddMinutes(-5) }]);
        await EventsAsync(server, source);
        await StateAsync(server, source);

        var placeholder = await TestUsers.Scalar<Guid>(server, server.TenantA, "select id from core.identities where sid = $1 and kind = 'unresolved'", sid);
        Assert.Equal(placeholder, await TestUsers.Scalar<Guid>(server, server.TenantA, "select actor_identity_id from auditor.audit_events where dedupe_key = $1", $"p-{source:N}"));
        Assert.Equal(1L, await CountAsync("select count(*) from core.edges where from_id = $1 and kind = 'member_of' and valid_to is null", placeholder));

        // Another source naming Everyone uses the same one well-known row.
        var other = await NewSourceAsync(server, server.TenantA, collector.CollectorId);
        await StageAsync(collector, other, "memberships", 1, [new { op = "add", groupKey = "guid-other", member = new { sid = "S-1-1-0" }, observedAt = Now }]);
        await StateAsync(server, other);
        Assert.Equal(1L, await CountAsync("select count(*) from core.identities where sid = 'S-1-1-0'"));
        Assert.True(await TestUsers.Scalar<bool>(server, server.TenantA,
            "select kind = 'well_known' and (attributes ->> 'broad')::bool and data_source_id is null from core.identities where sid = 'S-1-1-0'"));

        // The real identity arrives: the same row becomes it.
        await StageAsync(collector, source, "identities", 1,
            [new { op = "upsert", sourceKey = "guid-later", kind = "user", sid, name = "later", upn = "later@corp.example.com", enabled = true, observedAt = Now }]);
        await StateAsync(server, source);
        Assert.Equal("user|guid-later", await TestUsers.Scalar<string>(server, server.TenantA, "select kind || '|' || source_key from core.identities where id = $1", placeholder));
        Assert.Equal(source, await TestUsers.Scalar<Guid>(server, server.TenantA, "select data_source_id from core.identities where id = $1", placeholder));
        Assert.Equal(1L, await CountAsync("select count(*) from core.identities where sid = $1", sid));
        Assert.Equal(1L, await CountAsync("select count(*) from core.edges where from_id = $1 and kind = 'member_of' and valid_to is null", placeholder));
        Assert.Equal(placeholder, await TestUsers.Scalar<Guid>(server, server.TenantA, "select actor_identity_id from auditor.audit_events where dedupe_key = $1", $"p-{source:N}"));
    }
}

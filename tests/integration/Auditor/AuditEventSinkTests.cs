using System.Text.Json.Nodes;
using Lepide.Contracts.Auditing;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Tenancy;
using Lepide.Tests.Integration.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace Lepide.Tests.Integration.Auditor;

/// <summary>Auditor's audit-event sink (auditor.md §9.1, §3.3): TC-AUD-P-02, 03, 06, 07 and the lockout rule.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class AuditEventSinkTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private async Task<Guid> NewSourceAsync()
    {
        var id = Guid.NewGuid();
        await TestUsers.ExecOn(server, server.TenantA,
            "insert into core.data_sources (id, kind, name, status) values ($1, 'active_directory', $2, 'healthy')", id, $"d{id:N}.corp.example.com");
        return id;
    }

    private DateTimeOffset Now => server.Time.GetUtcNow();

    private static AuditEventRecord Event(Guid source, DateTimeOffset at, string key, string category = "directory_change", string operation = "modify") => new()
    {
        DataSourceId = source,
        OccurredAt = at,
        Category = category,
        Operation = operation,
        Outcome = "success",
        DedupeKey = key,
        ActorName = "CORP\\sam.roe",
        TargetKind = "identity",
        TargetPath = "corp.example.com/Staff/Ann Lee",
        TargetClass = "user",
        Changes = [new("title", "Analyst", "Senior analyst")],
        Extra = new JsonObject { ["objectGuid"] = "6f1c2a9e-0000-4000-8000-000000000001" },
        SourceRecords = ["88213", "88214"],
        WhereHost = "dc01.corp.example.com",
    };

    /// <summary>Runs <paramref name="work"/> with the sink inside one committed tenant transaction, as Core's normalisation does.</summary>
    private async Task<IReadOnlyList<AuditEventOutcome>> AppendAsync(IReadOnlyList<AuditEventRecord> records)
    {
        await using var scope = server.Factory.Services.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantContext>().Set(server.TenantA);
        var session = scope.ServiceProvider.GetRequiredService<TenantSession>();
        await session.BeginAsync(CancellationToken.None);
        var outcomes = await scope.ServiceProvider.GetRequiredService<IAuditEventSink>().AppendAsync(records, CancellationToken.None);
        await session.CommitAsync(CancellationToken.None);
        return outcomes;
    }

    private Task<long> CountAsync(string sql, params object[] values) => TestUsers.Scalar<long>(server, server.TenantA, sql, values);

    [Fact]
    public async Task TC_AUD_P_02_a_record_is_stored_once_and_repeats_come_back_duplicate()
    {
        var source = await NewSourceAsync();
        var first = Enumerable.Range(0, 4).Select(i => Event(source, Now.AddMinutes(-10 - i), $"k{i}")).ToList();

        Assert.All(await AppendAsync(first), o => Assert.Equal("stored", o.Status));
        Assert.All(await AppendAsync(first), o => Assert.Equal("duplicate", o.Status));

        // A list overlapping the first by half: outcomes in the order given.
        var overlap = first.Skip(2).Concat(Enumerable.Range(4, 2).Select(i => Event(source, Now.AddMinutes(-10 - i), $"k{i}"))).ToList();
        Assert.Equal(["duplicate", "duplicate", "stored", "stored"], (await AppendAsync(overlap)).Select(o => o.Status));

        Assert.Equal(6L, await CountAsync("select count(*) from auditor.audit_events where data_source_id = $1", source));
        // One batch row and one outbox event per call that inserted something; none for the call that inserted nothing.
        Assert.Equal(2L, await CountAsync("select count(*) from auditor.event_batches where data_source_id = $1", source));
        Assert.Equal(1L, await CountAsync("select count(*) from auditor.event_batches where data_source_id = $1 and inserted_count = 2 and duplicate_count = 2", source));
        Assert.Equal(2L, await CountAsync(
            "select count(*) from core.outbox_events where type = 'auditor.audit_events.batch_recorded.v1' and payload -> 'data' ->> 'dataSourceId' = $1", source.ToString()));

        // The stored what document is the four keys, with the record's source records.
        Assert.Equal("""{"extra": {"objectGuid": "6f1c2a9e-0000-4000-8000-000000000001"}, "changes": [{"new": "Senior analyst", "old": "Analyst", "attribute": "title"}], "derived": {}, "sourceRecords": ["88213", "88214"]}""",
            await TestUsers.Scalar<string>(server, server.TenantA, "select what::text from auditor.audit_events where data_source_id = $1 and dedupe_key = 'k0'", source));
    }

    [Fact]
    public async Task TC_AUD_P_03_one_call_with_good_bad_old_ahead_and_unpartitioned_records()
    {
        var source = await NewSourceAsync();
        var monthStart = new DateTimeOffset(Now.Year, Now.Month, 1, 0, 0, 0, TimeSpan.Zero);
        var unpartitioned = monthStart.AddMonths(-5).AddDays(3);
        var partition = $"audit_events_y{unpartitioned:yyyy}m{unpartitioned:MM}";
        await TestUsers.ExecOn(server, server.TenantA, $"drop table if exists auditor.{partition}");

        var records = new[]
        {
            Event(source, Now.AddMinutes(-1), "good"),
            Event(source, Now.AddMinutes(-2), "bad") with { Category = "telepathy" },
            Event(source, monthStart.AddMonths(-13), "old"),
            Event(source, Now.AddDays(3), "ahead"),
            Event(source, unpartitioned, "gap"),
        };

        var outcomes = await AppendAsync(records);

        Assert.Equal(["stored", "invalid", "older_than_retention", "stored", "stored"], outcomes.Select(o => o.Status));
        Assert.Equal("unknown_category", outcomes[1].Reason);
        Assert.Equal(0L, await CountAsync("select count(*) from auditor.audit_events where data_source_id = $1 and dedupe_key in ('bad', 'old')", source));
        Assert.Equal(1L, await CountAsync("select too_old_count::bigint from auditor.event_batches where data_source_id = $1", source));
        Assert.True(await TestUsers.Scalar<bool>(server, server.TenantA, "select time_suspect from auditor.audit_events where data_source_id = $1 and dedupe_key = 'ahead'", source));
        Assert.Equal(Now.AddDays(3).UtcDateTime, await TestUsers.Scalar<DateTime>(server, server.TenantA,
            "select occurred_at from auditor.audit_events where data_source_id = $1 and dedupe_key = 'ahead'", source));
        Assert.Equal(1L, await CountAsync($"select count(*) from auditor.{partition} where data_source_id = $1 and dedupe_key = 'gap'", source));
        // No stored event carries the server's time in place of the source's.
        Assert.Equal(0L, await CountAsync("select count(*) from auditor.audit_events where data_source_id = $1 and occurred_at = received_at", source));
    }

    [Fact]
    public async Task TC_AUD_P_06_the_server_role_cannot_change_remove_or_partition_audit_events()
    {
        var source = await NewSourceAsync();
        await AppendAsync([Event(source, Now.AddMinutes(-1), "kept")]);
        var current = $"audit_events_y{Now:yyyy}m{Now:MM}";
        var monthStart = new DateTimeOffset(Now.Year, Now.Month, 1, 0, 0, 0, TimeSpan.Zero);

        string[] refused =
        [
            "update auditor.audit_events set actor_name = 'x'",
            "delete from auditor.audit_events",
            "truncate auditor.audit_events",
            "drop table auditor.audit_events",
            $"update auditor.{current} set actor_name = 'x'",
            $"delete from auditor.{current}",
            $"truncate auditor.{current}",
            $"drop table auditor.{current}",
            $"create table auditor.extra partition of auditor.audit_events for values from ('{monthStart.AddMonths(5):yyyy-MM-dd}') to ('{monthStart.AddMonths(6):yyyy-MM-dd}')",
            $"select auditor.drop_expired_partition('{monthStart:yyyy-MM-dd}')",
            $"select auditor.ensure_partition('{monthStart.AddMonths(-24):yyyy-MM-dd}')",
            $"select auditor.ensure_partition('{monthStart.AddMonths(5):yyyy-MM-dd}')",
        ];

        await using var app = await server.Installation.OpenAsAppAsync(server.TenantA.DatabaseName);
        foreach (var sql in refused)
        {
            await using var command = new NpgsqlCommand(sql, app);
            await Assert.ThrowsAsync<PostgresException>(() => command.ExecuteNonQueryAsync());
        }

        Assert.Equal(1L, await CountAsync("select count(*) from auditor.audit_events where data_source_id = $1 and actor_name <> 'x'", source));
    }

    [Fact]
    public async Task TC_AUD_P_07_an_unknown_source_is_refused_alone_and_a_cut_connection_stores_nothing()
    {
        var source = await NewSourceAsync();
        var outcomes = await AppendAsync(
        [
            Event(source, Now.AddMinutes(-3), "one"),
            Event(Guid.NewGuid(), Now.AddMinutes(-2), "two"),
            Event(source, Now.AddMinutes(-1), "three"),
        ]);

        Assert.Equal(["stored", "invalid", "stored"], outcomes.Select(o => o.Status));
        Assert.Equal("unknown_data_source", outcomes[1].Reason);
        Assert.Equal(2L, await CountAsync("select count(*) from auditor.audit_events where data_source_id = $1", source));

        // The database connection is cut during the call: it throws and stores nothing.
        await using var scope = server.Factory.Services.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantContext>().Set(server.TenantA);
        var session = scope.ServiceProvider.GetRequiredService<TenantSession>();
        await session.BeginAsync(CancellationToken.None);
        var pid = await session.ScalarAsync<int>("select pg_backend_pid()", CancellationToken.None);
        await using (var super = await TestInstallation.OpenAsSuperuserAsync())
        {
            await TestUsers.Exec(super, "select pg_terminate_backend($1)", pid);
        }

        var sink = scope.ServiceProvider.GetRequiredService<IAuditEventSink>();
        await Assert.ThrowsAnyAsync<Exception>(() => sink.AppendAsync([Event(source, Now.AddMinutes(-1), "four"), Event(source, Now, "five")], CancellationToken.None));
        Assert.Equal(0L, await CountAsync("select count(*) from auditor.audit_events where data_source_id = $1 and dedupe_key in ('four', 'five')", source));
    }

    [Fact]
    public async Task The_partitions_job_makes_the_current_month_and_the_next_three()
    {
        await using var scope = server.Factory.Services.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantContext>().Set(server.TenantA);
        var job = scope.ServiceProvider.GetServices<Lepide.Contracts.Platform.IJobHandler>().Single(j => j.Type == "auditor.partitions.ensure");
        await job.RunAsync(null!, CancellationToken.None);

        var month = new DateTime(Now.Year, Now.Month, 1);
        foreach (var m in Enumerable.Range(0, 4).Select(i => month.AddMonths(i)))
        {
            Assert.Equal(1L, await CountAsync("select count(*) from pg_tables where schemaname = 'auditor' and tablename = $1", $"audit_events_y{m:yyyy}m{m:MM}"));
        }
    }

    [Fact]
    public async Task A_lockout_logged_on_two_controllers_is_stored_once()
    {
        var source = await NewSourceAsync();
        var account = Guid.NewGuid();
        AuditEventRecord Lockout(string key, DateTimeOffset at, string dc) =>
            Event(source, at, key, "logon", "lockout") with { ActorIdentityId = account, WhereHost = dc, Changes = [] };

        // Two copies in one call, and a third copy in a later call; then a second lockout of the same account a minute later.
        var first = await AppendAsync([Lockout("dc01", Now.AddSeconds(-40), "dc01.corp.example.com"), Lockout("dc02", Now.AddSeconds(-35), "dc02.corp.example.com")]);
        var second = await AppendAsync([Lockout("dc03", Now.AddSeconds(-20), "dc03.corp.example.com"), Lockout("later", Now.AddSeconds(30), "dc01.corp.example.com")]);

        Assert.Equal(["stored", "duplicate"], first.Select(o => o.Status));
        Assert.Equal(["duplicate", "stored"], second.Select(o => o.Status));
        Assert.Equal(2L, await CountAsync("select count(*) from auditor.audit_events where data_source_id = $1 and operation = 'lockout'", source));
    }
}

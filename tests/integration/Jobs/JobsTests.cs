using System.Net;
using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Jobs;
using Lepide.Tests.Integration.Access;
using Lepide.Tests.Integration.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Tests.Integration.Jobs;

/// <summary>core.md §7 and API §2.1: the job engine, schedules and the outbox, driven one pass at a time.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class JobsTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private static int _address = 100;

    private JobEngine Engine => server.Factory.Services.GetRequiredService<JobEngine>();

    private static bool All(string module) => true;

    private static string NewMarker() => Guid.NewGuid().ToString("N");

    private async Task<Guid> EnqueueAsync(string type, JsonNode? payload, string? key = null, DateTimeOffset? runAfter = null)
    {
        await using var scope = Engine.ScopeFor(server.TenantA);
        var scheduler = scope.ServiceProvider.GetRequiredService<IJobScheduler>();
        return runAfter is { } at ? await scheduler.EnqueueAtAsync(type, payload, at, key, default) : await scheduler.EnqueueAsync(type, payload, key, default);
    }

    private Task<string> StatusAsync(Guid id) => TestUsers.Scalar<string>(server, server.TenantA, "select status from core.jobs where id = $1", id);

    private Task<IReadOnlyList<JobOutcome>> RunDueAsync(string? type = null) => Engine.RunDueAsync(server.TenantA, All, type, default);

    private async Task<(AuthClient Client, Guid Id)> SignedInAsync(string role = "platform_admin")
    {
        var email = $"j{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        var id = await TestUsers.AddLocalUserAsync(server, server.TenantA, email, MembersTests.Password, role);
        var client = new AuthClient(server, ServerFixture.HostA, $"192.0.2.{Interlocked.Increment(ref _address)}");
        await client.SignInAsync(email, MembersTests.Password);
        return (client, id);
    }

    [Fact]
    public async Task TC_CORE_30_a_failing_job_is_retried_after_1_and_5_minutes_and_succeeds_on_the_third_attempt()
    {
        var marker = NewMarker();
        var id = await EnqueueAsync("test.flaky", new JsonObject { ["marker"] = marker, ["failTimes"] = 2 });

        await RunDueAsync("test.flaky");
        Assert.Equal("queued", await StatusAsync(id));
        Assert.Empty(await RunDueAsync("test.flaky")); // not due before the 1-minute wait
        server.Time.Advance(TimeSpan.FromMinutes(1));
        await RunDueAsync("test.flaky");
        Assert.Equal("queued", await StatusAsync(id));
        server.Time.Advance(TimeSpan.FromMinutes(4));
        Assert.Empty(await RunDueAsync("test.flaky")); // the second wait is 5 minutes
        server.Time.Advance(TimeSpan.FromMinutes(1));
        var outcome = Assert.Single(await RunDueAsync("test.flaky"));

        Assert.Equal("succeeded", outcome.Status);
        Assert.Equal(3, TestJobs.Runs[marker]);
        Assert.Equal(3, await TestUsers.Scalar<int>(server, server.TenantA, "select attempts from core.jobs where id = $1", id));
        Assert.Equal(100, await TestUsers.Scalar<int>(server, server.TenantA, "select progress from core.jobs where id = $1", id));
    }

    [Fact]
    public async Task A_job_that_ends_with_a_problem_fails_at_once_without_retries_and_keeps_the_problem()
    {
        var marker = NewMarker();
        var id = await EnqueueAsync("test.flaky", new JsonObject { ["marker"] = marker, ["refuse"] = true });

        var outcome = Assert.Single(await RunDueAsync("test.flaky"));

        Assert.Equal("failed", outcome.Status);
        Assert.Equal("failed", await StatusAsync(id));
        Assert.Equal("validation.failed:refused 1", await TestUsers.Scalar<string>(server, server.TenantA,
            "select (error ->> 'code') || ':' || (error ->> 'detail') from core.jobs where id = $1", id));
        server.Time.Advance(TimeSpan.FromMinutes(10));
        Assert.Empty(await RunDueAsync("test.flaky"));
    }

    [Fact]
    public async Task A_job_that_fails_every_attempt_ends_failed_with_an_error_category()
    {
        var id = await EnqueueAsync("test.flaky", new JsonObject { ["marker"] = NewMarker(), ["failTimes"] = 9 });
        foreach (var wait in new[] { 0, 1, 5 })
        {
            server.Time.Advance(TimeSpan.FromMinutes(wait));
            await RunDueAsync("test.flaky");
        }

        Assert.Equal("failed", await StatusAsync(id));
        Assert.Equal("InvalidOperationException", await TestUsers.Scalar<string>(server, server.TenantA, "select error->>'category' from core.jobs where id = $1", id));
    }

    [Fact]
    public async Task TC_CORE_30_a_job_whose_worker_died_is_taken_again_once_its_lease_runs_out()
    {
        var marker = NewMarker();
        var id = await EnqueueAsync("test.counted", new JsonObject { ["marker"] = marker });
        // A worker took it and died: running, with a lease that has not yet run out.
        await TestUsers.ExecOn(server, server.TenantA,
            "update core.jobs set status = 'running', attempts = 1, locked_by = 'dead-worker', locked_until = $2 where id = $1", id, server.Time.GetUtcNow().AddMinutes(5));

        // Other tests' jobs of the same type may run here; this one must not, while its lease holds.
        Assert.DoesNotContain(await RunDueAsync("test.counted"), o => o.Id == id);
        server.Time.Advance(TimeSpan.FromMinutes(6));
        var outcome = Assert.Single(await RunDueAsync("test.counted"), o => o.Id == id);

        Assert.Equal(id, outcome.Id);
        Assert.Equal("succeeded", outcome.Status);
        Assert.Equal(1, TestJobs.Runs[marker]);
    }

    [Fact]
    public async Task TC_CORE_30_a_cancellable_job_stops_at_its_next_progress_write()
    {
        var (client, userId) = await SignedInAsync();
        var marker = NewMarker();
        Guid id;
        await using (var scope = Engine.ScopeFor(server.TenantA))
        {
            // Queued as the user, as a request would.
            id = await scope.ServiceProvider.GetRequiredService<IJobScheduler>().EnqueueAsync("test.cancellable", new JsonObject { ["marker"] = marker }, null, default);
        }

        await TestUsers.ExecOn(server, server.TenantA, "update core.jobs set requested_by = $2 where id = $1", id, userId);
        var running = Task.Run(() => RunDueAsync("test.cancellable"));
        await TestJobs.Started.GetOrAdd(marker, _ => new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)).Task.WaitAsync(TimeSpan.FromSeconds(10));

        var cancel = await client.PostAsync($"/api/v1/jobs/{id}/cancel");
        Assert.Equal(HttpStatusCode.Accepted, cancel.StatusCode);
        var outcome = Assert.Single(await running.WaitAsync(TimeSpan.FromSeconds(10)));

        Assert.Equal("cancelled", outcome.Status);
        Assert.Equal("cancelled", await StatusAsync(id));
        Assert.Equal(1L, await TestUsers.Scalar<long>(server, server.TenantA, "select count(*) from core.audit_log where action = 'core.job.cancelled' and target_id = $1", id.ToString()));
        Assert.Equal("conflict.not_cancellable", await AuthClient.CodeOf(await client.PostAsync($"/api/v1/jobs/{id}/cancel")));
    }

    [Fact]
    public async Task TC_CORE_46_an_idempotency_key_gives_one_job_while_it_is_queued_or_running()
    {
        var key = NewMarker();
        var payload = new JsonObject { ["marker"] = NewMarker() };

        var first = await EnqueueAsync("test.counted", payload, key);
        Assert.Equal(first, await EnqueueAsync("test.counted", payload, key));
        await TestUsers.ExecOn(server, server.TenantA, "update core.jobs set status = 'running', locked_until = $2 where id = $1", first, server.Time.GetUtcNow().AddMinutes(5));
        Assert.Equal(first, await EnqueueAsync("test.counted", payload, key));
        await TestUsers.ExecOn(server, server.TenantA, "update core.jobs set status = 'succeeded', finished_at = $2 where id = $1", first, server.Time.GetUtcNow());
        var third = await EnqueueAsync("test.counted", payload, key);
        Assert.NotEqual(first, third);

        var parallelKey = NewMarker();
        var ids = await Task.WhenAll(Enumerable.Range(0, 10).Select(_ => EnqueueAsync("test.counted", payload, parallelKey)));
        Assert.Single(ids.Distinct());
        Assert.Equal(1L, await TestUsers.Scalar<long>(server, server.TenantA, "select count(*) from core.jobs where idempotency_key = $1", parallelKey));
    }

    [Fact]
    public async Task TC_CORE_64_setting_a_schedule_twice_keeps_one_row_and_one_id()
    {
        await using var scope = Engine.ScopeFor(server.TenantA);
        var scheduler = scope.ServiceProvider.GetRequiredService<IJobScheduler>();
        var key = "test." + NewMarker();

        var first = await scheduler.SetScheduleAsync(key, "test.counted", "0 * * * *", "Europe/London", null, true, default);
        var second = await scheduler.SetScheduleAsync(key, "test.counted", "30 * * * *", "Europe/London", null, true, default);

        Assert.Equal(first, second);
        Assert.Equal(1L, await TestUsers.Scalar<long>(server, server.TenantA, "select count(*) from core.job_schedules where key = $1", key));
        Assert.Equal("30 * * * *", await TestUsers.Scalar<string>(server, server.TenantA, "select cron from core.job_schedules where key = $1", key));
    }

    [Fact]
    public async Task A_schedule_missed_for_several_periods_runs_once()
    {
        var marker = NewMarker();
        var key = "test." + marker;
        await using (var scope = Engine.ScopeFor(server.TenantA))
        {
            await scope.ServiceProvider.GetRequiredService<IJobScheduler>().SetScheduleAsync(key, "test.counted", "*/10 * * * *", "Etc/UTC",
                new JsonObject { ["marker"] = marker }, true, default);
        }

        await Engine.EvaluateSchedulesAsync(server.TenantA, All, default); // a new schedule only gets its first time
        Assert.Equal(0L, await TestUsers.Scalar<long>(server, server.TenantA, "select count(*) from core.jobs where idempotency_key = $1", "schedule:" + key));

        server.Time.Advance(TimeSpan.FromHours(5));
        await Engine.EvaluateSchedulesAsync(server.TenantA, All, default);
        await Engine.EvaluateSchedulesAsync(server.TenantA, All, default);
        await RunDueAsync("test.counted");

        Assert.Equal(1, TestJobs.Runs[marker]);
        var next = await TestUsers.Scalar<DateTime>(server, server.TenantA, "select next_run_at from core.job_schedules where key = $1", key);
        Assert.True(next > server.Time.GetUtcNow().UtcDateTime);
    }

    [Fact]
    public async Task TC_CORE_63_a_handler_that_always_fails_is_dead_lettered_after_10_attempts_and_others_are_unaffected()
    {
        var dispatcher = server.Factory.Services.GetRequiredService<OutboxDispatcher>();
        Guid eventId;
        await using (var scope = Engine.ScopeFor(server.TenantA))
        {
            var session = scope.ServiceProvider.GetRequiredService<TenantSession>();
            session.Publish("test.thing.happened.v1", new { secretish = "payload-marker-7f3a" }, "thing", "t1");
            session.Append(new AuditEntry("core.test.published", "A test published an event"));
            await session.CommitAsync(default);
            eventId = await TestUsers.Scalar<Guid>(server, server.TenantA,
                "select event_id from core.outbox_events where type = 'test.thing.happened.v1' order by created_at desc limit 1");
        }

        for (var i = 0; i < 12; i++)
        {
            await dispatcher.DispatchAsync(server.TenantA, All, default);
            server.Time.Advance(TimeSpan.FromHours(11));
        }

        Assert.Equal(1, TestJobs.Deliveries[eventId]);
        Assert.Equal(10, await TestUsers.Scalar<int>(server, server.TenantA,
            "select attempts from core.outbox_deliveries where event_id = $1 and handler = 'test.always_fails' and dead_at is not null", eventId));
        var dead = await TestUsers.Scalar<string>(server, server.TenantA,
            "select payload::text from core.outbox_events where type = 'core.event.dead_lettered.v1' and subject_id = $1", eventId.ToString());
        var data = JsonNode.Parse(dead)!["data"]!;
        Assert.Equal("test.always_fails", data["subscriber"]!.GetValue<string>());
        Assert.Equal(10, data["attempts"]!.GetValue<int>());
        Assert.Equal("handler_error", data["errorCategory"]!.GetValue<string>());
        Assert.Equal("test.thing.happened.v1", data["eventType"]!.GetValue<string>());
        Assert.DoesNotContain("payload-marker-7f3a", dead, StringComparison.Ordinal);
        Assert.Equal(1L, await TestUsers.Scalar<long>(server, server.TenantA, "select count(*) from core.event_inbox where consumer = 'test.records' and event_id = $1", eventId));
    }

    [Fact]
    public async Task The_testing_hooks_run_a_job_now_and_move_the_clock()
    {
        var (client, _) = await SignedInAsync();
        var before = server.Time.GetUtcNow();

        var run = await client.JsonAsync(HttpMethod.Post, "/api/v1/testing/run-job/test.counted", new { payload = new { marker = NewMarker() } });
        await client.JsonAsync(HttpMethod.Post, "/api/v1/testing/advance-time", new { seconds = 90 }, HttpStatusCode.NoContent);

        Assert.Equal("succeeded", run.GetProperty("status").GetString());
        Assert.Equal(1, run.GetProperty("result").GetProperty("runs").GetInt32());
        Assert.Equal(before.AddSeconds(90), server.Time.GetUtcNow());
        Assert.Equal("not_found.job_type", await AuthClient.CodeOf(await client.PostAsync("/api/v1/testing/run-job/no.such.job")));
    }

    [Fact]
    public async Task A_user_sees_their_own_jobs_and_a_jobs_manager_sees_every_job()
    {
        var (analyst, analystId) = await SignedInAsync("analyst");
        var (admin, _) = await SignedInAsync();
        var (other, _) = await SignedInAsync("analyst");
        var own = await EnqueueAsync("test.counted", new JsonObject { ["marker"] = NewMarker() });
        await TestUsers.ExecOn(server, server.TenantA, "update core.jobs set requested_by = $2 where id = $1", own, analystId);

        Assert.Equal(HttpStatusCode.OK, (await analyst.GetAsync($"/api/v1/jobs/{own}")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await admin.GetAsync($"/api/v1/jobs/{own}")).StatusCode);
        Assert.Equal("not_found.job", await AuthClient.CodeOf(await other.GetAsync($"/api/v1/jobs/{own}")));
        var list = await analyst.JsonAsync(HttpMethod.Get, "/api/v1/jobs?filter[type]=test.counted");
        Assert.All(list.GetProperty("items").EnumerateArray(), j => Assert.Equal(analystId, j.GetProperty("requestedBy").GetGuid()));
        Assert.Equal("conflict.not_cancellable", await AuthClient.CodeOf(await analyst.PostAsync($"/api/v1/jobs/{own}/cancel")));
    }

    [Fact]
    public async Task TC_CORE_49_an_unpromoted_pending_secret_is_swept_after_it_expires()
    {
        Guid pending, promoted;
        await using (var scope = Engine.ScopeFor(server.TenantA))
        {
            var vault = scope.ServiceProvider.GetRequiredService<ISecretVault>();
            pending = await vault.StorePendingAsync("test", [1, 2, 3], TimeSpan.FromHours(1), default);
            promoted = await vault.StorePendingAsync("test", [4, 5, 6], TimeSpan.FromHours(1), default);
            await vault.PromoteAsync(promoted, default);
        }

        server.Time.Advance(TimeSpan.FromMinutes(61));
        await EnqueueAsync("core.secrets.sweep", null);
        await RunDueAsync("core.secrets.sweep");

        Assert.Equal(0L, await TestUsers.Scalar<long>(server, server.TenantA, "select count(*) from core.secrets where id = $1", pending));
        Assert.Equal(1L, await TestUsers.Scalar<long>(server, server.TenantA, "select count(*) from core.secrets where id = $1 and pending_until is null", promoted));
    }
}

/// <summary>The background loop as it runs in production: it picks up a queued job within a few seconds.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class JobLoopTests(JobLoopServerFixture server) : IClassFixture<JobLoopServerFixture>
{
    [Fact]
    public async Task The_host_loop_runs_queued_jobs_in_every_tenant_and_creates_the_core_schedules()
    {
        var engine = server.Factory.Services.GetRequiredService<JobEngine>();
        _ = server.Factory.Server; // start the host
        var markers = new[] { Guid.NewGuid().ToString("N"), Guid.NewGuid().ToString("N") };
        foreach (var (tenant, marker) in new[] { (server.TenantA, markers[0]), (server.TenantB, markers[1]) })
        {
            await using var scope = engine.ScopeFor(tenant);
            await scope.ServiceProvider.GetRequiredService<IJobScheduler>().EnqueueAsync("test.counted", new JsonObject { ["marker"] = marker }, null, default);
        }

        var deadline = DateTime.UtcNow.AddSeconds(30);
        while (markers.Any(m => !TestJobs.Runs.ContainsKey(m)) && DateTime.UtcNow < deadline)
        {
            await Task.Delay(200);
        }

        Assert.All(markers, m => Assert.Equal(1, TestJobs.Runs.GetValueOrDefault(m)));
        // Eight of M1 plus core.ingestion.sweep, core.source.evaluate_health and the three notification jobs (M2), and
        // core.graph.refresh_effective_access (M4); tenant B lacks the primary-only anchor.
        Assert.Equal(14L, await TestUsers.Scalar<long>(server, server.TenantA, "select count(*) from core.job_schedules where key like 'core.%'"));
        Assert.Equal(13L, await TestUsers.Scalar<long>(server, server.TenantB, "select count(*) from core.job_schedules where key like 'core.%'"));
    }
}

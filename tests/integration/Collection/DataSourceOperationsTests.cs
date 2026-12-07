using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Core.Collection.DataSources;
using Lepide.Infrastructure.Jobs;
using Lepide.Infrastructure.Testing;
using Lepide.Tests.Integration.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Tests.Integration.Collection;

/// <summary>Source health, bulk commands, detect domain, native auditing check, controller rescan and scan now (core-collection.md §4.2).</summary>
[Collection(DatabaseCollection.Name)]
public sealed class DataSourceOperationsTests : IClassFixture<ServerFixture>
{
    private const string Password = "Long-Enough-Password-2026";
    private static int _address = 40;
    private readonly ServerFixture _server;

    public DataSourceOperationsTests(ServerFixture server)
    {
        _server = server;
        server.Factory.Services.GetRequiredService<IEntitlementOverrides>()
            .Set(server.TenantA.Id, new EntitlementOverride(null, null, new Dictionary<string, long?> { ["active_directory_domains"] = 1000 }));
    }

    private JobEngine Engine => _server.Factory.Services.GetRequiredService<JobEngine>();

    private async Task<AuthClient> AdminAsync()
    {
        var email = $"op{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        await TestUsers.AddLocalUserAsync(_server, _server.TenantA, email, Password);
        var admin = new AuthClient(_server, ServerFixture.HostA, $"203.0.113.{Interlocked.Increment(ref _address) % 250 + 1}");
        await admin.SignInAsync(email, Password);
        return admin;
    }

    private async Task<FakeCollector> OnlineCollectorAsync(AuthClient admin)
    {
        var token = (await admin.JsonAsync(HttpMethod.Post, "/api/v1/collectors/enrolment-tokens", new { }, HttpStatusCode.Created)).GetProperty("token").GetString()!;
        var collector = new FakeCollector(_server);
        Assert.Equal(HttpStatusCode.OK, (await collector.EnrolAsync(token)).StatusCode);
        await collector.HeartbeatAsync();
        return collector;
    }

    private async Task<Guid> SourceAsync(Guid? collectorId = null)
    {
        var id = Guid.NewGuid();
        var domain = $"d{id:N}"[..12] + ".corp.example.com";
        await TestUsers.ExecOn(_server, _server.TenantA, "insert into core.data_sources (id, kind, name, status, collector_id) values ($1, 'active_directory', $2, 'healthy', $3)",
            id, domain, (object?)collectorId ?? DBNull.Value);
        await TestUsers.ExecOn(_server, _server.TenantA,
            "insert into core.directory_domains (data_source_id, dns_name, account_upn, upn_suffixes) values ($1, $2, 'svc@corp.example.com', array[$2])", id, domain);
        return id;
    }

    private Task<long> CountAsync(string sql, params object[] values) => TestUsers.Scalar<long>(_server, _server.TenantA, sql, values);

    /// <summary>Plays the collector for the one waiting command: checks its kind and answers it.</summary>
    private static async Task<JsonObject> AnswerAsync(FakeCollector collector, string kind, JsonNode result)
    {
        var poll = JsonNode.Parse(await (await collector.SendAsync(HttpMethod.Get, "/commands?waitSeconds=20")).Content.ReadAsStringAsync())!;
        var command = Assert.Single(poll["commands"]!.AsArray())!.AsObject();
        Assert.Equal(kind, command["kind"]!.GetValue<string>());
        Assert.Equal(HttpStatusCode.NoContent, (await collector.SendAsync(HttpMethod.Post, $"/commands/{command["id"]}/result", new { status = "completed", result })).StatusCode);
        return command;
    }

    private async Task<JobOutcome> RunWithAnswerAsync(FakeCollector collector, string commandKind, JsonNode result)
    {
        var run = Engine.RunDueAsync(_server.TenantA, _ => true, DataSourceCommandJob.JobType, default);
        await AnswerAsync(collector, commandKind, result);
        return Assert.Single(await run);
    }

    [Fact]
    public async Task Health_shows_status_counts_open_and_recent_events_and_the_last_scan_of_each_kind()
    {
        var admin = await AdminAsync();
        var id = await SourceAsync();
        await TestUsers.ExecOn(_server, _server.TenantA, "update core.data_sources set last_event_at = $3, collection_counts = $2::jsonb where id = $1", id,
            "{\"read24h\":120,\"droppedFixed24h\":5,\"droppedByPolicy24h\":2,\"reportedAt\":\"2026-03-01T10:00:00Z\"}", _server.Factory.Services.GetRequiredService<TimeProvider>().GetUtcNow().AddSeconds(-90));
        await TestUsers.ExecOn(_server, _server.TenantA,
            "insert into core.source_health_events (id, data_source_id, kind, severity, raised_by, detail, raised_at) values ($1, $2, 'controller_unreachable', 'warning', 'collector', 'dc2 did not answer', now())", Guid.NewGuid(), id);
        await TestUsers.ExecOn(_server, _server.TenantA,
            "insert into core.source_health_events (id, data_source_id, kind, severity, raised_by, detail, raised_at, cleared_at, cleared_reason) values ($1, $2, 'buffer_high', 'warning', 'collector', 'old', now() - interval '1 day', now(), 'condition_ended')", Guid.NewGuid(), id);
        await TestUsers.ExecOn(_server, _server.TenantA, "insert into core.scan_runs (id, data_source_id, kind, trigger, status, started_at, finished_at) values ($1, $2, 'identities', 'baseline', 'succeeded', now() - interval '1 hour', now() - interval '59 minutes')", Guid.NewGuid(), id);

        var health = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{id}/health");

        Assert.Equal("healthy", health.GetProperty("status").GetString());
        Assert.InRange(health.GetProperty("lagSeconds").GetInt64(), 80, 600);
        Assert.Equal(120, health.GetProperty("counts24h").GetProperty("read").GetInt32());
        Assert.Equal(5, health.GetProperty("counts24h").GetProperty("droppedFixed").GetInt32());
        Assert.Equal("controller_unreachable", Assert.Single(health.GetProperty("openEvents").EnumerateArray()).GetProperty("kind").GetString());
        Assert.Equal(2, health.GetProperty("recentEvents").GetArrayLength());
        var scan = Assert.Single(health.GetProperty("lastScans").EnumerateArray());
        Assert.Equal(("identities", "succeeded"), (scan.GetProperty("kind").GetString(), scan.GetProperty("status").GetString()));
        Assert.Equal(HttpStatusCode.NotFound, (await admin.SendAsync(HttpMethod.Get, $"/api/v1/data-sources/{Guid.NewGuid()}/health")).StatusCode);
    }

    [Fact]
    public async Task Bulk_stop_and_remove_report_each_source_and_a_repeat_says_conflict_or_not_found()
    {
        var admin = await AdminAsync();
        var (a, b) = (await SourceAsync(), await SourceAsync());
        var missing = Guid.NewGuid();

        var stopped = await admin.JsonAsync(HttpMethod.Post, "/api/v1/data-sources/bulk", new { command = "stop", ids = new[] { a, b, missing } });
        var results = stopped.GetProperty("results").EnumerateArray().ToDictionary(r => r.GetProperty("id").GetGuid());
        Assert.Equal("succeeded", results[a].GetProperty("status").GetString());
        Assert.Equal("not_found.data_source", results[missing].GetProperty("error").GetString());
        Assert.Equal("stopped", await TestUsers.Scalar<string>(_server, _server.TenantA, "select status from core.data_sources where id = $1", a));

        var again = await admin.JsonAsync(HttpMethod.Post, "/api/v1/data-sources/bulk", new { command = "stop", ids = new[] { a } });
        Assert.Equal("conflict.state", again.GetProperty("results")[0].GetProperty("error").GetString());

        var removed = await admin.JsonAsync(HttpMethod.Post, "/api/v1/data-sources/bulk", new { command = "remove", ids = new[] { a, b } });
        Assert.All(removed.GetProperty("results").EnumerateArray(), r => Assert.Equal("succeeded", r.GetProperty("status").GetString()));
        Assert.Equal(2, await CountAsync("select count(*) from core.data_sources where id = any($1) and removed_at is not null", new[] { a, b }));
    }

    [Theory]
    [InlineData("{\"command\":\"explode\",\"ids\":[\"00000000-0000-0000-0000-000000000001\"]}")]
    [InlineData("{\"command\":\"stop\",\"ids\":[]}")]
    [InlineData("{\"command\":\"update_agent\",\"ids\":[\"00000000-0000-0000-0000-000000000001\"]}")]
    public async Task Bulk_refuses_an_unknown_command_no_ids_or_a_command_not_built(string json)
    {
        var admin = await AdminAsync();
        var response = await admin.SendAsync(HttpMethod.Post, "/api/v1/data-sources/bulk", JsonSerializer.Deserialize<JsonElement>(json));
        Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
    }

    [Fact]
    public async Task Detect_domain_asks_the_collector_and_returns_its_domain_or_says_it_is_not_joined()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var accepted = await admin.JsonAsync(HttpMethod.Post, "/api/v1/data-sources/detect-domain", new { collectorId = collector.CollectorId }, HttpStatusCode.Accepted);

        var outcome = await RunWithAnswerAsync(collector, "detect_domain", new JsonObject { ["domainName"] = "corp.example.com" });

        Assert.Equal(accepted.GetProperty("jobId").GetGuid(), outcome.Id);
        Assert.Equal("corp.example.com", outcome.Result!["domainName"]!.GetValue<string>());

        await admin.JsonAsync(HttpMethod.Post, "/api/v1/data-sources/detect-domain", new { collectorId = collector.CollectorId }, HttpStatusCode.Accepted);
        var none = await RunWithAnswerAsync(collector, "detect_domain", new JsonObject { ["domainName"] = null });
        Assert.Equal("failed", none.Status);
        Assert.Contains("not_found.domain", none.Error!.ToJsonString());
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await admin.SendAsync(HttpMethod.Post, "/api/v1/data-sources/detect-domain", new { collectorId = Guid.NewGuid() })).StatusCode);
    }

    [Fact]
    public async Task Native_auditing_check_records_the_answer_on_the_domain()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var id = await SourceAsync(collector.CollectorId);
        await admin.JsonAsync(HttpMethod.Post, $"/api/v1/data-sources/{id}/native-auditing/check", new { }, HttpStatusCode.Accepted);

        var outcome = await RunWithAnswerAsync(collector, "check_native_auditing", new JsonObject { ["status"] = "enabled", ["detail"] = "Directory Service Changes is on." });

        Assert.Equal("enabled", outcome.Result!["status"]!.GetValue<string>());
        Assert.Equal("enabled", await TestUsers.Scalar<string>(_server, _server.TenantA, "select native_auditing from core.directory_domains where data_source_id = $1", id));
        Assert.Equal(1, await CountAsync("select count(*) from core.directory_domains where data_source_id = $1 and native_auditing_checked_at is not null", id));
    }

    [Fact]
    public async Task Rescan_adds_new_controllers_keeps_the_ones_known_and_prefers_the_PDC_once()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var id = await SourceAsync(collector.CollectorId);
        var found = new JsonArray(
            new JsonObject { ["name"] = "dc1.corp.example.com", ["ip"] = "198.51.100.10", ["site"] = "HQ", ["isPdc"] = true, ["readOnly"] = false },
            new JsonObject { ["name"] = "dc2.corp.example.com", ["ip"] = "198.51.100.11", ["site"] = "HQ", ["isPdc"] = false, ["readOnly"] = true });
        await admin.JsonAsync(HttpMethod.Post, $"/api/v1/data-sources/{id}/domain-controllers/rescan", new { }, HttpStatusCode.Accepted);

        var first = await RunWithAnswerAsync(collector, "discover_controllers", found.DeepClone());

        Assert.Equal((2, 2), (first.Result!["found"]!.GetValue<int>(), first.Result["added"]!.GetValue<int>()));
        Assert.Equal("dc1.corp.example.com", await TestUsers.Scalar<string>(_server, _server.TenantA, "select name from core.domain_controllers where data_source_id = $1 and preferred", id));
        await TestUsers.ExecOn(_server, _server.TenantA, "update core.domain_controllers set included = false, ip_override = '198.51.100.99' where data_source_id = $1 and name like 'dc2%'", id);

        await admin.JsonAsync(HttpMethod.Post, $"/api/v1/data-sources/{id}/domain-controllers/rescan", new { }, HttpStatusCode.Accepted);
        var second = await RunWithAnswerAsync(collector, "discover_controllers", found.DeepClone());

        Assert.Equal(0, second.Result!["added"]!.GetValue<int>());
        Assert.Equal(2, await CountAsync("select count(*) from core.domain_controllers where data_source_id = $1", id));
        Assert.Equal(1, await CountAsync("select count(*) from core.domain_controllers where data_source_id = $1 and not included and ip_override = '198.51.100.99'", id));
    }

    [Fact]
    public async Task Scan_now_queues_a_run_per_kind_sends_scan_now_and_refuses_one_already_running()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var id = await SourceAsync(collector.CollectorId);

        await admin.JsonAsync(HttpMethod.Post, $"/api/v1/data-sources/{id}/scan", new { kinds = new[] { "identities", "structure" } }, HttpStatusCode.Accepted);
        var outcome = Assert.Single(await Engine.RunDueAsync(_server.TenantA, _ => true, DataSourceCommandJob.JobType, default));

        Assert.Equal("succeeded", outcome.Status);
        Assert.Equal(2, await CountAsync("select count(*) from core.scan_runs where data_source_id = $1 and status = 'queued' and trigger = 'manual'", id));
        var command = await AnswerAsync(collector, "scan_now", new JsonObject());
        Assert.Equal(outcome.Result!["scanRuns"]!["identities"]!.GetValue<string>(), command["payload"]!["scanRuns"]!["identities"]!.GetValue<string>());

        var again = await admin.SendAsync(HttpMethod.Post, $"/api/v1/data-sources/{id}/scan", new { kinds = new[] { "identities" } });
        Assert.Equal(HttpStatusCode.Conflict, again.StatusCode);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await admin.SendAsync(HttpMethod.Post, $"/api/v1/data-sources/{id}/scan", new { kinds = new[] { "everything" } })).StatusCode);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await admin.SendAsync(HttpMethod.Post, $"/api/v1/data-sources/{id}/scan", new { kinds = Array.Empty<string>() })).StatusCode);
    }

    private static JsonObject Passing() => new()
    {
        ["passed"] = true,
        ["checks"] = new JsonArray(new JsonObject { ["key"] = "credentials", ["status"] = "passed", ["message"] = "", ["field"] = "password" }),
        ["domain"] = new JsonObject { ["dnsName"] = "corp.example.com" },
        ["nativeAuditing"] = "unknown",
    };

    private static JsonObject Failing() => new()
    {
        ["passed"] = false,
        ["checks"] = new JsonArray(new JsonObject { ["key"] = "credentials", ["status"] = "failed", ["message"] = "The domain rejected this account or password.", ["field"] = "password" }),
    };

    [Fact]
    public async Task A_new_account_and_password_are_saved_only_after_the_collector_tests_them()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var id = await SourceAsync(collector.CollectorId);
        var accepted = await admin.JsonAsync(HttpMethod.Put, $"/api/v1/data-sources/{id}/connection",
            new { account = "svc-new@corp.example.com", password = "A-New-Lab-Only-Secret-77", version = 1 }, HttpStatusCode.Accepted);
        Assert.Equal(1, await CountAsync("select count(*) from core.directory_domains where data_source_id = $1 and account_upn = 'svc@corp.example.com'", id));

        var outcome = await RunWithJobAsync(DataSourceConnectionJob.JobType, collector, Passing());

        Assert.Equal(accepted.GetProperty("jobId").GetGuid(), outcome.Id);
        Assert.Equal("succeeded", outcome.Status);
        Assert.Equal(1, await CountAsync("select count(*) from core.directory_domains where data_source_id = $1 and account_upn = 'svc-new@corp.example.com'", id));
        Assert.Equal(2, await CountAsync("select version::bigint from core.data_sources where id = $1", id));
        Assert.Equal(1, await CountAsync("select count(*) from core.data_sources where id = $1 and secret_ref is not null", id));
        var source = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{id}");
        Assert.DoesNotContain("A-New-Lab-Only", source.GetRawText(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_connection_that_fails_the_test_changes_nothing_and_deletes_the_pending_secret()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var id = await SourceAsync(collector.CollectorId);
        var accepted = await admin.JsonAsync(HttpMethod.Put, $"/api/v1/data-sources/{id}/connection",
            new { account = "svc-new@corp.example.com", password = "A-Wrong-Lab-Only-Secret-12", version = 1 }, HttpStatusCode.Accepted);
        var reference = await TestUsers.Scalar<string>(_server, _server.TenantA, "select payload ->> 'credentialRef' from core.jobs where id = $1", accepted.GetProperty("jobId").GetGuid());
        Assert.Equal(1, await CountAsync("select count(*) from core.secrets where id = $1::uuid", reference));

        var outcome = await RunWithJobAsync(DataSourceConnectionJob.JobType, collector, Failing());

        Assert.Equal("failed", outcome.Status);
        Assert.Contains("validation.failed", outcome.Error!.ToJsonString());
        Assert.Equal(1, await CountAsync("select count(*) from core.directory_domains where data_source_id = $1 and account_upn = 'svc@corp.example.com'", id));
        Assert.Equal(1, await CountAsync("select version::bigint from core.data_sources where id = $1", id));
        Assert.Equal(0, await CountAsync("select count(*) from core.secrets where id = $1::uuid", reference));
    }

    [Fact]
    public async Task Changing_the_connection_needs_the_current_version_and_something_to_change()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var id = await SourceAsync(collector.CollectorId);
        var path = $"/api/v1/data-sources/{id}/connection";

        Assert.Equal(HttpStatusCode.Conflict, (await admin.SendAsync(HttpMethod.Put, path, new { account = "svc2@corp.example.com", version = 7 })).StatusCode);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await admin.SendAsync(HttpMethod.Put, path, new { version = 1 })).StatusCode);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await admin.SendAsync(HttpMethod.Put, path, new { account = "not an account", version = 1 })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.SendAsync(HttpMethod.Put, $"/api/v1/data-sources/{Guid.NewGuid()}/connection", new { account = "svc2@corp.example.com", version = 1 })).StatusCode);
    }

    private async Task<JobOutcome> RunWithJobAsync(string type, FakeCollector collector, JsonNode result)
    {
        var run = Engine.RunDueAsync(_server.TenantA, _ => true, type, default);
        await AnswerAsync(collector, "connection_test", result);
        return Assert.Single(await run);
    }
}

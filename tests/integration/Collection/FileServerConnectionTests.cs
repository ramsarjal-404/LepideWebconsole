using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Core.Collection;
using Lepide.Core.Collection.DataSources;
using Lepide.Infrastructure.Jobs;
using Lepide.Infrastructure.Testing;
using Lepide.Tests.Integration.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Tests.Integration.Collection;

/// <summary>
/// Changing a file server's connection (core-collection.md §4.2 <c>PUT /data-sources/{id}/connection</c>, §9.15; screen
/// settings-add-data-source-file-server §2.4 Modify), the connection test when a local-mode collector enrols (§9.9.6), and the
/// configuration tag that makes a running collector fetch a changed source (§9.3).
/// </summary>
[Collection(DatabaseCollection.Name)]
public sealed class FileServerConnectionTests : IClassFixture<ServerFixture>
{
    private const string Password = "Long-Enough-Password-2026";
    private const string NewSecret = "Lab-Only-Changed-Secret-51d0";
    private static int _address = 60;
    private readonly ServerFixture _server;

    public FileServerConnectionTests(ServerFixture server)
    {
        _server = server;
        _server.Factory.Services.GetRequiredService<IEntitlementOverrides>().Set(_server.TenantA.Id,
            new EntitlementOverride(null, null, new Dictionary<string, long?> { ["active_directory_domains"] = 1000, ["windows_file_servers"] = 1000 }));
    }

    private JobEngine Engine => _server.Factory.Services.GetRequiredService<JobEngine>();

    private async Task<AuthClient> AdminAsync()
    {
        var email = $"fc{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        await TestUsers.AddLocalUserAsync(_server, _server.TenantA, email, Password);
        var admin = new AuthClient(_server, ServerFixture.HostA, $"203.0.113.{Interlocked.Increment(ref _address) % 250 + 1}");
        await admin.SignInAsync(email, Password);
        return admin;
    }

    private async Task<FakeCollector> EnrolledAsync(AuthClient admin, object? tokenBody = null)
    {
        var token = (await admin.JsonAsync(HttpMethod.Post, "/api/v1/collectors/enrolment-tokens", tokenBody ?? new { }, HttpStatusCode.Created)).GetProperty("token").GetString()!;
        var collector = new FakeCollector(_server);
        Assert.Equal(HttpStatusCode.OK, (await collector.EnrolAsync(token)).StatusCode);
        return collector;
    }

    private async Task<FakeCollector> OnlineAsync(AuthClient admin, object? tokenBody = null)
    {
        var collector = await EnrolledAsync(admin, tokenBody);
        Assert.Equal(HttpStatusCode.OK, (await collector.HeartbeatAsync()).StatusCode);
        return collector;
    }

    private static string NewHost() => $"fc{Guid.NewGuid():N}"[..10] + ".lab.lepide.test";

    private static JsonObject Passed(string account = "svc-files@lab.lepide.test") => new()
    {
        ["passed"] = true,
        ["checks"] = new JsonArray(new JsonObject { ["key"] = "rights", ["status"] = "passed", ["message"] = "", ["field"] = null }),
        ["server"] = new JsonObject { ["domainOrWorkgroup"] = "lab.lepide.test", ["osVersion"] = "Windows Server 2025 Standard" },
        ["account"] = account,
        ["nativeAuditing"] = "enabled",
        ["nativeAuditingDetail"] = new JsonObject { ["sharesWithoutAuditing"] = new JsonArray("Public") },
    };

    private static JsonObject Failed(string message, string field) => new()
    {
        ["passed"] = false,
        ["checks"] = new JsonArray(new JsonObject { ["key"] = "rights", ["status"] = "failed", ["message"] = message, ["field"] = field }),
    };

    private static async Task<JsonObject> AnswerAsync(FakeCollector collector, JsonObject result, string kind = "connection_test")
    {
        var poll = JsonNode.Parse(await (await collector.SendAsync(HttpMethod.Get, "/commands?waitSeconds=20")).Content.ReadAsStringAsync())!;
        var command = Assert.Single(poll["commands"]!.AsArray())!.AsObject();
        Assert.Equal(kind, command["kind"]!.GetValue<string>());
        Assert.Equal(HttpStatusCode.NoContent, (await collector.SendAsync(HttpMethod.Post, $"/commands/{command["id"]}/result", new { status = "completed", result })).StatusCode);
        return command;
    }

    private Task<IReadOnlyList<JobOutcome>> RunAsync(string type) => Engine.RunDueAsync(_server.TenantA, _ => true, type, default);

    private async Task EvaluateHealthAsync()
    {
        await using (var scope = Engine.ScopeFor(_server.TenantA))
        {
            await scope.ServiceProvider.GetRequiredService<Lepide.Contracts.Platform.IJobScheduler>()
                .EnqueueAtAsync(SourceHealthJob.JobType, new JsonObject(), _server.Time.GetUtcNow(), null, default);
        }

        Assert.All(await RunAsync(SourceHealthJob.JobType), o => Assert.Equal("succeeded", o.Status));
    }

    private Task<T> ScalarAsync<T>(string sql, params object[] values) => TestUsers.Scalar<T>(_server, _server.TenantA, sql, values);

    private Task ExecAsync(string sql, params object[] values) => TestUsers.ExecOn(_server, _server.TenantA, sql, values);

    private async Task<Guid> AddAsync(AuthClient admin, object body, FakeCollector? collector)
    {
        await admin.JsonAsync(HttpMethod.Post, "/api/v1/data-sources", body, HttpStatusCode.Accepted);
        var run = RunAsync(DataSourceJobs.CreateType);
        if (collector is not null)
        {
            await AnswerAsync(collector, Passed());
        }

        var outcome = Assert.Single(await run);
        Assert.Equal("succeeded", outcome.Status);
        return Guid.Parse(outcome.Result!["dataSourceId"]!.GetValue<string>());
    }

    private Task<Guid> AddLocalAsync(AuthClient admin) =>
        AddAsync(admin, new { kind = "windows_file_server", host = NewHost(), collector = new { mode = "new" }, startNow = true }, null);

    private Task<Guid> AddRemoteAsync(AuthClient admin, FakeCollector collector) => AddAsync(admin, new
    {
        kind = "windows_file_server", host = NewHost(), collector = new { mode = "existing", id = collector.CollectorId },
        account = "svc-files@lab.lepide.test", password = "Lab-Only-First-Secret-90aa", startNow = true,
    }, collector);

    private static Task<JsonElement> SourceAsync(AuthClient admin, Guid id) => admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{id}");

    private static async Task<int> VersionAsync(AuthClient admin, Guid id) => (await SourceAsync(admin, id)).GetProperty("version").GetInt32();

    /// <summary>What a running collector does: the tag of a heartbeat, against the tag of the configuration it holds.</summary>
    private static async Task<string?> HeartbeatTagAsync(FakeCollector collector) =>
        JsonNode.Parse(await (await collector.HeartbeatAsync()).Content.ReadAsStringAsync())!["configEtag"]?.GetValue<string>();

    private static async Task<JsonNode> ConfigAsync(FakeCollector collector) =>
        JsonNode.Parse(await (await collector.SendAsync(HttpMethod.Get, "/config")).Content.ReadAsStringAsync())!;

    private static async Task<JsonNode> AssertToldAsync(FakeCollector collector, string? held)
    {
        Assert.NotEqual(held, await HeartbeatTagAsync(collector));
        return await ConfigAsync(collector);
    }

    // ---- The configuration tag ----

    [Fact]
    public async Task A_running_collector_is_told_when_a_source_is_added_stopped_started_or_removed()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineAsync(admin);
        await ConfigAsync(collector);
        var held = await HeartbeatTagAsync(collector);

        var id = await AddRemoteAsync(admin, collector);
        Assert.Single((await AssertToldAsync(collector, held))["sources"]!.AsArray());

        held = await HeartbeatTagAsync(collector);
        Assert.Equal(HttpStatusCode.OK, (await admin.SendAsync(HttpMethod.Post, $"/api/v1/data-sources/{id}/stop")).StatusCode);
        Assert.Equal("stopped", (await AssertToldAsync(collector, held))["sources"]![0]!["state"]!.GetValue<string>());

        held = await HeartbeatTagAsync(collector);
        Assert.Equal(HttpStatusCode.OK, (await admin.SendAsync(HttpMethod.Post, $"/api/v1/data-sources/{id}/start")).StatusCode);
        Assert.Equal("started", (await AssertToldAsync(collector, held))["sources"]![0]!["state"]!.GetValue<string>());

        held = await HeartbeatTagAsync(collector);
        Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(HttpMethod.Delete, $"/api/v1/data-sources/{id}")).StatusCode);
        Assert.Empty((await AssertToldAsync(collector, held))["sources"]!.AsArray());
    }

    [Fact]
    public async Task A_running_collector_is_told_when_a_domain_changes_its_audit_options_controllers_or_password()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineAsync(admin);
        var id = await CollectionSetup.NewSourceAsync(_server, _server.TenantA, collector.CollectorId);
        await ExecAsync("insert into core.directory_domains (data_source_id, dns_name, account_upn, upn_suffixes) values ($1, $2, 'svc@lab.lepide.test', array[$2]) on conflict do nothing",
            id, $"d{id:N}"[..12] + ".lab.lepide.test");
        var controller = Guid.NewGuid();
        await ExecAsync("insert into core.domain_controllers (id, data_source_id, name, ip) values ($1, $2, 'dc01.lab.lepide.test', '192.0.2.10')", controller, id);
        await ConfigAsync(collector);

        var held = await HeartbeatTagAsync(collector);
        await admin.JsonAsync(HttpMethod.Patch, $"/api/v1/data-sources/{id}/domain-controllers/{controller}", new { preferred = true, version = 1 });
        await AssertToldAsync(collector, held);

        held = await HeartbeatTagAsync(collector);
        await admin.JsonAsync(HttpMethod.Put, $"/api/v1/data-sources/{id}/connection", new { password = NewSecret, version = await VersionAsync(admin, id) }, HttpStatusCode.Accepted);
        var run = RunAsync(DataSourceConnectionJob.JobType);
        await AnswerAsync(collector, new JsonObject { ["passed"] = true, ["checks"] = new JsonArray() });
        Assert.Equal("succeeded", Assert.Single(await run).Status);
        await AssertToldAsync(collector, held);
    }

    // ---- Changing the connection ----

    [Fact]
    public async Task A_new_account_password_and_collector_are_saved_after_the_new_collector_tests_them()
    {
        var admin = await AdminAsync();
        using var first = await OnlineAsync(admin);
        using var second = await OnlineAsync(admin);
        var id = await AddRemoteAsync(admin, first);
        var oldSecret = await ScalarAsync<string>("select secret_ref from core.data_sources where id = $1", id);
        await ExecAsync("update core.data_sources set collector_state = 'credential_rejected' where id = $1", id);
        await EvaluateHealthAsync();
        Assert.Equal(1L, await ScalarAsync<long>("select count(*) from core.source_health_events where data_source_id = $1 and kind = 'credential_failed' and cleared_at is null", id));
        await ConfigAsync(first);
        await ConfigAsync(second);
        var (firstTag, secondTag) = (await HeartbeatTagAsync(first), await HeartbeatTagAsync(second));

        await admin.JsonAsync(HttpMethod.Put, $"/api/v1/data-sources/{id}/connection",
            new { account = "LAB\\svc-new", password = NewSecret, collectorId = second.CollectorId, version = await VersionAsync(admin, id) }, HttpStatusCode.Accepted);
        var run = RunAsync(DataSourceConnectionJob.JobType);
        var command = await AnswerAsync(second, Passed("svc-new@lab.lepide.test"));
        Assert.Equal("succeeded", Assert.Single(await run).Status);

        Assert.Equal(("windows_file_server", "remote", "LAB\\svc-new"),
            (command["payload"]!["sourceKind"]!.GetValue<string>(), command["payload"]!["mode"]!.GetValue<string>(), command["payload"]!["account"]!.GetValue<string>()));
        Assert.DoesNotContain(NewSecret, command.ToJsonString(), StringComparison.Ordinal);
        var source = await SourceAsync(admin, id);
        Assert.Equal(second.CollectorId, source.GetProperty("collector").GetProperty("id").GetGuid());
        Assert.Equal("svc-new@lab.lepide.test", source.GetProperty("fileServer").GetProperty("account").GetString());
        Assert.Equal("Windows Server 2025 Standard", source.GetProperty("fileServer").GetProperty("osVersion").GetString());
        Assert.Equal(0L, await ScalarAsync<long>("select count(*) from core.secrets where id = $1::uuid", oldSecret));
        Assert.Equal(1L, await ScalarAsync<long>("select count(*) from core.secrets k join core.data_sources s on s.secret_ref = k.id::text where s.id = $1 and k.pending_until is null", id));
        Assert.Equal("condition_ended", await ScalarAsync<string>("select cleared_reason from core.source_health_events where data_source_id = $1 and kind = 'credential_failed'", id));
        Assert.Empty((await AssertToldAsync(first, firstTag))["sources"]!.AsArray());
        Assert.Single((await AssertToldAsync(second, secondTag))["sources"]!.AsArray());
        Assert.Equal(1L, await ScalarAsync<long>("select count(*) from core.audit_log where action = 'core.data_source.connection_changed' and target_id = $1", id.ToString()));
    }

    [Fact]
    public async Task A_change_that_fails_the_test_keeps_the_old_connection_and_drops_the_new_secret()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineAsync(admin);
        var id = await AddRemoteAsync(admin, collector);
        var oldSecret = await ScalarAsync<string>("select secret_ref from core.data_sources where id = $1", id);
        var accepted = await admin.JsonAsync(HttpMethod.Put, $"/api/v1/data-sources/{id}/connection",
            new { password = NewSecret, version = await VersionAsync(admin, id) }, HttpStatusCode.Accepted);
        var pending = await ScalarAsync<string>("select payload ->> 'credentialRef' from core.jobs where id = $1", accepted.GetProperty("jobId").GetGuid());

        var run = RunAsync(DataSourceConnectionJob.JobType);
        await AnswerAsync(collector, Failed("fs rejected this account or password.", "password"));
        var outcome = Assert.Single(await run);

        Assert.Equal("failed", outcome.Status);
        Assert.Equal("fs rejected this account or password.", outcome.Error!["errors"]!["password"]![0]!.GetValue<string>());
        Assert.Equal(oldSecret, await ScalarAsync<string>("select secret_ref from core.data_sources where id = $1", id));
        Assert.Equal(0L, await ScalarAsync<long>("select count(*) from core.secrets where id = $1::uuid", pending));
    }

    [Fact]
    public async Task A_local_file_server_moved_to_an_existing_collector_needs_an_account_and_becomes_remote()
    {
        var admin = await AdminAsync();
        using var central = await OnlineAsync(admin);
        var id = await AddLocalAsync(admin);
        // An install command was made but never run: it must not take the file server back later.
        var token = (await admin.JsonAsync(HttpMethod.Post, "/api/v1/collectors/enrolment-tokens", new { dataSourceId = id }, HttpStatusCode.Created)).GetProperty("token").GetString()!;
        var path = $"/api/v1/data-sources/{id}/connection";
        var version = await VersionAsync(admin, id);

        async Task<JsonNode> RefusedAsync(object body)
        {
            var response = await admin.SendAsync(HttpMethod.Put, path, body);
            Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
            return JsonNode.Parse(await response.Content.ReadAsStringAsync())!["errors"]!;
        }

        var bare = await RefusedAsync(new { collectorId = central.CollectorId, version });
        Assert.Equal("Enter the account as user@domain or DOMAIN\\user.", bare["account"]![0]!.GetValue<string>());
        Assert.Equal("Enter the password.", bare["password"]![0]!.GetValue<string>());
        var shortHost = (await SourceAsync(admin, id)).GetProperty("name").GetString()!.Split('.')[0];
        var local = await RefusedAsync(new { collectorId = central.CollectorId, account = $"{shortHost}\\admin", password = NewSecret, version });
        Assert.Equal("Use a domain account. A file server in a workgroup needs its own collector.", local["account"]![0]!.GetValue<string>());
        Assert.Equal("Choose a collector.", (await RefusedAsync(new { account = "svc-files@lab.lepide.test", password = NewSecret, version }))["collectorId"]![0]!.GetValue<string>());

        await admin.JsonAsync(HttpMethod.Put, path, new { collectorId = central.CollectorId, account = "svc-files@lab.lepide.test", password = NewSecret, version }, HttpStatusCode.Accepted);
        var run = RunAsync(DataSourceConnectionJob.JobType);
        await AnswerAsync(central, Passed());
        Assert.Equal("succeeded", Assert.Single(await run).Status);

        var source = await SourceAsync(admin, id);
        var fs = source.GetProperty("fileServer");
        Assert.Equal(("remote", "installed"), (fs.GetProperty("mode").GetString(), fs.GetProperty("agentStatus").GetString()));
        Assert.Equal(JsonValueKind.Null, source.GetProperty("statusDetail").ValueKind);
        using var late = new FakeCollector(_server);
        Assert.Equal(HttpStatusCode.Unauthorized, (await late.EnrolAsync(token)).StatusCode);
    }

    [Fact]
    public async Task Installing_a_collector_on_a_remote_file_server_drops_the_account_and_its_secret()
    {
        var admin = await AdminAsync();
        using var central = await OnlineAsync(admin);
        var id = await AddRemoteAsync(admin, central);
        var secret = await ScalarAsync<string>("select secret_ref from core.data_sources where id = $1", id);
        await ConfigAsync(central);
        var held = await HeartbeatTagAsync(central);

        using var own = await EnrolledAsync(admin, new { dataSourceId = id });

        var fs = (await SourceAsync(admin, id)).GetProperty("fileServer");
        Assert.Equal("local", fs.GetProperty("mode").GetString());
        Assert.Equal(JsonValueKind.Null, fs.GetProperty("account").ValueKind);
        Assert.Equal(0L, await ScalarAsync<long>("select count(*) from core.secrets where id = $1::uuid", secret));
        Assert.Empty((await AssertToldAsync(central, held))["sources"]!.AsArray());
    }

    // ---- The test at enrolment ----

    [Fact]
    public async Task The_first_heartbeat_of_an_installed_collector_tests_the_file_server_once_and_stores_what_it_found()
    {
        var admin = await AdminAsync();
        var id = await AddLocalAsync(admin);
        using var collector = await OnlineAsync(admin, new { dataSourceId = id });
        await collector.HeartbeatAsync();

        var run = RunAsync(DataSourceJobs.TestType);
        var command = await AnswerAsync(collector, Passed());
        Assert.Equal("succeeded", Assert.Single(await run).Status);

        Assert.Equal("local", command["payload"]!["mode"]!.GetValue<string>());
        var fs = (await SourceAsync(admin, id)).GetProperty("fileServer");
        Assert.Equal("Windows Server 2025 Standard", fs.GetProperty("osVersion").GetString());
        Assert.Equal("lab.lepide.test", fs.GetProperty("domainOrWorkgroup").GetString());
        Assert.Equal("enabled", fs.GetProperty("nativeAuditing").GetString());
        Assert.Equal("Public", fs.GetProperty("nativeAuditingDetail").GetProperty("sharesWithoutAuditing")[0].GetString());
        await collector.HeartbeatAsync();
        Assert.Empty(await RunAsync(DataSourceJobs.TestType));
    }

    [Fact]
    public async Task A_failed_test_at_enrolment_marks_the_file_server_failed_until_a_test_passes()
    {
        const string Reason = "The collector service cannot read the Security log on fs. Run the collector installer again with the command shown by Install agent.";
        var admin = await AdminAsync();
        var id = await AddLocalAsync(admin);
        using var collector = await OnlineAsync(admin, new { dataSourceId = id });

        var run = RunAsync(DataSourceJobs.TestType);
        await AnswerAsync(collector, Failed(Reason, "account"));
        await run;
        await EvaluateHealthAsync();

        var source = await SourceAsync(admin, id);
        Assert.Equal(("failed", Reason), (source.GetProperty("status").GetString(), source.GetProperty("statusDetail").GetString()));

        await admin.JsonAsync(HttpMethod.Post, $"/api/v1/data-sources/{id}/test-connection", new { }, HttpStatusCode.Accepted);
        run = RunAsync(DataSourceJobs.TestType);
        await AnswerAsync(collector, Passed());
        await run;
        await EvaluateHealthAsync();
        Assert.Equal("configuring", (await SourceAsync(admin, id)).GetProperty("status").GetString());
    }

    // ---- Scan now and Check again ----

    [Fact]
    public async Task Scan_now_sends_the_file_servers_scans_to_its_collector()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineAsync(admin);
        var id = await AddRemoteAsync(admin, collector);

        await admin.JsonAsync(HttpMethod.Post, $"/api/v1/data-sources/{id}/scan", new { kinds = new[] { "structure", "permissions" } }, HttpStatusCode.Accepted);
        Assert.Equal("succeeded", Assert.Single(await RunAsync(DataSourceCommandJob.JobType)).Status);
        var command = await AnswerAsync(collector, new JsonObject { ["accepted"] = 2 }, "scan_now");

        Assert.Equal("windows_file_server", command["payload"]!["sourceKind"]!.GetValue<string>());
        Assert.Equal(["permissions", "structure"], command["payload"]!["scanRuns"]!.AsObject().Select(r => r.Key).Order());
        Assert.Equal(2L, await ScalarAsync<long>("select count(*) from core.scan_runs where data_source_id = $1 and status = 'queued'", id));
    }

    [Fact]
    public async Task Check_again_stores_the_native_auditing_of_a_file_server()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineAsync(admin);
        var id = await AddRemoteAsync(admin, collector);

        await admin.JsonAsync(HttpMethod.Post, $"/api/v1/data-sources/{id}/native-auditing/check", new { }, HttpStatusCode.Accepted);
        var run = RunAsync(DataSourceCommandJob.JobType);
        var command = await AnswerAsync(collector, new JsonObject
        {
            ["status"] = "not_enabled", ["detail"] = "audit File System is not set", ["nativeAuditingDetail"] = new JsonObject { ["sharesWithoutAuditing"] = new JsonArray("HR") },
        }, "check_native_auditing");
        Assert.Equal("succeeded", Assert.Single(await run).Status);

        Assert.Equal(("windows_file_server", "remote"), (command["payload"]!["sourceKind"]!.GetValue<string>(), command["payload"]!["mode"]!.GetValue<string>()));
        var fs = (await SourceAsync(admin, id)).GetProperty("fileServer");
        Assert.Equal("not_enabled", fs.GetProperty("nativeAuditing").GetString());
        Assert.Equal("HR", fs.GetProperty("nativeAuditingDetail").GetProperty("sharesWithoutAuditing")[0].GetString());
    }
}

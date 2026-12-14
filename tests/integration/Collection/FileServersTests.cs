using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Core.Collection.DataSources;
using Lepide.Infrastructure.Jobs;
using Lepide.Infrastructure.Testing;
using Lepide.Tests.Integration.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Tests.Integration.Collection;

/// <summary>
/// Windows file servers as data sources (core-collection.md §4.2, §4.2.1, §9.9.1, §9.9.6; screen settings-add-data-source-file-server):
/// local mode (the collector is installed on the server), remote mode (an existing collector with a domain account), the Install agent
/// token, the audit policy, shares, Uninstall agent and removal. TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-02, 06, 12 and 13.
/// </summary>
[Collection(DatabaseCollection.Name)]
public sealed class FileServersTests : IClassFixture<ServerFixture>
{
    private const string Password = "Long-Enough-Password-2026";
    private static int _address = 120;
    private readonly ServerFixture _server;

    public FileServersTests(ServerFixture server)
    {
        _server = server;
        Limits(1000);
    }

    private void Limits(long fileServers) => _server.Factory.Services.GetRequiredService<IEntitlementOverrides>()
        .Set(_server.TenantA.Id, new EntitlementOverride(null, null, new Dictionary<string, long?> { ["active_directory_domains"] = 1000, ["windows_file_servers"] = fileServers }));

    private JobEngine Engine => _server.Factory.Services.GetRequiredService<JobEngine>();

    private async Task<AuthClient> AdminAsync()
    {
        var email = $"fs{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        await TestUsers.AddLocalUserAsync(_server, _server.TenantA, email, Password);
        var admin = new AuthClient(_server, ServerFixture.HostA, $"203.0.113.{Interlocked.Increment(ref _address) % 250 + 1}");
        await admin.SignInAsync(email, Password);
        return admin;
    }

    private async Task<FakeCollector> OnlineCollectorAsync(AuthClient admin, object? tokenBody = null)
    {
        var token = (await admin.JsonAsync(HttpMethod.Post, "/api/v1/collectors/enrolment-tokens", tokenBody ?? new { }, HttpStatusCode.Created)).GetProperty("token").GetString()!;
        var collector = new FakeCollector(_server);
        Assert.Equal(HttpStatusCode.OK, (await collector.EnrolAsync(token)).StatusCode);
        await collector.HeartbeatAsync();
        return collector;
    }

    private static string NewHost() => $"fs{Guid.NewGuid():N}"[..10] + ".lab.lepide.test";

    private static object Local(string host, bool startNow = true, Guid? policyId = null) =>
        new { kind = "windows_file_server", host, collector = new { mode = "new" }, policyId, startNow };

    private static object Remote(string host, Guid collectorId, string? account = "svc-files@LAB.lepide.test", string? password = "Lab-Only-Files-Secret-7c1e") =>
        new { kind = "windows_file_server", host, collector = new { mode = "existing", id = collectorId }, account, password, startNow = true };

    private static JsonObject Passed(string host) => new()
    {
        ["passed"] = true,
        ["checks"] = new JsonArray(
            new JsonObject { ["key"] = "name_resolution", ["status"] = "passed", ["message"] = "", ["field"] = "host" },
            new JsonObject { ["key"] = "credentials", ["status"] = "passed", ["message"] = "", ["field"] = "password" },
            new JsonObject { ["key"] = "native_auditing", ["status"] = "warning", ["message"] = $"Lepide has not yet seen a file-access record from {host}.", ["field"] = null },
            new JsonObject { ["key"] = "failover_cluster", ["status"] = "passed", ["message"] = "", ["field"] = null }),
        ["server"] = new JsonObject { ["domainOrWorkgroup"] = "lab.lepide.test", ["osVersion"] = "Windows Server 2022 Standard" },
        ["account"] = "svc-files@lab.lepide.test",
        ["nativeAuditing"] = "unknown",
    };

    private static JsonObject Failed() => new()
    {
        ["passed"] = false,
        ["checks"] = new JsonArray(
            new JsonObject { ["key"] = "name_resolution", ["status"] = "passed", ["message"] = "", ["field"] = "host" },
            new JsonObject { ["key"] = "rights", ["status"] = "failed", ["message"] = "The account must be a member of the Administrators group on fs.", ["field"] = "account" }),
    };

    /// <summary>Plays the collector for one connection test and returns the command it was sent.</summary>
    private static async Task<JsonObject> AnswerAsync(FakeCollector collector, JsonObject result)
    {
        var poll = JsonNode.Parse(await (await collector.SendAsync(HttpMethod.Get, "/commands?waitSeconds=20")).Content.ReadAsStringAsync())!;
        var command = Assert.Single(poll["commands"]!.AsArray())!.AsObject();
        Assert.Equal("connection_test", command["kind"]!.GetValue<string>());
        Assert.Equal(HttpStatusCode.NoContent,
            (await collector.SendAsync(HttpMethod.Post, $"/commands/{command["id"]}/result", new { status = "completed", result })).StatusCode);
        return command;
    }

    private Task<IReadOnlyList<JobOutcome>> RunAsync(string type) => Engine.RunDueAsync(_server.TenantA, _ => true, type, default);

    private Task<T> ScalarAsync<T>(string sql, params object[] values) => TestUsers.Scalar<T>(_server, _server.TenantA, sql, values);

    private async Task<Guid> AddLocalAsync(AuthClient admin, string host, bool startNow = true)
    {
        await admin.JsonAsync(HttpMethod.Post, "/api/v1/data-sources", Local(host, startNow), HttpStatusCode.Accepted);
        var outcome = Assert.Single(await RunAsync(DataSourceJobs.CreateType));
        Assert.Equal("succeeded", outcome.Status);
        return Guid.Parse(outcome.Result!["dataSourceId"]!.GetValue<string>());
    }

    private async Task<(Guid Id, JsonObject Command)> AddRemoteAsync(AuthClient admin, FakeCollector collector, string host)
    {
        await admin.JsonAsync(HttpMethod.Post, "/api/v1/data-sources", Remote(host, collector.CollectorId), HttpStatusCode.Accepted);
        var run = RunAsync(DataSourceJobs.CreateType);
        var command = await AnswerAsync(collector, Passed(host));
        var outcome = Assert.Single(await run);
        Assert.Equal("succeeded", outcome.Status);
        return (Guid.Parse(outcome.Result!["dataSourceId"]!.GetValue<string>()), command);
    }

    private Task<Guid> AuditAllAsync() => ScalarAsync<Guid>("select id from core.file_audit_policies where built_in_key = 'audit_all'");

    [Fact]
    public async Task Local_mode_stores_the_file_server_at_once_waiting_for_its_collector()
    {
        var admin = await AdminAsync();
        var host = NewHost();

        var id = await AddLocalAsync(admin, host);

        var source = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{id}");
        Assert.Equal("windows_file_server", source.GetProperty("kind").GetString());
        Assert.Equal(host, source.GetProperty("name").GetString());
        Assert.Equal("configuring", source.GetProperty("status").GetString());
        Assert.Equal("Waiting for the collector to be installed.", source.GetProperty("statusDetail").GetString());
        Assert.Equal(JsonValueKind.Null, source.GetProperty("collector").ValueKind);
        Assert.Equal(JsonValueKind.Null, source.GetProperty("activeDirectory").ValueKind);
        var fs = source.GetProperty("fileServer");
        Assert.Equal(host, fs.GetProperty("host").GetString());
        Assert.Equal("not_installed", fs.GetProperty("agentStatus").GetString());
        Assert.Equal("configuring", fs.GetProperty("auditingStatus").GetString());
        Assert.Equal("unknown", fs.GetProperty("nativeAuditing").GetString());
        Assert.Equal("Audit all", fs.GetProperty("policy").GetProperty("name").GetString());
        Assert.Equal(await AuditAllAsync(), fs.GetProperty("policy").GetProperty("id").GetGuid());
        Assert.Equal(JsonValueKind.Null, fs.GetProperty("account").ValueKind);
        Assert.Equal(0, fs.GetProperty("shareCount").GetInt32());
        Assert.Equal(JsonValueKind.Null, fs.GetProperty("enrolmentTokenExpiresAt").ValueKind);
        Assert.Equal(0L, await ScalarAsync<long>("select count(*) from core.collector_commands where data_source_id = $1", id));
        Assert.Equal(1L, await ScalarAsync<long>("select count(*) from core.audit_log where action = 'core.data_source.created' and target_id = $1", id.ToString()));

        // Not started now: stopped, with no waiting detail.
        var stopped = await AddLocalAsync(admin, NewHost(), startNow: false);
        var other = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{stopped}");
        Assert.Equal("stopped", other.GetProperty("status").GetString());
        Assert.Equal("stopped", other.GetProperty("fileServer").GetProperty("auditingStatus").GetString());
    }

    [Fact]
    public async Task Install_agent_token_marks_the_server_enrolling_and_enrolment_assigns_it_installed()
    {
        var admin = await AdminAsync();
        var id = await AddLocalAsync(admin, NewHost());

        var created = await admin.JsonAsync(HttpMethod.Post, "/api/v1/collectors/enrolment-tokens", new { dataSourceId = id }, HttpStatusCode.Created);
        var token = created.GetProperty("token").GetString()!;
        Assert.EndsWith(" FILESERVER=1", created.GetProperty("installCommand").GetString(), StringComparison.Ordinal);
        var enrolling = (await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{id}")).GetProperty("fileServer");
        Assert.Equal("enrolling", enrolling.GetProperty("agentStatus").GetString());
        Assert.Equal(created.GetProperty("expiresAt").GetDateTimeOffset(), enrolling.GetProperty("enrolmentTokenExpiresAt").GetDateTimeOffset());

        using var collector = new FakeCollector(_server);
        Assert.Equal(HttpStatusCode.OK, (await collector.EnrolAsync(token)).StatusCode);
        await collector.HeartbeatAsync();

        var source = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{id}");
        Assert.Equal(collector.CollectorId, source.GetProperty("collector").GetProperty("id").GetGuid());
        Assert.Equal("installed", source.GetProperty("fileServer").GetProperty("agentStatus").GetString());
        Assert.Equal(JsonValueKind.Null, source.GetProperty("fileServer").GetProperty("enrolmentTokenExpiresAt").ValueKind);
        Assert.Equal(JsonValueKind.Null, source.GetProperty("statusDetail").ValueKind);
        Assert.Equal(collector.CollectorId, await ScalarAsync<Guid>("select installed_collector_id from core.file_servers where data_source_id = $1", id));

        // The token works once.
        using var second = new FakeCollector(_server);
        Assert.Equal(HttpStatusCode.Unauthorized, (await second.EnrolAsync(token)).StatusCode);

        // The collector's configuration names the file server.
        var config = JsonNode.Parse(await (await collector.SendAsync(HttpMethod.Get, "/config")).Content.ReadAsStringAsync())!;
        var assigned = Assert.Single(config["sources"]!.AsArray())!;
        Assert.Equal("windows_file_server", assigned["kind"]!.GetValue<string>());
        Assert.Equal("local", assigned["connection"]!["mode"]!.GetValue<string>());

        // Offline when its collector is.
        await TestUsers.ExecOn(_server, _server.TenantA, "update core.collectors set status = 'offline' where id = $1", collector.CollectorId);
        Assert.Equal("offline", (await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{id}")).GetProperty("fileServer").GetProperty("agentStatus").GetString());
    }

    [Fact]
    public async Task Cancelling_the_install_token_puts_the_server_back_to_not_installed()
    {
        var admin = await AdminAsync();
        var id = await AddLocalAsync(admin, NewHost());
        var created = await admin.JsonAsync(HttpMethod.Post, "/api/v1/collectors/enrolment-tokens", new { dataSourceId = id }, HttpStatusCode.Created);

        Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(HttpMethod.Delete, $"/api/v1/collectors/enrolment-tokens/{created.GetProperty("id").GetGuid()}")).StatusCode);

        Assert.Equal("not_installed", (await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{id}")).GetProperty("fileServer").GetProperty("agentStatus").GetString());
    }

    [Fact]
    public async Task Remote_mode_tests_through_the_existing_collector_then_stores_the_account_and_server_details()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var host = NewHost();

        var (id, command) = await AddRemoteAsync(admin, collector, host);

        Assert.Equal("windows_file_server", command["payload"]!["sourceKind"]!.GetValue<string>());
        Assert.Equal(host, command["payload"]!["host"]!.GetValue<string>());
        Assert.Equal("remote", command["payload"]!["mode"]!.GetValue<string>());
        Assert.DoesNotContain("Lab-Only-Files-Secret", command.ToJsonString(), StringComparison.Ordinal);
        var source = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{id}");
        Assert.Equal(collector.CollectorId, source.GetProperty("collector").GetProperty("id").GetGuid());
        var fs = source.GetProperty("fileServer");
        Assert.Equal("svc-files@lab.lepide.test", fs.GetProperty("account").GetString());
        Assert.Equal("lab.lepide.test", fs.GetProperty("domainOrWorkgroup").GetString());
        Assert.Equal("Windows Server 2022 Standard", fs.GetProperty("osVersion").GetString());
        Assert.Equal("installed", fs.GetProperty("agentStatus").GetString());
        Assert.Equal("configuring", fs.GetProperty("auditingStatus").GetString());
        Assert.DoesNotContain("secret", source.GetRawText(), StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1L, await ScalarAsync<long>(
            "select count(*) from core.secrets k join core.data_sources s on s.secret_ref = k.id::text where s.id = $1 and k.pending_until is null", id));

        var config = JsonNode.Parse(await (await collector.SendAsync(HttpMethod.Get, "/config")).Content.ReadAsStringAsync())!;
        var assigned = config["sources"]!.AsArray().Single(s => s!["dataSourceId"]!.GetValue<string>() == id.ToString())!;
        Assert.Equal(host, assigned["connection"]!["host"]!.GetValue<string>());
        Assert.Equal("remote", assigned["connection"]!["mode"]!.GetValue<string>());
        Assert.Equal("svc-files@lab.lepide.test", assigned["connection"]!["account"]!.GetValue<string>());
    }

    [Fact]
    public async Task A_failed_remote_test_stores_nothing_and_names_the_field()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var host = NewHost();
        await admin.JsonAsync(HttpMethod.Post, "/api/v1/data-sources", Remote(host, collector.CollectorId), HttpStatusCode.Accepted);

        var run = RunAsync(DataSourceJobs.CreateType);
        await AnswerAsync(collector, Failed());
        var outcome = Assert.Single(await run);

        Assert.Equal("failed", outcome.Status);
        Assert.Equal("validation.failed", outcome.Error!["code"]!.GetValue<string>());
        Assert.Equal("The account must be a member of the Administrators group on fs.", outcome.Error["errors"]!["account"]![0]!.GetValue<string>());
        Assert.Equal(0L, await ScalarAsync<long>("select count(*) from core.data_sources where name = $1", host));
    }

    [Fact]
    public async Task Testing_a_remote_file_server_before_saving_runs_the_test_and_keeps_nothing()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var host = NewHost();
        await admin.JsonAsync(HttpMethod.Post, "/api/v1/data-sources/test-connection", Remote(host, collector.CollectorId), HttpStatusCode.Accepted);

        var run = RunAsync(DataSourceJobs.TestType);
        var command = await AnswerAsync(collector, Passed(host));
        var outcome = Assert.Single(await run);

        Assert.Equal("succeeded", outcome.Status);
        Assert.Equal(host, command["payload"]!["host"]!.GetValue<string>());
        Assert.Equal(0L, await ScalarAsync<long>("select count(*) from core.data_sources where name = $1", host));
    }

    [Theory]
    [InlineData("{\"kind\":\"windows_file_server\",\"host\":\"  \",\"collector\":{\"mode\":\"new\"}}", "host", "Enter the file server's name or IP address.")]
    [InlineData("{\"kind\":\"windows_file_server\",\"host\":\"fs 01\",\"collector\":{\"mode\":\"new\"}}", "host", "Enter the file server's name or IP address.")]
    [InlineData("{\"kind\":\"windows_file_server\",\"host\":\"fs01.lab.lepide.test\",\"collector\":{\"mode\":\"sideways\"}}", "collector", "Choose how the file server is read.")]
    [InlineData("{\"kind\":\"windows_file_server\",\"host\":\"fs01.lab.lepide.test\",\"collector\":{\"mode\":\"existing\"},\"account\":\"svc@lab.lepide.test\",\"password\":\"x\"}", "collector", "Choose a collector.")]
    [InlineData("{\"kind\":\"windows_file_server\",\"host\":\"fs01.lab.lepide.test\",\"collector\":{\"mode\":\"new\"},\"policyId\":\"00000000-0000-0000-0000-000000000001\"}", "policyId", "Choose an audit policy.")]
    public async Task Add_refuses_a_body_the_screen_would_refuse(string json, string field, string message)
    {
        var admin = await AdminAsync();
        var response = await admin.SendAsync(HttpMethod.Post, "/api/v1/data-sources", JsonSerializer.Deserialize<JsonElement>(json));
        Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
        var problem = JsonNode.Parse(await response.Content.ReadAsStringAsync())!;
        Assert.Equal(message, problem["errors"]![field]![0]!.GetValue<string>());
    }

    [Fact]
    public async Task Remote_mode_needs_a_domain_account_and_a_password()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);

        async Task<JsonNode> RefusedAsync(object body)
        {
            var response = await admin.SendAsync(HttpMethod.Post, "/api/v1/data-sources", body);
            Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
            return JsonNode.Parse(await response.Content.ReadAsStringAsync())!["errors"]!;
        }

        var none = await RefusedAsync(Remote("fs01.lab.lepide.test", collector.CollectorId, account: null, password: null));
        Assert.Equal("Enter the account as user@domain or DOMAIN\\user.", none["account"]![0]!.GetValue<string>());
        Assert.Equal("Enter the password.", none["password"]![0]!.GetValue<string>());

        var local = await RefusedAsync(Remote("fs01.lab.lepide.test", collector.CollectorId, account: "FS01\\admin"));
        Assert.Equal("Use a domain account. A file server in a workgroup needs its own collector.", local["account"]![0]!.GetValue<string>());
    }

    [Fact]
    public async Task The_same_host_cannot_be_added_twice_whatever_its_case()
    {
        var admin = await AdminAsync();
        var host = NewHost();
        await AddLocalAsync(admin, host);

        var again = await admin.SendAsync(HttpMethod.Post, "/api/v1/data-sources", Local(host.ToUpperInvariant()));

        Assert.Equal(HttpStatusCode.Conflict, again.StatusCode);
        Assert.Contains("conflict.duplicate", await again.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Adding_at_the_licence_limit_is_refused()
    {
        var admin = await AdminAsync();
        var configured = await ScalarAsync<long>("select count(*) from core.data_sources where kind = 'windows_file_server' and removed_at is null");
        Limits(configured);
        try
        {
            var response = await admin.SendAsync(HttpMethod.Post, "/api/v1/data-sources", Local(NewHost()));
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
            Assert.Contains("forbidden.licence_limit", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        }
        finally
        {
            Limits(1000);
        }
    }

    [Fact]
    public async Task The_audit_policy_is_changed_through_patch_and_only_a_file_server_has_one()
    {
        var admin = await AdminAsync();
        var id = await AddLocalAsync(admin, NewHost());
        var policy = Guid.NewGuid();
        await TestUsers.ExecOn(_server, _server.TenantA, "insert into core.file_audit_policies (id, name) values ($1, $2)", policy, $"Finance {policy:N}");
        var version = (await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{id}")).GetProperty("version").GetInt32();

        var changed = await admin.JsonAsync(HttpMethod.Patch, $"/api/v1/data-sources/{id}", new { policyId = policy, version });

        Assert.Equal(policy, changed.GetProperty("fileServer").GetProperty("policy").GetProperty("id").GetGuid());
        var unknown = await admin.SendAsync(HttpMethod.Patch, $"/api/v1/data-sources/{id}", new { policyId = Guid.NewGuid(), version = version + 1 });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, unknown.StatusCode);

        var domain = await CollectionSetup.NewSourceAsync(_server, _server.TenantA, null);
        var directory = await admin.SendAsync(HttpMethod.Patch, $"/api/v1/data-sources/{domain}", new { policyId = policy, version = 1 });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, directory.StatusCode);
        Assert.Contains("Only a file server has an audit policy.", await directory.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Shares_lists_the_share_resources_of_the_file_server()
    {
        var admin = await AdminAsync();
        var host = NewHost();
        var id = await AddLocalAsync(admin, host);
        var share = Guid.NewGuid();
        await TestUsers.ExecOn(_server, _server.TenantA,
            """
            insert into core.resources (id, data_source_id, source_key, kind, path, name, attributes, first_seen_at, last_seen_at)
            values ($1, $2, 'share:finance', 'share', $3, 'Finance', '{"localPath":"D:\\Shares\\Finance"}', now(), '2026-12-10T08:00:00Z'),
                   ($4, $2, '7:0001', 'folder', $5, 'Payroll', '{}', now(), now()),
                   ($6, $2, 'share:old', 'share', $7, 'Old', '{}', now(), now())
            """, share, id, $"\\\\{host}\\Finance", Guid.NewGuid(), $"\\\\{host}\\Finance\\Payroll", Guid.NewGuid(), $"\\\\{host}\\Old");
        await TestUsers.ExecOn(_server, _server.TenantA, "update core.resources set parent_id = $1 where data_source_id = $2 and kind = 'folder'", share, id);
        await TestUsers.ExecOn(_server, _server.TenantA, "update core.resources set deleted_at = now() where data_source_id = $1 and source_key = 'share:old'", id);

        var shares = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{id}/shares");

        var item = Assert.Single(shares.GetProperty("items").EnumerateArray());
        Assert.Equal("Finance", item.GetProperty("name").GetString());
        Assert.Equal($"\\\\{host}\\Finance", item.GetProperty("path").GetString());
        Assert.Equal("D:\\Shares\\Finance", item.GetProperty("localPath").GetString());
        Assert.Equal(1, item.GetProperty("folderCount").GetInt32());
        Assert.Equal(DateTimeOffset.Parse("2026-12-10T08:00:00Z", System.Globalization.CultureInfo.InvariantCulture), item.GetProperty("lastScannedAt").GetDateTimeOffset());
        Assert.Equal(1, (await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{id}")).GetProperty("fileServer").GetProperty("shareCount").GetInt32());
    }

    [Fact]
    public async Task Uninstall_agent_revokes_a_collector_installed_for_the_server_and_only_unassigns_a_shared_one()
    {
        var admin = await AdminAsync();
        var own = await AddLocalAsync(admin, NewHost());
        using var ownCollector = await OnlineCollectorAsync(admin, new { dataSourceId = own });
        using var shared = await OnlineCollectorAsync(admin);
        var (remote, _) = await AddRemoteAsync(admin, shared, NewHost());
        var notInstalled = await AddLocalAsync(admin, NewHost());

        var response = await admin.JsonAsync(HttpMethod.Post, "/api/v1/data-sources/bulk", new { command = "uninstall_agent", ids = new[] { own, remote, notInstalled } });

        var results = response.GetProperty("results").EnumerateArray().ToDictionary(r => r.GetProperty("id").GetGuid());
        Assert.Equal("succeeded", results[own].GetProperty("status").GetString());
        Assert.Equal("succeeded", results[remote].GetProperty("status").GetString());
        Assert.Equal("skipped", results[notInstalled].GetProperty("status").GetString());
        Assert.Equal("No agent is installed", results[notInstalled].GetProperty("error").GetString());

        Assert.Equal("revoked", await ScalarAsync<string>("select status from core.collectors where id = $1", ownCollector.CollectorId));
        Assert.Equal("online", await ScalarAsync<string>("select status from core.collectors where id = $1", shared.CollectorId));
        foreach (var id in new[] { own, remote })
        {
            var source = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{id}");
            Assert.Equal("stopped", source.GetProperty("status").GetString());
            Assert.Equal(JsonValueKind.Null, source.GetProperty("collector").ValueKind);
            Assert.Equal("not_installed", source.GetProperty("fileServer").GetProperty("agentStatus").GetString());
        }

        Assert.Equal(HttpStatusCode.Unauthorized, (await ownCollector.HeartbeatAsync()).StatusCode);
        Assert.Equal(1L, await ScalarAsync<long>("select count(*) from core.audit_log where action = 'core.collector.revoked' and target_id = $1", ownCollector.CollectorId.ToString()));
    }

    [Fact]
    public async Task Removing_a_file_server_revokes_the_collector_installed_for_it()
    {
        var admin = await AdminAsync();
        var id = await AddLocalAsync(admin, NewHost());
        using var collector = await OnlineCollectorAsync(admin, new { dataSourceId = id });

        Assert.Equal(HttpStatusCode.NoContent, (await admin.SendAsync(HttpMethod.Delete, $"/api/v1/data-sources/{id}")).StatusCode);

        Assert.Equal("revoked", await ScalarAsync<string>("select status from core.collectors where id = $1", collector.CollectorId));
        Assert.Equal(0L, await ScalarAsync<long>("select count(*) from core.file_servers where data_source_id = $1", id));
        Assert.Equal(HttpStatusCode.NotFound, (await admin.SendAsync(HttpMethod.Get, $"/api/v1/data-sources/{id}")).StatusCode);
    }

    [Fact]
    public async Task Another_tenants_file_server_is_not_found_and_bulk_reports_it_not_found()
    {
        var admin = await AdminAsync();
        var foreign = Guid.NewGuid();
        await TestUsers.ExecOn(_server, _server.TenantB,
            "insert into core.data_sources (id, kind, name, status) values ($1, 'windows_file_server', $2, 'healthy')", foreign, $"fs{foreign:N}.lab.lepide.test");
        await TestUsers.ExecOn(_server, _server.TenantB,
            "insert into core.file_servers (data_source_id, host, mode, agent_status, policy_id) select $1, $2, 'local', 'installed', id from core.file_audit_policies where built_in_key = 'audit_all'",
            foreign, $"fs{foreign:N}.lab.lepide.test");
        var own = await AddLocalAsync(admin, NewHost());

        Assert.Equal(HttpStatusCode.NotFound, (await admin.SendAsync(HttpMethod.Get, $"/api/v1/data-sources/{foreign}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.SendAsync(HttpMethod.Get, $"/api/v1/data-sources/{foreign}/shares")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.SendAsync(HttpMethod.Patch, $"/api/v1/data-sources/{foreign}", new { version = 1, name = "x" })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.SendAsync(HttpMethod.Delete, $"/api/v1/data-sources/{foreign}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.SendAsync(HttpMethod.Post, $"/api/v1/data-sources/{foreign}/stop")).StatusCode);
        var token = await admin.SendAsync(HttpMethod.Post, "/api/v1/collectors/enrolment-tokens", new { dataSourceId = foreign });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, token.StatusCode);

        foreach (var command in new[] { "stop", "uninstall_agent", "remove" })
        {
            var bulk = await admin.JsonAsync(HttpMethod.Post, "/api/v1/data-sources/bulk", new { command, ids = new[] { own, foreign } });
            var foreignResult = bulk.GetProperty("results").EnumerateArray().Single(r => r.GetProperty("id").GetGuid() == foreign);
            Assert.Equal("not_found.data_source", foreignResult.GetProperty("error").GetString());
        }

        Assert.Equal("healthy", await TestUsers.Scalar<string>(_server, _server.TenantB, "select status from core.data_sources where id = $1", foreign));
        Assert.Equal(0L, await TestUsers.Scalar<long>(_server, _server.TenantB, "select count(*) from core.data_sources where id = $1 and removed_at is not null", foreign));
    }
}

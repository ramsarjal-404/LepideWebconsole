using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Core.Collection.DataSources;
using Lepide.Infrastructure.Jobs;
using Lepide.Infrastructure.Testing;
using Lepide.Tests.Integration.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Tests.Integration.Collection;

/// <summary>
/// Data sources, Active Directory (core-collection.md §4.2, §9.8.6, §9.15): add through the collector's connection test, test before saving,
/// change, start and stop, remove, domain controllers; and TC-COLL-26 for the Active Directory kind (no secret anywhere).
/// </summary>
[Collection(DatabaseCollection.Name)]
public sealed class DataSourcesTests : IClassFixture<ServerFixture>
{
    private const string Password = "Long-Enough-Password-2026";
    private static int _address = 10;
    private readonly ServerFixture _server;

    public DataSourcesTests(ServerFixture server)
    {
        _server = server;
        server.Factory.Services.GetRequiredService<IEntitlementOverrides>()
            .Set(server.TenantA.Id, new EntitlementOverride(null, null, new Dictionary<string, long?> { ["active_directory_domains"] = 1000 }));
    }

    private JobEngine Engine => _server.Factory.Services.GetRequiredService<JobEngine>();

    private async Task<AuthClient> AdminAsync()
    {
        var email = $"ds{Guid.NewGuid():N}"[..20] + "@corp.example.com";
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

    private static string NewDomain() => $"d{Guid.NewGuid():N}"[..12] + ".corp.example.com";

    private static object Body(string domain, Guid collectorId, string secret, string account = "svc-lepide@CORP.example.com") => new
    {
        kind = "active_directory", domainName = domain, account, password = secret, collectorId,
        auditOptions = new { directoryChanges = true, groupPolicyChanges = false, failedLogons = true, logonsAndLogoffs = false }, startNow = true,
    };

    private static JsonObject Passed(string domain) => new()
    {
        ["passed"] = true,
        ["checks"] = new JsonArray(
            new JsonObject { ["key"] = "name_resolution", ["status"] = "passed", ["message"] = "", ["field"] = "domainName" },
            new JsonObject { ["key"] = "credentials", ["status"] = "passed", ["message"] = "", ["field"] = "password" },
            new JsonObject { ["key"] = "native_auditing", ["status"] = "warning", ["message"] = "Lepide has not yet seen a change record.", ["field"] = null }),
        ["domain"] = new JsonObject { ["dnsName"] = domain, ["netbiosName"] = "CORP", ["domainSid"] = "S-1-5-21-1111111111-2222222222-3333333333", ["forest"] = domain },
        ["nativeAuditing"] = "unknown",
    };

    private static JsonObject Failed() => new()
    {
        ["passed"] = false,
        ["checks"] = new JsonArray(
            new JsonObject { ["key"] = "name_resolution", ["status"] = "passed", ["message"] = "", ["field"] = "domainName" },
            new JsonObject { ["key"] = "credentials", ["status"] = "failed", ["message"] = "The domain rejected this account or password.", ["field"] = "password" }),
    };

    /// <summary>
    /// Plays the collector for one command: takes it, reads the credential the command allows, checks it is the typed secret, and answers.
    /// </summary>
    private static async Task<JsonObject> AnswerAsync(FakeCollector collector, string expectedSecret, JsonObject result)
    {
        var poll = JsonNode.Parse(await (await collector.SendAsync(HttpMethod.Get, "/commands?waitSeconds=20")).Content.ReadAsStringAsync())!;
        var command = Assert.Single(poll["commands"]!.AsArray())!.AsObject();
        Assert.Equal("connection_test", command["kind"]!.GetValue<string>());
        var reference = command["payload"]!["credentialRef"]!.GetValue<string>();
        Assert.DoesNotContain(expectedSecret, command.ToJsonString(), StringComparison.Ordinal);
        var credential = await collector.SendAsync(HttpMethod.Get, $"/credentials/{reference}?commandId={command["id"]}");
        Assert.Equal(HttpStatusCode.OK, credential.StatusCode);
        Assert.Equal(expectedSecret, Decrypt(collector, JsonNode.Parse(await credential.Content.ReadAsStringAsync())!["credential"]!));
        Assert.Equal(HttpStatusCode.NoContent,
            (await collector.SendAsync(HttpMethod.Post, $"/commands/{command["id"]}/result", new { status = "completed", result })).StatusCode);
        return command;
    }

    private static string Decrypt(FakeCollector collector, JsonNode credential)
    {
        var key = collector.Key.Decrypt(Convert.FromBase64String(credential["encryptedKey"]!.GetValue<string>()), RSAEncryptionPadding.OaepSHA256);
        var ciphertext = Convert.FromBase64String(credential["ciphertext"]!.GetValue<string>());
        var plain = new byte[ciphertext.Length];
        using var aes = new AesGcm(key, 16);
        aes.Decrypt(Convert.FromBase64String(credential["iv"]!.GetValue<string>()), ciphertext, Convert.FromBase64String(credential["tag"]!.GetValue<string>()), plain);
        return Encoding.UTF8.GetString(plain);
    }

    private Task<IReadOnlyList<JobOutcome>> RunAsync(string type) => Engine.RunDueAsync(_server.TenantA, _ => true, type, default);

    private async Task<JobOutcome> RunWithCollectorAsync(string type, FakeCollector collector, string secret, JsonObject answer)
    {
        var run = RunAsync(type);
        await AnswerAsync(collector, secret, answer);
        return Assert.Single(await run);
    }

    private Task<long> CountAsync(string sql, params object[] values) => TestUsers.Scalar<long>(_server, _server.TenantA, sql, values);

    private Task<long> SecretsOfJobAsync(Guid jobId) => CountAsync(
        "select count(*) from core.secrets where id = (select (payload ->> 'credentialRef')::uuid from core.jobs where id = $1)", jobId);

    private async Task<(Guid Id, JsonElement Source)> AddAsync(AuthClient admin, FakeCollector collector, string domain, string secret)
    {
        var accepted = await admin.JsonAsync(HttpMethod.Post, "/api/v1/data-sources", Body(domain, collector.CollectorId, secret), HttpStatusCode.Accepted);
        var outcome = await RunWithCollectorAsync(DataSourceJobs.CreateType, collector, secret, Passed(domain));
        Assert.Equal(accepted.GetProperty("jobId").GetGuid(), outcome.Id);
        Assert.Equal("succeeded", outcome.Status);
        var id = Guid.Parse(outcome.Result!["dataSourceId"]!.GetValue<string>());
        return (id, await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{id}"));
    }

    [Fact]
    public async Task Adding_a_domain_tests_through_the_collector_then_stores_the_source_and_promotes_the_secret()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var domain = NewDomain();
        const string secret = "Lab-Only-Domain-Secret-41b7";

        var (id, source) = await AddAsync(admin, collector, domain, secret);

        Assert.Equal(domain, source.GetProperty("name").GetString());
        Assert.Equal("configuring", source.GetProperty("status").GetString());
        Assert.Equal(collector.CollectorId, source.GetProperty("collector").GetProperty("id").GetGuid());
        Assert.False(source.GetProperty("auditOptions").GetProperty("groupPolicyChanges").GetBoolean());
        var ad = source.GetProperty("activeDirectory");
        Assert.Equal("svc-lepide@corp.example.com", ad.GetProperty("account").GetString());
        Assert.Equal("CORP", ad.GetProperty("netbiosName").GetString());
        Assert.Equal("unknown", ad.GetProperty("nativeAuditing").GetString());
        Assert.DoesNotContain("secret", source.GetRawText(), StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1L, await CountAsync(
            "select count(*) from core.secrets k join core.data_sources s on s.secret_ref = k.id::text where s.id = $1 and k.pending_until is null and k.purpose = 'data_source_credential'", id));
        Assert.Equal(1L, await CountAsync("select count(*) from core.audit_log where action = 'core.data_source.created' and target_id = $1", id.ToString()));

        var list = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources?filter[kind]=active_directory&filter[collectorId]={collector.CollectorId}");
        Assert.Equal(id, Assert.Single(list.GetProperty("items").EnumerateArray()).GetProperty("id").GetGuid());

        // The collector now gets the source, with its credential, in its configuration.
        var config = JsonNode.Parse(await (await collector.SendAsync(HttpMethod.Get, "/config")).Content.ReadAsStringAsync())!;
        var assigned = Assert.Single(config["sources"]!.AsArray())!;
        Assert.Equal(secret, Decrypt(collector, assigned["credential"]!));
        Assert.Equal("svc-lepide@corp.example.com", assigned["connection"]!["account"]!.GetValue<string>());

        // Adding it again is a duplicate.
        var again = await admin.SendAsync(HttpMethod.Post, "/api/v1/data-sources", Body(domain.ToUpperInvariant(), collector.CollectorId, secret));
        Assert.Equal(HttpStatusCode.Conflict, again.StatusCode);
        Assert.Contains("conflict.duplicate", await again.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_failed_test_ends_the_job_with_the_fields_and_deletes_the_pending_secret()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var domain = NewDomain();
        const string secret = "Lab-Only-Wrong-Secret-8d2e";
        var accepted = await admin.JsonAsync(HttpMethod.Post, "/api/v1/data-sources", Body(domain, collector.CollectorId, secret), HttpStatusCode.Accepted);
        var jobId = accepted.GetProperty("jobId").GetGuid();
        Assert.Equal(1L, await SecretsOfJobAsync(jobId));

        var outcome = await RunWithCollectorAsync(DataSourceJobs.CreateType, collector, secret, Failed());

        Assert.Equal("failed", outcome.Status);
        Assert.Equal(422, outcome.Error!["status"]!.GetValue<int>());
        Assert.Equal("validation.failed", outcome.Error["code"]!.GetValue<string>());
        Assert.Equal("The domain rejected this account or password.", outcome.Error["errors"]!["password"]![0]!.GetValue<string>());
        Assert.Equal(0L, await SecretsOfJobAsync(jobId));
        Assert.Equal(0L, await CountAsync("select count(*) from core.data_sources where name = $1", domain));
        var job = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/jobs/{jobId}");
        Assert.Equal("failed", job.GetProperty("status").GetString());
    }

    [Fact]
    public async Task Testing_before_saving_returns_the_test_and_keeps_nothing()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        const string secret = "Lab-Only-Test-Secret-c51a";
        var accepted = await admin.JsonAsync(HttpMethod.Post, "/api/v1/data-sources/test-connection",
            new { kind = "active_directory", domainName = NewDomain(), account = "CORP\\svc-lepide", password = secret, collectorId = collector.CollectorId },
            HttpStatusCode.Accepted);

        var outcome = await RunWithCollectorAsync(DataSourceJobs.TestType, collector, secret, Failed());

        Assert.Equal("succeeded", outcome.Status);
        Assert.False(outcome.Result!["passed"]!.GetValue<bool>());
        Assert.Equal(0L, await SecretsOfJobAsync(accepted.GetProperty("jobId").GetGuid()));
    }

    [Fact]
    public async Task An_offline_collector_fails_the_job_at_once()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        await TestUsers.ExecOn(_server, _server.TenantA, "update core.collectors set status = 'offline' where id = $1", collector.CollectorId);
        var accepted = await admin.JsonAsync(HttpMethod.Post, "/api/v1/data-sources", Body(NewDomain(), collector.CollectorId, "Lab-Only-Offline-1"), HttpStatusCode.Accepted);

        var outcome = Assert.Single(await RunAsync(DataSourceJobs.CreateType));

        Assert.Equal("failed", outcome.Status);
        Assert.Equal("unavailable.collector_offline", outcome.Error!["code"]!.GetValue<string>());
        Assert.Equal(0L, await SecretsOfJobAsync(accepted.GetProperty("jobId").GetGuid()));
    }

    [Fact]
    public async Task The_body_is_checked_before_anything_is_stored()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var secretsBefore = await CountAsync("select count(*) from core.secrets");

        var response = await admin.SendAsync(HttpMethod.Post, "/api/v1/data-sources",
            new { kind = "active_directory", domainName = "not a domain", account = "nobody", password = "", collectorId = Guid.NewGuid() });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
        var errors = (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("errors");
        Assert.Equal(["account", "collectorId", "domainName", "password"], errors.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));

        var later = await admin.SendAsync(HttpMethod.Post, "/api/v1/data-sources", new { kind = "entra_id" });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, later.StatusCode);
        Assert.Equal(secretsBefore, await CountAsync("select count(*) from core.secrets"));

        _server.Factory.Services.GetRequiredService<IEntitlementOverrides>()
            .Set(_server.TenantA.Id, new EntitlementOverride(null, null, new Dictionary<string, long?> { ["active_directory_domains"] = 0 }));
        try
        {
            var limited = await admin.SendAsync(HttpMethod.Post, "/api/v1/data-sources", Body(NewDomain(), collector.CollectorId, "Lab-Only-Limit-1"));
            Assert.Equal(HttpStatusCode.Forbidden, limited.StatusCode);
            Assert.Contains("forbidden.licence_limit", await limited.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        }
        finally
        {
            _server.Factory.Services.GetRequiredService<IEntitlementOverrides>()
                .Set(_server.TenantA.Id, new EntitlementOverride(null, null, new Dictionary<string, long?> { ["active_directory_domains"] = 1000 }));
        }

        Assert.Equal(secretsBefore, await CountAsync("select count(*) from core.secrets"));
    }

    [Fact]
    public async Task A_source_can_be_changed_stopped_started_and_removed()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var domain = NewDomain();
        var (id, source) = await AddAsync(admin, collector, domain, "Lab-Only-Change-Secret-1");
        var version = source.GetProperty("version").GetInt32();

        var changed = await admin.JsonAsync(HttpMethod.Patch, $"/api/v1/data-sources/{id}",
            new { auditOptions = new { directoryChanges = true, groupPolicyChanges = true, failedLogons = false, logonsAndLogoffs = true }, version });
        Assert.True(changed.GetProperty("auditOptions").GetProperty("logonsAndLogoffs").GetBoolean());
        Assert.Equal(HttpStatusCode.Conflict, (await admin.SendAsync(HttpMethod.Patch, $"/api/v1/data-sources/{id}", new { name = "x", version })).StatusCode);

        Assert.Equal(HttpStatusCode.Conflict, (await admin.SendAsync(HttpMethod.Post, $"/api/v1/data-sources/{id}/start")).StatusCode);
        Assert.Equal("stopped", (await admin.JsonAsync(HttpMethod.Post, $"/api/v1/data-sources/{id}/stop")).GetProperty("status").GetString());
        var config = JsonNode.Parse(await (await collector.SendAsync(HttpMethod.Get, "/config")).Content.ReadAsStringAsync())!;
        Assert.Equal("stopped", config["sources"]![0]!["state"]!.GetValue<string>());
        Assert.Equal(HttpStatusCode.Conflict, (await admin.SendAsync(HttpMethod.Post, $"/api/v1/data-sources/{id}/stop")).StatusCode);
        Assert.Equal("configuring", (await admin.JsonAsync(HttpMethod.Post, $"/api/v1/data-sources/{id}/start")).GetProperty("status").GetString());

        var identity = Guid.NewGuid();
        await TestUsers.ExecOn(_server, _server.TenantA,
            "insert into core.identities (id, data_source_id, kind, source_key, name, first_seen_at, last_seen_at) values ($1, $2, 'user', $3, 'j.doe', now(), now())",
            identity, id, $"guid-{identity:N}");

        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync($"/api/v1/data-sources/{id}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync($"/api/v1/data-sources/{id}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.DeleteAsync($"/api/v1/data-sources/{id}")).StatusCode);
        Assert.Equal(0L, await CountAsync("select count(*) from core.secrets k join core.jobs j on (j.payload ->> 'credentialRef')::uuid = k.id where j.type = $1 and j.result ->> 'dataSourceId' = $2",
            DataSourceJobs.CreateType, id.ToString()));
        Assert.Equal(1L, await CountAsync("select count(*) from core.identities where id = $1 and deleted_at is not null", identity));
        Assert.Empty(JsonNode.Parse(await (await collector.SendAsync(HttpMethod.Get, "/config")).Content.ReadAsStringAsync())!["sources"]!.AsArray());

        // The name is free again.
        await AddAsync(admin, collector, domain, "Lab-Only-Change-Secret-2");
    }

    [Fact]
    public async Task Domain_controllers_can_be_preferred_excluded_and_given_an_address_but_one_stays_included()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        var (id, _) = await AddAsync(admin, collector, NewDomain(), "Lab-Only-Dc-Secret-1");
        var dc1 = Guid.NewGuid();
        var dc2 = Guid.NewGuid();
        await TestUsers.ExecOn(_server, _server.TenantA,
            "insert into core.domain_controllers (id, data_source_id, name, ip, preferred) values ($1, $3, 'dc01.lab.lepide.test', '192.0.2.10', true), ($2, $3, 'dc02.lab.lepide.test', '192.0.2.11', false)",
            dc1, dc2, id);

        var list = await admin.JsonAsync(HttpMethod.Patch, $"/api/v1/data-sources/{id}/domain-controllers/{dc2}", new { preferred = true, ipOverride = "192.0.2.12", version = 1 });
        var dcs = list.GetProperty("items").EnumerateArray().ToDictionary(i => i.GetProperty("id").GetGuid());
        Assert.False(dcs[dc1].GetProperty("preferred").GetBoolean());
        Assert.True(dcs[dc2].GetProperty("preferred").GetBoolean());
        Assert.Equal("192.0.2.12", dcs[dc2].GetProperty("ip").GetString());
        Assert.True(dcs[dc2].GetProperty("ipOverridden").GetBoolean());

        var source = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{id}");
        Assert.Equal("192.0.2.12", source.GetProperty("activeDirectory").GetProperty("preferredController").GetProperty("ip").GetString());

        await admin.JsonAsync(HttpMethod.Patch, $"/api/v1/data-sources/{id}/domain-controllers/{dc1}", new { included = false, version = 2 });
        var last = await admin.SendAsync(HttpMethod.Patch, $"/api/v1/data-sources/{id}/domain-controllers/{dc2}", new { included = false, version = 2 });
        Assert.Equal(HttpStatusCode.Conflict, last.StatusCode);
        Assert.Contains("conflict.last_controller", await last.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Conflict,
            (await admin.SendAsync(HttpMethod.Patch, $"/api/v1/data-sources/{id}/domain-controllers/{dc2}", new { included = true, version = 1 })).StatusCode);
    }

    [Fact]
    public async Task TC_COLL_26_no_secret_is_left_in_any_table_or_response_for_an_active_directory_source()
    {
        var admin = await AdminAsync();
        using var collector = await OnlineCollectorAsync(admin);
        const string added = "Lab-Only-Tc26-Added-5e1f";
        const string failed = "Lab-Only-Tc26-Failed-0a9c";
        const string tested = "Lab-Only-Tc26-Tested-77d3";
        const string abandoned = "Lab-Only-Tc26-Abandoned-3b40";
        var responses = new StringBuilder();

        var (id, source) = await AddAsync(admin, collector, NewDomain(), added);
        responses.Append(source.GetRawText());
        var failing = await admin.SendAsync(HttpMethod.Post, "/api/v1/data-sources", Body(NewDomain(), collector.CollectorId, failed));
        responses.Append(await failing.Content.ReadAsStringAsync());
        responses.Append((await RunWithCollectorAsync(DataSourceJobs.CreateType, collector, failed, Failed())).Error!.ToJsonString());
        var test = await admin.SendAsync(HttpMethod.Post, "/api/v1/data-sources/test-connection",
            new { kind = "active_directory", domainName = NewDomain(), account = "svc@corp.example.com", password = tested, collectorId = collector.CollectorId });
        responses.Append(await test.Content.ReadAsStringAsync());
        responses.Append((await RunWithCollectorAsync(DataSourceJobs.TestType, collector, tested, Passed("corp.example.com"))).Result!.ToJsonString());
        // Abandoned: the job is queued and never run.
        responses.Append(await (await admin.SendAsync(HttpMethod.Post, "/api/v1/data-sources/test-connection",
            new { kind = "active_directory", domainName = NewDomain(), account = "svc@corp.example.com", password = abandoned, collectorId = collector.CollectorId })).Content.ReadAsStringAsync());
        responses.Append((await admin.JsonAsync(HttpMethod.Get, "/api/v1/data-sources")).GetRawText());
        responses.Append((await admin.JsonAsync(HttpMethod.Get, $"/api/v1/jobs?filter[type]={DataSourceJobs.CreateType}")).GetRawText());
        var from = Uri.EscapeDataString(_server.Time.GetUtcNow().AddDays(-1).ToString("O"));
        var to = Uri.EscapeDataString(_server.Time.GetUtcNow().AddDays(1).ToString("O"));
        responses.Append((await admin.JsonAsync(HttpMethod.Get, $"/api/v1/audit-log?filter[occurredAt][gte]={from}&filter[occurredAt][lte]={to}")).GetRawText());

        foreach (var secret in new[] { added, failed, tested, abandoned })
        {
            Assert.DoesNotContain(secret, responses.ToString(), StringComparison.Ordinal);
            foreach (var table in new[] { "core.jobs", "core.collector_commands", "core.idempotency_keys", "core.audit_log", "core.outbox_events", "core.data_sources", "core.directory_domains" })
            {
                Assert.Equal(0L, await CountAsync($"select count(*) from {table} t where t::text like $1", $"%{secret}%"));
            }
        }

        Assert.Equal(1L, await CountAsync("select count(*) from core.data_sources where id = $1", id));
    }
}

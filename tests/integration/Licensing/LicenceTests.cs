using System.Net;
using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Core.Licensing;
using Lepide.Infrastructure.Jobs;
using Lepide.Tests.Integration.Access;
using Lepide.Tests.Integration.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Tests.Integration.Licensing;

/// <summary>core.md §4.5 and §9.5: the development licence, activation, status events and read-only mode.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class LicenceTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private static int _address = 10;

    private async Task<AuthClient> AdminAsync(string host = ServerFixture.HostA)
    {
        var email = $"l{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        await TestUsers.AddLocalUserAsync(server, host == ServerFixture.HostA ? server.TenantA : server.TenantB, email, MembersTests.Password);
        var client = new AuthClient(server, host, $"198.51.100.{Interlocked.Increment(ref _address) + 150}");
        await client.SignInAsync(email, MembersTests.Password);
        return client;
    }

    private Task<string> EventsAsync(Lepide.Infrastructure.Tenancy.TenantInfo tenant) => TestUsers.Scalar<string>(server, tenant,
        "select coalesce(string_agg(payload->>'data', ' ; ' order by created_at), '') from core.outbox_events where type = 'core.licence.status_changed.v1'");

    [Fact]
    public async Task A_tenant_made_by_a_development_build_has_the_development_licence()
    {
        var admin = await AdminAsync();

        var licence = await admin.JsonAsync(HttpMethod.Get, "/api/v1/licence");
        var session = await admin.RefreshSessionAsync();

        Assert.Equal("active", licence.GetProperty("status").GetString());
        Assert.Equal("development", licence.GetProperty("kind").GetString());
        Assert.Equal("LEPIDE-DEVELOPMENT", licence.GetProperty("licenceId").GetString());
        Assert.Equal(["auditor"], licence.GetProperty("modules").EnumerateArray().Where(m => m.GetProperty("licensed").GetBoolean()).Select(m => m.GetProperty("key").GetString()));
        Assert.Equal("active", session.GetProperty("licence").GetProperty("status").GetString());
        Assert.False(session.GetProperty("licence").GetProperty("readOnly").GetBoolean());
    }

    [Fact]
    public void The_development_licence_has_null_limits_for_every_metric_so_nothing_is_refused()
    {
        // core.md 9.5: the development licence has null limits (null means unlimited; a missing metric means 0), so development, the pipeline
        // and the lab can add data sources of every kind.
        var path = Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "fixtures", "licences", "development.lic");
        var document = Lepide.Infrastructure.Licensing.LicenceCodec.Read(Lepide.Infrastructure.Licensing.LicenceCodec.Parse(File.ReadAllBytes(path)).Licence);

        Assert.Equal("development", document.Kind);
        Assert.All(Metrics.All, m => Assert.True(document.Limits.TryGetValue(m.Key, out var limit) && limit is null, $"{m.Key} is not unlimited"));
    }

    [Fact]
    public async Task TC_CORE_62_each_replacement_publishes_the_modules_and_what_changed_and_an_unchanged_refresh_publishes_nothing()
    {
        var admin = await AdminAsync(ServerFixture.HostB);
        var now = server.Time.GetUtcNow();
        // Start from a known licence with no modules: other tests in this class may have activated one on tenant B.
        await admin.PostContentAsync("/api/v1/licence/activate", TestLicences.Form(TestLicences.File("LIC-62-BASE", 1, now.AddDays(-1), now.AddDays(400))));
        var before = await EventsAsync(server.TenantB);
        var activationsBefore = await TestUsers.Scalar<long>(server, server.TenantB, "select count(*) from core.audit_log where action = 'core.licence.activated'");

        foreach (var (serial, modules) in new[] { (1L, new[] { "auditor" }), (2L, new[] { "auditor", "trust" }), (3L, new[] { "trust" }) })
        {
            var activated = await admin.PostContentAsync("/api/v1/licence/activate", TestLicences.Form(TestLicences.File("LIC-62", serial, now.AddDays(-1), now.AddDays(400), modules)));
            Assert.True(activated.StatusCode == HttpStatusCode.OK, await activated.Content.ReadAsStringAsync());
        }

        await admin.JsonAsync(HttpMethod.Post, "/api/v1/licence/refresh");

        var events = (await EventsAsync(server.TenantB))[before.Length..].Split(" ; ", StringSplitOptions.RemoveEmptyEntries)
            .Select(e => JsonNode.Parse(e)!).ToList();
        Assert.Equal(3, events.Count);
        string[] Names(JsonNode e, string field) => e[field]!.AsArray().Select(m => m!.GetValue<string>()).ToArray();
        var expected = new[]
        {
            (Modules: new[] { "auditor" }, Added: new[] { "auditor" }, Removed: Array.Empty<string>()),
            (Modules: new[] { "auditor", "trust" }, Added: new[] { "trust" }, Removed: Array.Empty<string>()),
            (Modules: new[] { "trust" }, Added: Array.Empty<string>(), Removed: new[] { "auditor" }),
        };
        for (var i = 0; i < 3; i++)
        {
            Assert.Equal(expected[i].Modules, Names(events[i], "modules"));
            Assert.Equal(expected[i].Added, Names(events[i], "addedModules"));
            Assert.Equal(expected[i].Removed, Names(events[i], "removedModules"));
        }

        Assert.Equal(activationsBefore + 3, await TestUsers.Scalar<long>(server, server.TenantB, "select count(*) from core.audit_log where action = 'core.licence.activated'"));
        Assert.Equal(1L, await TestUsers.Scalar<long>(server, server.TenantB, "select count(*) from core.audit_log where action = 'core.licence.refreshed'"));
    }

    [Fact]
    public async Task Activation_refuses_altered_superseded_and_online_requests()
    {
        var admin = await AdminAsync(ServerFixture.HostB);
        var now = server.Time.GetUtcNow();
        await admin.PostContentAsync("/api/v1/licence/activate", TestLicences.Form(TestLicences.File("LIC-SUP", 10, now.AddDays(-1), now.AddDays(400), "auditor")));

        var altered = System.Text.Encoding.UTF8.GetString(TestLicences.File("LIC-ALT", 1, now.AddDays(-1), now.AddDays(400))).Replace("Example Ltd", "Examplf Ltd", StringComparison.Ordinal);
        Assert.Equal("validation.licence_signature", await AuthClient.CodeOf(await admin.PostContentAsync("/api/v1/licence/activate",
            TestLicences.Form(System.Text.Encoding.UTF8.GetBytes(altered)))));
        Assert.Equal("validation.licence_superseded", await AuthClient.CodeOf(await admin.PostContentAsync("/api/v1/licence/activate",
            TestLicences.Form(TestLicences.File("LIC-SUP", 9, now.AddDays(-1), now.AddDays(400), "auditor")))));
        Assert.Equal("validation.licence_not_yet_valid", await AuthClient.CodeOf(await admin.PostContentAsync("/api/v1/licence/activate",
            TestLicences.Form(TestLicences.File("LIC-LATER", 1, now.AddDays(2), now.AddDays(400))))));
        var online = await admin.PostAsync("/api/v1/licence/activate", new { mode = "online", licenceId = "LIC-1", password = "x" });
        Assert.Equal(HttpStatusCode.ServiceUnavailable, online.StatusCode);
        Assert.Equal("unavailable.online_activation", await AuthClient.CodeOf(online));
        Assert.Equal("LIC-SUP", (await admin.JsonAsync(HttpMethod.Get, "/api/v1/licence")).GetProperty("licenceId").GetString());
    }

    [Fact]
    public async Task Usage_is_measured_on_refresh_and_the_meter_job_runs()
    {
        var admin = await AdminAsync();
        await admin.JsonAsync(HttpMethod.Post, "/api/v1/licence/refresh");

        var usage = await admin.JsonAsync(HttpMethod.Get, "/api/v1/licence/usage");
        var meter = await admin.JsonAsync(HttpMethod.Post, "/api/v1/testing/run-job/core.licence.meter");
        var check = await admin.JsonAsync(HttpMethod.Post, "/api/v1/testing/run-job/core.licence.check");

        Assert.Equal(5, usage.GetProperty("items").GetArrayLength());
        Assert.All(usage.GetProperty("items").EnumerateArray(), i => Assert.Equal(0, i.GetProperty("used").GetInt64()));
        Assert.Equal("succeeded", meter.GetProperty("status").GetString());
        Assert.Equal("active", check.GetProperty("result").GetProperty("status").GetString());
    }

    [Fact]
    public async Task TC_CORE_28_with_an_expired_licence_changes_are_refused_but_sign_out_and_licence_actions_work()
    {
        var admin = await AdminAsync();
        await admin.SendAsync(HttpMethod.Put, "/api/v1/testing/entitlements", new { state = "expired" });
        try
        {
            var save = await admin.PutAsync("/api/v1/settings/core.retention.operational_days", new { value = 40, version = 0 });
            Assert.Equal(HttpStatusCode.Forbidden, save.StatusCode);
            Assert.Equal("forbidden.licence_expired", await AuthClient.CodeOf(save));
            Assert.Equal(HttpStatusCode.OK, (await admin.GetAsync("/api/v1/settings")).StatusCode);
            Assert.True((await admin.RefreshSessionAsync()).GetProperty("licence").GetProperty("readOnly").GetBoolean());
            Assert.Equal(HttpStatusCode.OK, (await admin.PostAsync("/api/v1/licence/refresh")).StatusCode);
        }
        finally
        {
            await admin.DeleteAsync("/api/v1/testing/entitlements");
        }

        Assert.NotEqual("forbidden.licence_expired",
            await AuthClient.CodeOf(await admin.PutAsync("/api/v1/settings/core.retention.operational_days", new { value = 40, version = 0 })));
        Assert.Equal(HttpStatusCode.NoContent, (await admin.PostAsync("/api/v1/auth/sign-out")).StatusCode);
    }
}

/// <summary>A server where Auditor counts as built, so licensing of a real module can be tested before M3.</summary>
public sealed class AuditorBuiltServerFixture : ServerFixture
{
    protected override void ConfigureServices(IServiceCollection services) =>
        services.AddSingleton(new BuiltModules(["auditor"]));
}

/// <summary>TC-CORE-43: IsLicensed and GetState for a licence that holds Auditor only, across active, grace and expired.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class EntitlementStateTests(AuditorBuiltServerFixture server) : IClassFixture<AuditorBuiltServerFixture>
{
    private async Task<(bool Auditor, bool Trust, bool Detect, string State, bool AuditorJobsRun)> AskAsync()
    {
        var engine = server.Factory.Services.GetRequiredService<JobEngine>();
        await using var scope = engine.ScopeFor(server.TenantA);
        var entitlements = scope.ServiceProvider.GetRequiredService<IEntitlements>();
        var gate = await server.Factory.Services.GetRequiredService<IModuleGate>().ForTenantAsync(server.TenantA, default);
        return (await entitlements.IsLicensedAsync("auditor", default), await entitlements.IsLicensedAsync("trust", default),
            await entitlements.IsLicensedAsync("detect", default), await entitlements.GetStateAsync(default), gate("auditor"));
    }

    [Fact]
    public async Task TC_CORE_43_a_module_in_the_licence_stays_licensed_in_every_state_and_others_never_are()
    {
        var email = $"e{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        await TestUsers.AddLocalUserAsync(server, server.TenantA, email, MembersTests.Password);
        var admin = new AuthClient(server, ServerFixture.HostA, "198.51.100.240");
        await admin.SignInAsync(email, MembersTests.Password);
        var now = server.Time.GetUtcNow();
        var activated = await admin.PostContentAsync("/api/v1/licence/activate", TestLicences.Form(TestLicences.File("LIC-43", 1, now.AddDays(-1), now.AddDays(10), "auditor", "trust")));
        Assert.True(activated.StatusCode == HttpStatusCode.OK, await activated.Content.ReadAsStringAsync());

        // Trust is in the licence but not built: never licensed. Detect is neither. The state is computed from the dates on every read.
        Assert.Equal((true, false, false, "active", true), await AskAsync());
        server.Time.Advance(TimeSpan.FromDays(11));
        Assert.Equal((true, false, false, "grace", true), await AskAsync());
        server.Time.Advance(TimeSpan.FromDays(31));
        Assert.Equal((true, false, false, "expired", true), await AskAsync());
    }
}

using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Jobs;
using Lepide.Infrastructure.Security;
using Lepide.Tests.Integration.Access;
using Lepide.Tests.Integration.Infrastructure;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Tests.Integration.Audit;

/// <summary>core.md §4.5, §9.4, §9.11: reading the platform audit log, and the audit-entry rule over every changing endpoint (TC-CORE-24).</summary>
[Collection(DatabaseCollection.Name)]
public sealed class AuditLogTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private const string NewPassword = "A-Different-Password-2026";
    private static int _address = 10;

    private AuthClient NewClient() => new(server, ServerFixture.HostA, $"203.0.113.{Interlocked.Increment(ref _address) + 100}");

    private async Task<(AuthClient Client, Guid Id)> AdminAsync()
    {
        var email = $"g{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        var id = await TestUsers.AddLocalUserAsync(server, server.TenantA, email, MembersTests.Password, displayName: "Grace Auditlog");
        var client = NewClient();
        await client.SignInAsync(email, MembersTests.Password);
        return (client, id);
    }

    private string Range() =>
        $"filter[occurredAt][gte]={Uri.EscapeDataString(server.Time.GetUtcNow().AddDays(-1).ToString("O"))}&filter[occurredAt][lte]={Uri.EscapeDataString(server.Time.GetUtcNow().AddDays(1).ToString("O"))}";

    [Fact]
    public async Task The_log_is_listed_newest_first_with_filters_and_one_entry_is_shown_in_full()
    {
        var (admin, adminId) = await AdminAsync();
        await admin.JsonAsync(HttpMethod.Put, "/api/v1/settings/core.retention.export_files_days",
            new { value = 9, version = (await admin.JsonAsync(HttpMethod.Get, "/api/v1/settings/core.retention.export_files_days")).GetProperty("version").GetInt32() });

        var list = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/audit-log?{Range()}&filter[actorName][contains]=auditlog&pageSize=10");
        var items = list.GetProperty("items").EnumerateArray().ToList();
        Assert.Equal("core.setting.updated", items[0].GetProperty("action").GetString());
        Assert.All(items, i => Assert.Equal("Grace Auditlog", i.GetProperty("actorName").GetString()));
        var seqs = items.Select(i => i.GetProperty("seq").GetInt64()).ToList();
        Assert.Equal(seqs.OrderDescending(), seqs);

        var only = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/audit-log?{Range()}&filter[action][in]=core.user.signed_in,core.user.mfa_enrolled&filter[outcome]=success&sort=occurredAt");
        Assert.All(only.GetProperty("items").EnumerateArray(), i => Assert.Contains(i.GetProperty("action").GetString(), new[] { "core.user.signed_in", "core.user.mfa_enrolled" }));
        var bySummary = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/audit-log?{Range()}&filter[summary][contains]=changed%20core.retention.export");
        Assert.True(bySummary.GetProperty("total").GetInt32() >= 1);

        var entry = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/audit-log/{seqs[0]}");
        Assert.Equal(adminId, entry.GetProperty("actorId").GetGuid());
        Assert.Equal("core.retention.export_files_days", entry.GetProperty("details").GetProperty("key").GetString());
        Assert.Equal(9, entry.GetProperty("details").GetProperty("after").GetInt32());
        Assert.Matches("^[0-9a-f]{64}$", entry.GetProperty("hash").GetString()!);
        Assert.Equal(64, entry.GetProperty("prevHash").GetString()!.Length);
        Assert.Equal(admin.Address, entry.GetProperty("ip").GetString());
        Assert.Equal("not_found.audit_entry", await AuthClient.CodeOf(await admin.GetAsync("/api/v1/audit-log/999999")));
    }

    [Fact]
    public async Task The_list_needs_a_date_range_of_at_most_366_days_and_known_filters()
    {
        var (admin, _) = await AdminAsync();
        var now = server.Time.GetUtcNow();

        Assert.Equal("request.filter_required", await AuthClient.CodeOf(await admin.GetAsync("/api/v1/audit-log")));
        Assert.Equal("request.range_too_long", await AuthClient.CodeOf(await admin.GetAsync(
            $"/api/v1/audit-log?filter[occurredAt][gte]={Uri.EscapeDataString(now.AddDays(-367).ToString("O"))}&filter[occurredAt][lte]={Uri.EscapeDataString(now.ToString("O"))}")));
        Assert.Equal("request.filter_unknown_field", await AuthClient.CodeOf(await admin.GetAsync($"/api/v1/audit-log?{Range()}&filter[colour]=red")));
        Assert.Equal("request.filter_operator_invalid", await AuthClient.CodeOf(await admin.GetAsync($"/api/v1/audit-log?{Range()}&filter[summary][gte]=x")));
        Assert.Equal("request.page_out_of_range", await AuthClient.CodeOf(await admin.GetAsync($"/api/v1/audit-log?{Range()}&page=101&pageSize=100")));
    }

    /// <summary>The endpoints exempt from the audit-entry rule, and why (core.md §9.11; D-M1-05 for sign-in).</summary>
    private static readonly HashSet<string> Exempt =
    [
        "POST /api/v1/auth/sign-in",
        "POST /api/v1/application-url/check",
        "POST /api/v1/data-sources/test-connection",
        "POST /api/v1/data-sources/{id}/test-connection",
        "POST /api/v1/testing/advance-time",
        "POST /api/v1/testing/run-job/{type}",
        "PUT /api/v1/testing/entitlements",
        "DELETE /api/v1/testing/entitlements",
    ];

    private List<string> MutatingRoutes() =>
        server.Factory.Services.GetRequiredService<IEnumerable<EndpointDataSource>>().SelectMany(s => s.Endpoints).OfType<RouteEndpoint>()
            .Where(e => e.RoutePattern.RawText?.TrimStart('/').StartsWith("api/v1/", StringComparison.Ordinal) == true)
            .SelectMany(e => (e.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods ?? []).Where(m => m is not ("GET" or "HEAD"))
                .Select(m => $"{m} /{e.RoutePattern.RawText!.Trim('/')}"))
            .Select(r => System.Text.RegularExpressions.Regex.Replace(r, "\\{(\\w+):\\w+\\}", "{$1}"))
            .Distinct().ToList();

    [Fact]
    public void Only_the_listed_exemptions_carry_NoAuditEntry()
    {
        var marked = server.Factory.Services.GetRequiredService<IEnumerable<EndpointDataSource>>().SelectMany(s => s.Endpoints).OfType<RouteEndpoint>()
            .Where(e => e.Metadata.GetMetadata<NoAuditEntryAttribute>() is not null)
            .SelectMany(e => (e.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods ?? []).Select(m => $"{m} /{e.RoutePattern.RawText!.Trim('/')}"))
            .Select(r => System.Text.RegularExpressions.Regex.Replace(r, "\\{(\\w+):\\w+\\}", "{$1}"))
            .ToHashSet();

        Assert.Equal(Exempt.Order(), marked.Order());
    }

    [Fact]
    public async Task TC_CORE_24_every_changing_endpoint_called_once_successfully_appends_an_audit_entry()
    {
        var covered = new Dictionary<string, string>();

        async Task Expect(string route, Func<Task<HttpResponseMessage>> call)
        {
            var before = await TestUsers.Scalar<long>(server, server.TenantA, "select last_seq from core.audit_log_head");
            var response = await call();
            var body = await response.Content.ReadAsStringAsync();
            Assert.True((int)response.StatusCode is >= 200 and < 300, $"{route}: {(int)response.StatusCode} {body} {server.Logs.Errors()}");
            var after = await TestUsers.Scalar<long>(server, server.TenantA, "select last_seq from core.audit_log_head");
            covered[route] = after > before ? "audited" : "NO ENTRY";
        }

        var (admin, _) = await AdminAsync();
        var analyst = await TestUsers.BuiltInRoleIdAsync(server, server.TenantA, "analyst");
        var auditorRole = await TestUsers.BuiltInRoleIdAsync(server, server.TenantA, "auditor");

        // Members.
        HttpResponseMessage? created = null;
        var email = $"n{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        await Expect("POST /api/v1/users", async () => created = await admin.PostAsync("/api/v1/users",
            new { displayName = "Nina New", email, roleId = analyst, signInMethod = "password" }));
        var newUser = JsonDocument.Parse(await created!.Content.ReadAsStringAsync()).RootElement;
        var userId = newUser.GetProperty("user").GetProperty("id").GetGuid();
        var assignmentId = newUser.GetProperty("assignment").GetProperty("id").GetGuid();
        var temporary = newUser.GetProperty("temporaryPassword").GetString()!;
        Task<int> VersionAsync() => TestUsers.Scalar<int>(server, server.TenantA, "select version from core.users where id = $1", userId);

        // The new user's first sign-in: each step after the first is audited.
        var newcomer = NewClient();
        Assert.Equal(HttpStatusCode.OK, (await newcomer.PostAsync("/api/v1/auth/sign-in", new { email, password = temporary })).StatusCode);
        await Expect("POST /api/v1/auth/sign-in/password", () => newcomer.PostAsync("/api/v1/auth/sign-in/password", new { newPassword = NewPassword }));
        HttpResponseMessage? enrol = null;
        await Expect("POST /api/v1/auth/mfa/enrol", async () => enrol = await newcomer.PostAsync("/api/v1/auth/mfa/enrol"));
        newcomer.TotpSecret = OtpNet.Base32Encoding.ToBytes(JsonDocument.Parse(await enrol!.Content.ReadAsStringAsync()).RootElement.GetProperty("secret").GetString());
        await Expect("POST /api/v1/auth/mfa/enrol/confirm", () => newcomer.PostAsync("/api/v1/auth/mfa/enrol/confirm", new { code = newcomer.CurrentCode() }));
        await newcomer.RefreshSessionAsync();
        server.Time.Advance(TimeSpan.FromSeconds(31));
        await Expect("POST /api/v1/auth/second-factor", () => newcomer.PostAsync("/api/v1/auth/second-factor", new { code = newcomer.CurrentCode() }));
        server.Time.Advance(TimeSpan.FromSeconds(31));
        await Expect("POST /api/v1/auth/mfa/recovery-codes", () => newcomer.PostAsync("/api/v1/auth/mfa/recovery-codes", new { code = newcomer.CurrentCode() }));
        await Expect("POST /api/v1/auth/password", () => newcomer.PostAsync("/api/v1/auth/password", new { currentPassword = NewPassword, newPassword = NewPassword + "x" }));
        await Expect("POST /api/v1/auth/sign-out", () => newcomer.PostAsync("/api/v1/auth/sign-out"));
        var again = NewClient();
        again.TotpSecret = newcomer.TotpSecret;
        Assert.Equal(HttpStatusCode.OK, (await again.PostAsync("/api/v1/auth/sign-in", new { email, password = NewPassword + "x" })).StatusCode);
        server.Time.Advance(TimeSpan.FromSeconds(31));
        await Expect("POST /api/v1/auth/sign-in/verify", () => again.PostAsync("/api/v1/auth/sign-in/verify", new { code = again.CurrentCode() }));

        await Expect("PATCH /api/v1/users/{id}", async () => await admin.PatchAsync($"/api/v1/users/{userId}",
            new { displayName = "Nina Renamed", version = await VersionAsync() }));
        await Expect("PATCH /api/v1/role-assignments/{id}", async () => await admin.PatchAsync($"/api/v1/role-assignments/{assignmentId}",
            new { roleId = auditorRole, scope = (object?)null, version = await VersionAsync() }));
        await Expect("POST /api/v1/users/{id}/reset-password", () => admin.PostAsync($"/api/v1/users/{userId}/reset-password"));
        await Expect("POST /api/v1/users/{id}/reset-mfa", () => admin.PostAsync($"/api/v1/users/{userId}/reset-mfa"));
        await Expect("POST /api/v1/users/{id}/unlock", () => admin.PostAsync($"/api/v1/users/{userId}/unlock"));
        await Expect("POST /api/v1/role-assignments/remove", () => admin.PostAsync("/api/v1/role-assignments/remove", new { ids = new[] { assignmentId } }));

        // Roles.
        HttpResponseMessage? role = null;
        await Expect("POST /api/v1/roles", async () => role = await admin.PostAsync("/api/v1/roles",
            new { name = $"Audit {Guid.NewGuid():N}"[..20], description = "", permissionKeys = new[] { "core.users.view" } }));
        var roleJson = JsonDocument.Parse(await role!.Content.ReadAsStringAsync()).RootElement;
        var roleId = roleJson.GetProperty("id").GetGuid();
        await Expect("PUT /api/v1/roles/{id}", () => admin.PutAsync($"/api/v1/roles/{roleId}",
            new { name = roleJson.GetProperty("name").GetString(), description = "Changed", permissionKeys = new[] { "core.users.view" }, version = 1 }));
        await Expect("DELETE /api/v1/roles/{id}", () => admin.DeleteAsync($"/api/v1/roles/{roleId}"));

        // Collector enrolment tokens (M2).
        HttpResponseMessage? token = null;
        await Expect("POST /api/v1/collectors/enrolment-tokens", async () => token = await admin.PostAsync("/api/v1/collectors/enrolment-tokens", new { name = "Audit test collector" }));
        var tokenId = JsonDocument.Parse(await token!.Content.ReadAsStringAsync()).RootElement.GetProperty("id").GetGuid();
        await Expect("DELETE /api/v1/collectors/enrolment-tokens/{id}", () => admin.DeleteAsync($"/api/v1/collectors/enrolment-tokens/{tokenId}"));

        // API keys.
        HttpResponseMessage? key = null;
        await Expect("POST /api/v1/api-keys", async () => key = await admin.PostAsync("/api/v1/api-keys",
            new { name = $"Key {Guid.NewGuid():N}"[..16], roleId = auditorRole, expiresInDays = 30 }));
        var keyId = JsonDocument.Parse(await key!.Content.ReadAsStringAsync()).RootElement.GetProperty("apiKey").GetProperty("id").GetGuid();
        await Expect("POST /api/v1/api-keys/{id}/rotate", () => admin.PostAsync($"/api/v1/api-keys/{keyId}/rotate"));
        await Expect("POST /api/v1/api-keys/{id}/revoke", () => admin.PostAsync($"/api/v1/api-keys/{keyId}/revoke"));

        // Settings.
        var setting = await admin.JsonAsync(HttpMethod.Get, "/api/v1/settings/core.retention.operational_days");
        await Expect("PUT /api/v1/settings/{key}", () => admin.PutAsync("/api/v1/settings/core.retention.operational_days",
            new { value = 31, version = setting.GetProperty("version").GetInt32() }));
        var sessions = await admin.JsonAsync(HttpMethod.Get, "/api/v1/settings/core.retention.expired_sessions_days");
        await Expect("PATCH /api/v1/settings", () => admin.SendAsync(HttpMethod.Patch, "/api/v1/settings",
            new { items = new[] { new { key = "core.retention.expired_sessions_days", value = 21, version = sessions.GetProperty("version").GetInt32() } } }));

        // Installation settings (primary tenant).
        var installation = await admin.JsonAsync(HttpMethod.Get, "/api/v1/installation/settings");
        var retention = installation.GetProperty("items").EnumerateArray().Single(i => i.GetProperty("key").GetString() == "installation.logging.retention_days");
        await Expect("PATCH /api/v1/installation/settings", () => admin.SendAsync(HttpMethod.Patch, "/api/v1/installation/settings",
            new { items = new[] { new { key = "installation.logging.retention_days", value = 45, version = retention.GetProperty("version").GetInt32() } } }));

        // Jobs: cancel a queued cancellable job of the admin's.
        Guid jobId;
        var engine = server.Factory.Services.GetRequiredService<JobEngine>();
        await using (var scope = engine.ScopeFor(server.TenantA))
        {
            jobId = await scope.ServiceProvider.GetRequiredService<IJobScheduler>().EnqueueAtAsync("test.cancellable", new JsonObject(),
                server.Time.GetUtcNow().AddHours(1), null, default);
        }

        var adminId = await TestUsers.Scalar<Guid>(server, server.TenantA, "select id from core.users where display_name = 'Grace Auditlog' order by created_at desc limit 1");
        await TestUsers.ExecOn(server, server.TenantA, "update core.jobs set requested_by = $2 where id = $1", jobId, adminId);
        await Expect("POST /api/v1/jobs/{id}/cancel", () => admin.PostAsync($"/api/v1/jobs/{jobId}/cancel"));

        // Licence.
        var now = server.Time.GetUtcNow();
        await Expect("POST /api/v1/licence/activate", () => admin.PostContentAsync("/api/v1/licence/activate",
            TestLicences.Form(TestLicences.File("LIC-24", 1, now.AddDays(-1), now.AddDays(400)))));
        await Expect("POST /api/v1/licence/refresh", () => admin.PostAsync("/api/v1/licence/refresh"));

        // Data sources (M2).
        var collectorToken = (await admin.JsonAsync(HttpMethod.Post, "/api/v1/collectors/enrolment-tokens", new { }, System.Net.HttpStatusCode.Created)).GetProperty("token").GetString()!;
        using var collector = new Collection.FakeCollector(server);
        await collector.EnrolAsync(collectorToken);
        await collector.HeartbeatAsync();
        server.Factory.Services.GetRequiredService<Lepide.Infrastructure.Testing.IEntitlementOverrides>().Set(server.TenantA.Id,
            new Lepide.Infrastructure.Testing.EntitlementOverride(null, null, new Dictionary<string, long?> { ["active_directory_domains"] = 1000 }));
        await Expect("POST /api/v1/data-sources", () => admin.PostAsync("/api/v1/data-sources", new
        {
            kind = "active_directory", domainName = $"a{Guid.NewGuid():N}"[..12] + ".corp.example.com", account = "svc-lepide@corp.example.com", password = "Lab-Only-Audit-Secret-1",
            collectorId = collector.CollectorId, startNow = true,
        }));
        var sourceId = await Collection.CollectionSetup.NewSourceAsync(server, server.TenantA, collector.CollectorId);
        var sourceVersion = (await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{sourceId}")).GetProperty("version").GetInt32();
        await Expect("PATCH /api/v1/data-sources/{id}", () => admin.PatchAsync($"/api/v1/data-sources/{sourceId}", new { name = $"audit-{sourceId:N}"[..16], version = sourceVersion }));
        await Expect("POST /api/v1/data-sources/{id}/stop", () => admin.PostAsync($"/api/v1/data-sources/{sourceId}/stop"));
        await Expect("POST /api/v1/data-sources/{id}/start", () => admin.PostAsync($"/api/v1/data-sources/{sourceId}/start"));
        // An older collector, and the installer it is updated from (its signature is the collector's to check).
        var installer = Path.Combine(Directory.CreateDirectory(Path.Combine(server.Installation.Config.PackagesDirectory, "collector")).FullName,
            Lepide.Packaging.PackageManifest.FileNameOf(Lepide.Infrastructure.Hosting.ProductVersion.Current));
        await File.WriteAllTextAsync(installer, "installer");
        await using (var content = File.OpenRead(installer))
        {
            await File.WriteAllTextAsync(installer + ".json", new Lepide.Packaging.PackageManifest(Lepide.Infrastructure.Hosting.ProductVersion.Current,
                Lepide.Packaging.PackageManifest.HashOf(content), content.Length, Lepide.Infrastructure.Hosting.ProductVersion.Current, "").ToJson());
        }

        await collector.HeartbeatAsync(new { version = "0.9.0", capabilities = new[] { "active_directory" }, bufferBytes = 0L, bufferLimitBytes = 1000L });
        await Expect("POST /api/v1/collectors/{id}/update", () => admin.PostAsync($"/api/v1/collectors/{collector.CollectorId}/update"));
        var controllerId = Guid.NewGuid();
        await TestUsers.ExecOn(server, server.TenantA, "insert into core.domain_controllers (id, data_source_id, name, ip) values ($1, $2, 'dc01.lab.lepide.test', '192.0.2.10')", controllerId, sourceId);
        await Expect("PATCH /api/v1/data-sources/{id}/domain-controllers/{controllerId}", () => admin.PatchAsync(
            $"/api/v1/data-sources/{sourceId}/domain-controllers/{controllerId}", new { preferred = true, version = 1 }));
        await Expect("POST /api/v1/data-sources/bulk", () => admin.PostAsync("/api/v1/data-sources/bulk", new { command = "stop", ids = new[] { sourceId } }));
        await Expect("POST /api/v1/data-sources/detect-domain", () => admin.PostAsync("/api/v1/data-sources/detect-domain", new { collectorId = collector.CollectorId }));
        await Expect("POST /api/v1/data-sources/{id}/native-auditing/check", () => admin.PostAsync($"/api/v1/data-sources/{sourceId}/native-auditing/check"));
        await Expect("POST /api/v1/data-sources/{id}/domain-controllers/rescan", () => admin.PostAsync($"/api/v1/data-sources/{sourceId}/domain-controllers/rescan"));
        await Expect("POST /api/v1/data-sources/{id}/scan", () => admin.PostAsync($"/api/v1/data-sources/{sourceId}/scan", new { kinds = new[] { "identities" } }));
        var connectionVersion = (await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{sourceId}")).GetProperty("version").GetInt32();
        await Expect("PUT /api/v1/data-sources/{id}/connection", () => admin.PutAsync($"/api/v1/data-sources/{sourceId}/connection", new { account = "svc2@corp.example.com", password = "Lab-Only-Audit-Secret-24", version = connectionVersion }));
        await Expect("DELETE /api/v1/data-sources/{id}", () => admin.DeleteAsync($"/api/v1/data-sources/{sourceId}"));

        // File auditing.
        async Task<JsonElement> Created(HttpResponseMessage? response) => JsonDocument.Parse(await response!.Content.ReadAsStringAsync()).RootElement;
        var memberId = Guid.NewGuid();
        var memberSource = await Collection.CollectionSetup.NewSourceAsync(server, server.TenantA, null);
        await TestUsers.ExecOn(server, server.TenantA,
            "insert into core.identities (id, data_source_id, source_key, kind, sid, name, first_seen_at, last_seen_at) values ($1, $2, 'u', 'user', 'S-1-5-21-1-2-3-1001', 'member', now(), now())",
            memberId, memberSource);
        HttpResponseMessage? made = null;
        var tag = Guid.NewGuid().ToString("N")[..8];
        await Expect("POST /api/v1/file-audit-user-groups", async () => made = await admin.PostAsync("/api/v1/file-audit-user-groups",
            new { name = $"Team {tag}", memberIdentityIds = new[] { memberId } }));
        var userGroup = await Created(made);
        await Expect("PUT /api/v1/file-audit-user-groups/{id}", () => admin.PutAsync($"/api/v1/file-audit-user-groups/{userGroup.GetProperty("id").GetGuid()}",
            new { name = $"Team {tag} 2", memberIdentityIds = new[] { memberId }, version = userGroup.GetProperty("version").GetInt32() }));
        await Expect("POST /api/v1/file-audit-policies", async () => made = await admin.PostAsync("/api/v1/file-audit-policies", new { name = $"Policy {tag}" }));
        var policy = await Created(made);
        var policyId = policy.GetProperty("id").GetGuid();
        await Expect("PUT /api/v1/file-audit-policies/{id}", () => admin.PutAsync($"/api/v1/file-audit-policies/{policyId}",
            new { name = $"Policy {tag} 2", version = policy.GetProperty("version").GetInt32() }));
        var ruleBody = new { name = $"Rule {tag}", policyId, action = "include", paths = new[] { @"\\fs01\Finance\*" } };
        await Expect("POST /api/v1/file-audit-rules", async () => made = await admin.PostAsync("/api/v1/file-audit-rules", ruleBody));
        var rule = await Created(made);
        var ruleId = rule.GetProperty("id").GetGuid();
        await Expect("PUT /api/v1/file-audit-rules/{id}", () => admin.PutAsync($"/api/v1/file-audit-rules/{ruleId}",
            new { name = $"Rule {tag} 2", policyId, action = "include", paths = new[] { @"\\fs01\Payroll\*" }, version = rule.GetProperty("version").GetInt32() }));
        await Expect("POST /api/v1/file-audit-rules/{id}/disable", () => admin.PostAsync($"/api/v1/file-audit-rules/{ruleId}/disable"));
        await Expect("POST /api/v1/file-audit-rules/{id}/enable", () => admin.PostAsync($"/api/v1/file-audit-rules/{ruleId}/enable"));
        await Expect("DELETE /api/v1/file-audit-rules/{id}", () => admin.DeleteAsync($"/api/v1/file-audit-rules/{ruleId}"));
        await Expect("DELETE /api/v1/file-audit-policies/{id}", () => admin.DeleteAsync($"/api/v1/file-audit-policies/{policyId}"));
        await Expect("DELETE /api/v1/file-audit-user-groups/{id}", () => admin.DeleteAsync($"/api/v1/file-audit-user-groups/{userGroup.GetProperty("id").GetGuid()}"));

        // Notifications.
        await Expect("PUT /api/v1/notification-channels/email", () => admin.PutAsync("/api/v1/notification-channels/email", new
        {
            host = "smtp.corp.example.com", port = 587, security = "starttls", authenticate = true, userName = "lepide@corp.example.com", password = "Mail-Secret-2026",
            fromAddress = "lepide@corp.example.com",
        }));
        await Expect("PUT /api/v1/notification-groups/{key}/email-rules", () => admin.PutAsync("/api/v1/notification-groups/active_directory/email-rules",
            new { enabled = true, eventTypeKeys = new[] { "core.source.collection_stopped" }, frequency = "immediate", recipients = new[] { "ops@corp.example.com" } }));
        await Expect("POST /api/v1/notification-channels/email/test", () => admin.PostAsync("/api/v1/notification-channels/email/test", new { recipient = "ops@corp.example.com" }));

        var missing = MutatingRoutes().Where(r => !Exempt.Contains(r) && !covered.ContainsKey(r)).ToList();
        Assert.True(missing.Count == 0, "No recipe in TC-CORE-24 for: " + string.Join(", ", missing));
        var silent = covered.Where(c => c.Value != "audited").Select(c => c.Key).ToList();
        Assert.True(silent.Count == 0, "Succeeded without an audit entry: " + string.Join(", ", silent));
    }
}

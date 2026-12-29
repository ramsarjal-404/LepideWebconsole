using System.Net;
using System.Text.Json;
using Lepide.Tests.Integration.Infrastructure;

namespace Lepide.Tests.Integration.Access;

/// <summary>core.md §4.2, §5 and §9.6: roles, the permission catalogue, API keys and the no-escalation rule.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class RolesAndKeysTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private const string Password = MembersTests.Password;
    private const string ExceedsCode = "forbidden.role_exceeds_caller";
    private static int _address = 120;

    private AuthClient NewClient() => new(server, ServerFixture.HostA, $"198.51.100.{Interlocked.Increment(ref _address)}");

    private static string NewEmail(string stem = "user") => $"{stem}{Guid.NewGuid():N}"[..20] + "@corp.example.com";

    private static string NewName(string stem) => $"{stem} {Guid.NewGuid():N}"[..(stem.Length + 9)];

    private async Task<(AuthClient Client, Guid UserId)> SignedInAsync(string role = "platform_admin")
    {
        var email = NewEmail();
        var id = await TestUsers.AddLocalUserAsync(server, server.TenantA, email, Password, role, "Admin " + email[..8]);
        var client = NewClient();
        await client.SignInAsync(email, Password);
        return (client, id);
    }

    private async Task<(AuthClient Client, Guid UserId)> SignedInWithRoleAsync(Guid roleId)
    {
        var (client, id) = await SignedInAsync();
        await TestUsers.AssignRoleAsync(server, server.TenantA, id, roleId);
        server.Time.Advance(TimeSpan.FromSeconds(61)); // past the 60-second permission cache
        await client.RefreshSessionAsync();
        return (client, id);
    }

    private Task<Guid> RoleAsync(string key) => TestUsers.BuiltInRoleIdAsync(server, server.TenantA, key);

    private Task<long> CountAsync(string sql, params object[] values) => TestUsers.Scalar<long>(server, server.TenantA, sql, values);

    [Fact]
    public async Task The_roles_list_and_permission_catalogue_show_every_registered_permission()
    {
        var (admin, _) = await SignedInAsync();

        var roles = await admin.JsonAsync(HttpMethod.Get, "/api/v1/roles?limit=1000");
        var permissions = await admin.JsonAsync(HttpMethod.Get, "/api/v1/permissions");

        var platform = roles.GetProperty("items").EnumerateArray().Single(r => r.GetProperty("name").GetString() == "Platform admin");
        Assert.True(platform.GetProperty("builtIn").GetBoolean());
        Assert.True(platform.GetProperty("memberCount").GetInt32() >= 1);
        var keys = permissions.GetProperty("items").EnumerateArray().Select(p => p.GetProperty("key").GetString()).ToHashSet();
        Assert.Equal(keys, platform.GetProperty("permissionKeys").EnumerateArray().Select(p => p.GetString()).ToHashSet());
        var security = permissions.GetProperty("items").EnumerateArray().Single(p => p.GetProperty("key").GetString() == "core.security.manage");
        Assert.True(security.GetProperty("highImpact").GetBoolean());
        Assert.Equal("core", security.GetProperty("module").GetString());
        var analyst = roles.GetProperty("items").EnumerateArray().Single(r => r.GetProperty("name").GetString() == "Analyst");
        // core-collection.md §5 adds identities, resources and graph to the Analyst role; auditor.md §5 its reports and events.
        Assert.Equal(["auditor.events.view", "auditor.reports.view", "core.graph.query", "core.home.view", "core.identities.view", "core.jobs.view", "core.resources.view"], analyst.GetProperty("permissionKeys").EnumerateArray().Select(p => p.GetString()!).Order().ToArray());
    }

    [Fact]
    public async Task A_custom_role_is_added_changed_and_removed()
    {
        var (admin, _) = await SignedInAsync();
        var name = NewName("Helpdesk");

        var added = await admin.JsonAsync(HttpMethod.Post, "/api/v1/roles",
            new { name, description = "Unlocks accounts", permissionKeys = new[] { "core.users.view" } }, HttpStatusCode.Created);
        var id = added.GetProperty("id").GetGuid();
        Assert.Equal(["core.home.view", "core.users.view"], added.GetProperty("permissionKeys").EnumerateArray().Select(p => p.GetString()!).Order().ToArray());
        Assert.False(added.GetProperty("builtIn").GetBoolean());

        var duplicate = await admin.PostAsync("/api/v1/roles", new { name = name.ToUpperInvariant(), description = "", permissionKeys = new[] { "core.users.view" } });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, duplicate.StatusCode);
        Assert.Contains("A role with this name already exists.", await duplicate.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        var none = await admin.PostAsync("/api/v1/roles", new { name = NewName("Empty"), description = "", permissionKeys = Array.Empty<string>() });
        Assert.Contains("Select at least one permission.", await none.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        var unknown = await admin.PostAsync("/api/v1/roles", new { name = NewName("Odd"), description = "", permissionKeys = new[] { "core.no_such.thing" } });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, unknown.StatusCode);

        var changed = await admin.JsonAsync(HttpMethod.Put, $"/api/v1/roles/{id}",
            new { name, description = "Unlocks and views keys", permissionKeys = new[] { "core.users.view", "core.api_keys.view" }, version = 1 });
        Assert.Equal(2, changed.GetProperty("version").GetInt32());
        Assert.Contains("core.api_keys.view", changed.GetProperty("permissionKeys").EnumerateArray().Select(p => p.GetString()));
        var stale = await admin.PutAsync($"/api/v1/roles/{id}", new { name, description = "", permissionKeys = new[] { "core.users.view" }, version = 1 });
        Assert.Equal("conflict.version", await AuthClient.CodeOf(stale));

        var builtIn = await admin.PutAsync($"/api/v1/roles/{await RoleAsync("analyst")}", new { name = "Analyst", description = "", permissionKeys = new[] { "core.users.view" }, version = 1 });
        Assert.Equal(HttpStatusCode.Conflict, builtIn.StatusCode);
        Assert.Equal("conflict.built_in_role", await AuthClient.CodeOf(builtIn));
        Assert.Equal("conflict.built_in_role", await AuthClient.CodeOf(await admin.DeleteAsync($"/api/v1/roles/{await RoleAsync("analyst")}")));

        var holder = await TestUsers.AddLocalUserAsync(server, server.TenantA, NewEmail("holder"), Password, "analyst");
        await TestUsers.AssignRoleAsync(server, server.TenantA, holder, id);
        var inUse = await admin.DeleteAsync($"/api/v1/roles/{id}");
        Assert.Equal(HttpStatusCode.Conflict, inUse.StatusCode);
        Assert.Equal("conflict.role_in_use", await AuthClient.CodeOf(inUse));
        await TestUsers.AssignRoleAsync(server, server.TenantA, holder, await RoleAsync("analyst"));

        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync($"/api/v1/roles/{id}")).StatusCode);
        Assert.Equal(0L, await CountAsync("select count(*) from core.roles where id = $1", id));
        foreach (var action in new[] { "core.role.created", "core.role.updated", "core.role.removed" })
        {
            Assert.Equal(1L, await CountAsync("select count(*) from core.audit_log where action = $1 and target_id = $2", action, id.ToString()));
        }
    }

    [Fact]
    public async Task Home_view_cannot_be_taken_out_of_a_custom_role()
    {
        var (admin, _) = await SignedInAsync();
        var added = await admin.JsonAsync(HttpMethod.Post, "/api/v1/roles",
            new { name = NewName("Viewer"), description = "", permissionKeys = new[] { "core.roles.view" } }, HttpStatusCode.Created);

        var changed = await admin.JsonAsync(HttpMethod.Put, $"/api/v1/roles/{added.GetProperty("id").GetGuid()}",
            new { name = added.GetProperty("name").GetString(), description = "", permissionKeys = new[] { "core.roles.view" }, version = 1 });

        Assert.Contains("core.home.view", changed.GetProperty("permissionKeys").EnumerateArray().Select(p => p.GetString()));
    }

    [Fact]
    public async Task TC_CORE_15_a_lesser_administrator_cannot_give_or_take_more_than_they_hold()
    {
        var lesserRole = await TestUsers.AddCustomRoleAsync(server, server.TenantA, NewName("Lesser"),
            "core.users.view", "core.users.manage", "core.roles.view", "core.roles.manage", "core.api_keys.view", "core.api_keys.manage");
        var (lesser, _) = await SignedInWithRoleAsync(lesserRole);
        var platform = await RoleAsync("platform_admin");
        var analyst = await RoleAsync("analyst");

        // A Platform admin member, signed in, to be the target of (g) and (h).
        var (_, greaterId) = await SignedInAsync();
        var greaterLogin = await TestUsers.Scalar<string>(server, server.TenantA, "select login from core.users where id = $1", greaterId);
        var members = await lesser.JsonAsync(HttpMethod.Get, "/api/v1/role-assignments?pageSize=10&q=" + Uri.EscapeDataString(greaterLogin));
        var greater = members.GetProperty("items")[0];
        var greaterAssignment = greater.GetProperty("id").GetGuid();

        // An Analyst member whose role (b) tries to raise.
        var analystId = await TestUsers.AddLocalUserAsync(server, server.TenantA, NewEmail("an"), Password, "analyst");
        var analystMember = (await lesser.JsonAsync(HttpMethod.Get, "/api/v1/role-assignments?pageSize=10&q=" +
            Uri.EscapeDataString(await TestUsers.Scalar<string>(server, server.TenantA, "select login from core.users where id = $1", analystId)))).GetProperty("items")[0];
        var customRole = await TestUsers.AddCustomRoleAsync(server, server.TenantA, NewName("Plain"), "core.users.view");

        var failuresBefore = await CountAsync("select count(*) from core.audit_log where outcome = 'failure'");
        var headBefore = await CountAsync("select count(*) from core.users");

        var attempts = new (string Label, Func<Task<HttpResponseMessage>> Call)[]
        {
            ("a", () => lesser.PostAsync("/api/v1/users", new { displayName = "Eve", email = NewEmail("eve"), roleId = platform, signInMethod = "password" })),
            ("b", () => lesser.PatchAsync($"/api/v1/role-assignments/{analystMember.GetProperty("id").GetGuid()}",
                new { roleId = platform, scope = (object?)null, version = analystMember.GetProperty("version").GetInt32() })),
            ("d", () => lesser.PutAsync($"/api/v1/roles/{customRole}", new { name = "Plain raised", description = "", permissionKeys = new[] { "core.users.view", "core.security.manage" }, version = 1 })),
            ("e", () => lesser.PostAsync("/api/v1/roles", new { name = NewName("Raised"), description = "", permissionKeys = new[] { "core.security.manage" } })),
            ("f", () => lesser.PostAsync("/api/v1/api-keys", new { name = "Escalate", roleId = platform, expiresInDays = 30 })),
            ("g1", () => lesser.PostAsync($"/api/v1/users/{greaterId}/reset-password")),
            ("g2", () => lesser.PostAsync($"/api/v1/users/{greaterId}/reset-mfa")),
            ("h1", () => lesser.PatchAsync($"/api/v1/users/{greaterId}", new { status = "disabled", version = greater.GetProperty("version").GetInt32() })),
        };

        foreach (var (label, call) in attempts)
        {
            var response = await call();
            Assert.True(response.StatusCode == HttpStatusCode.Forbidden, $"({label}) {response.StatusCode} {await response.Content.ReadAsStringAsync()}");
            Assert.Equal("forbidden.role_exceeds_caller", await AuthClient.CodeOf(response));
        }

        var remove = await lesser.JsonAsync(HttpMethod.Post, "/api/v1/role-assignments/remove", new { ids = new[] { greaterAssignment } });
        Assert.Equal("forbidden.role_exceeds_caller", remove.GetProperty("results")[0].GetProperty("error").GetProperty("code").GetString());

        // Nothing changed, and every attempt is in the audit log as a failure.
        Assert.Equal(headBefore, await CountAsync("select count(*) from core.users"));
        Assert.Equal("analyst", await TestUsers.Scalar<string>(server, server.TenantA,
            "select r.built_in_key from core.role_assignments a join core.roles r on r.id = a.role_id where a.principal_id = $1", analystId));
        Assert.Equal(0L, await CountAsync("select count(*) from core.role_permissions where role_id = $1 and permission_key = 'core.security.manage'", customRole));
        Assert.Equal(1L, await CountAsync("select count(*) from core.users where id = $1 and status = 'active' and removed_at is null and last_admin_reset_at is null", greaterId));
        Assert.Equal(0L, await CountAsync("select count(*) from core.api_keys where name = 'Escalate'"));
        Assert.Equal(failuresBefore + attempts.Length + 1, await CountAsync("select count(*) from core.audit_log where outcome = 'failure'"));

        // Within what it holds, the lesser administrator can act. (Analyst is out of reach: it holds core.jobs.view, which this role does not.)
        Assert.Equal(ExceedsCode, await AuthClient.CodeOf(await lesser.PostAsync("/api/v1/users",
            new { displayName = "Out of reach", email = NewEmail("no"), roleId = analyst, signInMethod = "password" })));
        await lesser.JsonAsync(HttpMethod.Post, "/api/v1/users",
            new { displayName = "Within reach", email = NewEmail("ok"), roleId = customRole, signInMethod = "password" }, HttpStatusCode.Created);
    }

    [Fact]
    public async Task TC_CORE_47_an_api_key_is_created_used_rotated_by_someone_else_and_revoked()
    {
        var (a, aId) = await SignedInAsync();
        var (b, bId) = await SignedInAsync();
        var auditor = await RoleAsync("auditor");

        var created = await a.JsonAsync(HttpMethod.Post, "/api/v1/api-keys", new { name = NewName("Reporting"), roleId = auditor, expiresInDays = 90 }, HttpStatusCode.Created);
        var id = created.GetProperty("apiKey").GetProperty("id").GetGuid();
        var oldKey = created.GetProperty("key").GetString()!;
        Assert.Matches($"^lpk_{server.TenantA.ShortId}_[0-9A-Za-z]{{40}}$", oldKey);
        Assert.Equal(oldKey.Split('_')[2][..8], created.GetProperty("apiKey").GetProperty("prefix").GetString());
        Assert.Equal(server.Time.GetUtcNow().AddDays(90), created.GetProperty("apiKey").GetProperty("expiresAt").GetDateTimeOffset());

        var keyClient = NewClient();
        keyClient.ApiKey = oldKey;
        Assert.Equal(HttpStatusCode.OK, (await keyClient.GetAsync("/api/v1/roles")).StatusCode);

        var rotated = await b.JsonAsync(HttpMethod.Post, $"/api/v1/api-keys/{id}/rotate");
        var newKey = rotated.GetProperty("key").GetString()!;
        Assert.NotEqual(oldKey, newKey);

        var list = await a.JsonAsync(HttpMethod.Get, "/api/v1/api-keys?limit=1000");
        var item = list.GetProperty("items").EnumerateArray().Single(k => k.GetProperty("id").GetGuid() == id);
        Assert.Equal(aId, item.GetProperty("createdBy").GetProperty("id").GetGuid());
        Assert.Equal(bId, item.GetProperty("lastRotatedBy").GetProperty("id").GetGuid());
        Assert.Equal("Auditor", item.GetProperty("role").GetProperty("name").GetString());
        Assert.Equal("active", item.GetProperty("status").GetString());
        Assert.False(item.TryGetProperty("key", out _));
        Assert.DoesNotContain(newKey.Split('_')[2], list.GetRawText(), StringComparison.Ordinal);

        Assert.Equal(HttpStatusCode.Unauthorized, (await keyClient.GetAsync("/api/v1/roles")).StatusCode);
        keyClient.ApiKey = newKey;
        Assert.Equal(HttpStatusCode.OK, (await keyClient.GetAsync("/api/v1/roles")).StatusCode);
        Assert.Equal(1L, await CountAsync("select count(*) from core.audit_log where action = 'core.api_key.rotated' and target_id = $1 and actor_id = $2", id.ToString(), bId));

        await a.JsonAsync(HttpMethod.Post, $"/api/v1/api-keys/{id}/revoke", expected: HttpStatusCode.NoContent);
        Assert.Equal(HttpStatusCode.Unauthorized, (await keyClient.GetAsync("/api/v1/roles")).StatusCode);
        var revoked = (await a.JsonAsync(HttpMethod.Get, "/api/v1/api-keys?limit=1000")).GetProperty("items").EnumerateArray().Single(k => k.GetProperty("id").GetGuid() == id);
        Assert.Equal("revoked", revoked.GetProperty("status").GetString());
        Assert.Equal(1L, await CountAsync("select count(*) from core.audit_log where action = 'core.api_key.created' and target_id = $1", id.ToString()));
        Assert.Equal(1L, await CountAsync("select count(*) from core.audit_log where action = 'core.api_key.revoked' and target_id = $1", id.ToString()));
    }

    [Fact]
    public async Task An_expired_key_is_refused_and_listed_as_expired()
    {
        var (admin, _) = await SignedInAsync();
        var created = await admin.JsonAsync(HttpMethod.Post, "/api/v1/api-keys", new { name = NewName("Short"), roleId = await RoleAsync("auditor"), expiresInDays = 30 }, HttpStatusCode.Created);
        var bad = await admin.PostAsync("/api/v1/api-keys", new { name = NewName("Odd"), roleId = await RoleAsync("auditor"), expiresInDays = 45 });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, bad.StatusCode);

        server.Time.Advance(TimeSpan.FromDays(31));
        var keyClient = NewClient();
        keyClient.ApiKey = created.GetProperty("key").GetString();
        Assert.Equal(HttpStatusCode.Unauthorized, (await keyClient.GetAsync("/api/v1/roles")).StatusCode);

        // The admin's own session has also ended after 31 days: sign in again to read the list.
        var (fresh, _) = await SignedInAsync();
        var item = (await fresh.JsonAsync(HttpMethod.Get, "/api/v1/api-keys?limit=1000")).GetProperty("items").EnumerateArray()
            .Single(k => k.GetProperty("id").GetGuid() == created.GetProperty("apiKey").GetProperty("id").GetGuid());
        Assert.Equal("expired", item.GetProperty("status").GetString());
    }

    [Fact]
    public async Task TC_CORE_14_an_api_key_cannot_call_interactive_only_endpoints()
    {
        var (_, adminId) = await SignedInAsync();
        var keyClient = NewClient();
        keyClient.ApiKey = await TestUsers.AddApiKeyAsync(server, server.TenantA, await RoleAsync("platform_admin"), adminId);

        foreach (var (method, path) in new[]
                 {
                     (HttpMethod.Post, "/api/v1/users"), (HttpMethod.Post, "/api/v1/auth/second-factor"), (HttpMethod.Post, "/api/v1/roles"),
                     (HttpMethod.Post, "/api/v1/api-keys"), (HttpMethod.Post, $"/api/v1/users/{adminId}/reset-password"),
                 })
        {
            var response = await keyClient.SendAsync(method, path, new { });
            Assert.True(response.StatusCode == HttpStatusCode.Forbidden, $"{path}: {response.StatusCode}");
            Assert.Equal("forbidden.interactive_only", await AuthClient.CodeOf(response));
        }

        // Reading is allowed: a Platform admin key lists members.
        Assert.Equal(HttpStatusCode.OK, (await keyClient.GetAsync("/api/v1/role-assignments")).StatusCode);
    }

    [Fact]
    public async Task TC_CORE_25_a_repeated_key_creation_returns_the_same_key_without_its_secret()
    {
        var (admin, _) = await SignedInAsync();
        var name = NewName("Idem");
        var body = new { name, roleId = await RoleAsync("auditor"), expiresInDays = (int?)null };
        var header = new Dictionary<string, string> { ["Idempotency-Key"] = Guid.NewGuid().ToString() };

        var first = await admin.JsonAsync(HttpMethod.Post, "/api/v1/api-keys", body, HttpStatusCode.Created, header);
        var second = await admin.JsonAsync(HttpMethod.Post, "/api/v1/api-keys", body, HttpStatusCode.Created, header);

        Assert.Equal(first.GetProperty("apiKey").GetProperty("id").GetGuid(), second.GetProperty("apiKey").GetProperty("id").GetGuid());
        Assert.True(second.GetProperty("secretAlreadyReturned").GetBoolean());
        Assert.False(second.TryGetProperty("key", out var key) && key.ValueKind == JsonValueKind.String);
        Assert.Equal(1L, await CountAsync("select count(*) from core.api_keys where name = $1", name));
        Assert.Equal(JsonValueKind.Null, first.GetProperty("apiKey").GetProperty("expiresAt").ValueKind);
    }
}

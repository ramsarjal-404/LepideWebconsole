using System.Net;
using System.Text.Json;
using Lepide.Tests.Integration.Infrastructure;

namespace Lepide.Tests.Integration.Access;

/// <summary>core.md §4.2 and §9.6: members (local users and their role assignments), the built-in administrator and the self rule.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class MembersTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    internal const string Password = "Long-Enough-Password-2026";
    private const string NewPassword = "A-Different-Password-2026";
    private static int _address = 40;

    private AuthClient NewClient() => new(server, ServerFixture.HostA, $"198.51.100.{Interlocked.Increment(ref _address)}");

    private static string NewEmail(string stem = "user") => $"{stem}{Guid.NewGuid():N}"[..20] + "@corp.example.com";

    private async Task<(AuthClient Client, Guid UserId)> SignedInAsync(string role = "platform_admin")
    {
        var email = NewEmail();
        var id = await TestUsers.AddLocalUserAsync(server, server.TenantA, email, Password, role, "Admin " + email[..8]);
        var client = NewClient();
        await client.SignInAsync(email, Password);
        return (client, id);
    }

    private Task<Guid> RoleAsync(string key) => TestUsers.BuiltInRoleIdAsync(server, server.TenantA, key);

    private async Task<JsonElement> AddUserAsync(AuthClient admin, string email, string roleKey = "analyst", string displayName = "Ann Lee") =>
        await admin.JsonAsync(HttpMethod.Post, "/api/v1/users",
            new { displayName, email, roleId = await RoleAsync(roleKey), scope = (object?)null, signInMethod = "password" }, HttpStatusCode.Created);

    private Task<long> CountAsync(string sql, params object[] values) => TestUsers.Scalar<long>(server, server.TenantA, sql, values);

    [Fact]
    public async Task An_administrator_adds_a_local_user_who_signs_in_with_the_temporary_password()
    {
        var (admin, adminId) = await SignedInAsync();
        var email = NewEmail("ann");

        var added = await AddUserAsync(admin, email.ToUpperInvariant());

        var user = added.GetProperty("user");
        var userId = user.GetProperty("id").GetGuid();
        Assert.Equal(email, user.GetProperty("login").GetString());
        Assert.Equal("Analyst", added.GetProperty("assignment").GetProperty("role").GetProperty("name").GetString());
        var temporary = added.GetProperty("temporaryPassword").GetString()!;
        Assert.Matches("^[ABCDEFGHJKMNPQRSTVWXYZ23456789]{20}$", temporary);
        Assert.Equal(adminId, await TestUsers.Scalar<Guid>(server, server.TenantA, "select created_by from core.users where id = $1", userId));
        Assert.Equal(1L, await CountAsync("select count(*) from core.audit_log where action = 'core.user.created' and target_id = $1", userId.ToString()));
        Assert.Equal(1L, await CountAsync("select count(*) from core.audit_log where action = 'core.role_assignment.created' and actor_id = $1", adminId));

        var newcomer = NewClient();
        await newcomer.SignInWithTemporaryPasswordAsync(email, temporary, NewPassword);
        var permissions = (await newcomer.RefreshSessionAsync()).GetProperty("permissions").EnumerateArray().Select(p => p.GetString()).ToList();
        Assert.Contains("core.jobs.view", permissions);
        Assert.DoesNotContain("core.users.view", permissions);
    }

    [Fact]
    public async Task Adding_a_user_validates_its_fields()
    {
        var (admin, _) = await SignedInAsync();
        var analyst = await RoleAsync("analyst");
        var existing = NewEmail("dup");
        await AddUserAsync(admin, existing);

        async Task<string> ErrorsOf(object body)
        {
            var response = await admin.PostAsync("/api/v1/users", body);
            Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
            return await response.Content.ReadAsStringAsync();
        }

        Assert.Contains("Enter the user's name.", await ErrorsOf(new { displayName = " ", email = NewEmail(), roleId = analyst, signInMethod = "password" }), StringComparison.Ordinal);
        Assert.Contains("Enter an email address such as name@company.com.",
            await ErrorsOf(new { displayName = "Ann Lee", email = "not-an-email", roleId = analyst, signInMethod = "password" }), StringComparison.Ordinal);
        Assert.Contains("Select a role.", await ErrorsOf(new { displayName = "Ann Lee", email = NewEmail(), roleId = Guid.NewGuid(), signInMethod = "password" }), StringComparison.Ordinal);
        Assert.Contains("A member with this email already exists.",
            await ErrorsOf(new { displayName = "Ann Lee", email = existing, roleId = analyst, signInMethod = "password" }), StringComparison.Ordinal);
        Assert.Contains("Select at least one module.",
            await ErrorsOf(new { displayName = "Ann Lee", email = NewEmail(), roleId = await RoleAsync("product_admin"), scope = new { modules = Array.Empty<string>() }, signInMethod = "password" }),
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task TC_CORE_57_adding_a_removed_local_user_again_restores_the_same_user()
    {
        var (admin, adminId) = await SignedInAsync();
        var email = NewEmail("ann.lee");
        var first = await AddUserAsync(admin, email);
        var userId = first.GetProperty("user").GetProperty("id").GetGuid();
        var assignmentId = first.GetProperty("assignment").GetProperty("id").GetGuid();

        var removed = await admin.JsonAsync(HttpMethod.Post, "/api/v1/role-assignments/remove", new { ids = new[] { assignmentId } });
        Assert.Equal("succeeded", removed.GetProperty("results")[0].GetProperty("status").GetString());
        Assert.Equal(1L, await CountAsync("select count(*) from core.users where id = $1 and removed_at is not null and removed_by = $2", userId, adminId));
        Assert.Equal(0L, await CountAsync("select count(*) from core.user_credentials where user_id = $1", userId));
        var members = await admin.JsonAsync(HttpMethod.Get, "/api/v1/role-assignments?pageSize=100&q=" + Uri.EscapeDataString(email));
        Assert.Equal(0, members.GetProperty("total").GetInt32());

        server.Time.Advance(TimeSpan.FromMinutes(5));
        var again = await AddUserAsync(admin, email);

        Assert.Equal(userId, again.GetProperty("user").GetProperty("id").GetGuid());
        Assert.True(again.GetProperty("reactivated").GetBoolean());
        Assert.NotNull(again.GetProperty("temporaryPassword").GetString());
        Assert.Equal(1L, await CountAsync("select count(*) from core.users where login = $1", email));
        Assert.Equal(server.Time.GetUtcNow().UtcDateTime,
            await TestUsers.Scalar<DateTime>(server, server.TenantA, "select last_admin_reset_at from core.users where id = $1", userId));
        Assert.Equal(0L, await CountAsync("select count(*) from core.user_mfa where user_id = $1", userId));
        Assert.Equal(1L, await CountAsync("select count(*) from core.audit_log where action = 'core.user.reactivated' and target_id = $1", userId.ToString()));
    }

    [Fact]
    public async Task TC_CORE_13_reset_disable_and_remove_end_every_session_of_the_user()
    {
        var (admin, _) = await SignedInAsync();
        var targets = new List<(AuthClient Client, Guid Id, Guid AssignmentId)>();
        for (var i = 0; i < 4; i++)
        {
            var email = NewEmail("t13");
            var added = await AddUserAsync(admin, email);
            var client = NewClient();
            await client.SignInWithTemporaryPasswordAsync(email, added.GetProperty("temporaryPassword").GetString()!, NewPassword);
            targets.Add((client, added.GetProperty("user").GetProperty("id").GetGuid(), added.GetProperty("assignment").GetProperty("id").GetGuid()));
        }

        var reset = await admin.JsonAsync(HttpMethod.Post, $"/api/v1/users/{targets[0].Id}/reset-password");
        Assert.Matches("^[ABCDEFGHJKMNPQRSTVWXYZ23456789]{20}$", reset.GetProperty("temporaryPassword").GetString()!);
        await admin.JsonAsync(HttpMethod.Post, $"/api/v1/users/{targets[1].Id}/reset-mfa", expected: HttpStatusCode.NoContent);
        var version = (await MemberAsync(admin, targets[2].Id)).GetProperty("version").GetInt32();
        await admin.JsonAsync(HttpMethod.Patch, $"/api/v1/users/{targets[2].Id}", new { status = "disabled", version }, HttpStatusCode.OK);
        await admin.JsonAsync(HttpMethod.Post, "/api/v1/role-assignments/remove", new { ids = new[] { targets[3].AssignmentId } });

        foreach (var (client, id, _) in targets)
        {
            var response = await client.GetAsync("/api/v1/session");
            Assert.True(response.StatusCode == HttpStatusCode.Unauthorized, $"user {id}: {response.StatusCode}");
        }

        Assert.Equal(0L, await CountAsync("select count(*) from core.user_mfa where user_id = $1", targets[1].Id));
        Assert.Equal(1L, await CountAsync("select count(*) from core.users where id = $1 and last_admin_reset_at is not null", targets[0].Id));
        Assert.Equal(1L, await CountAsync("select count(*) from core.users where id = $1 and last_admin_reset_at is not null", targets[1].Id));
        foreach (var action in new[] { "core.user.password_reset", "core.user.mfa_reset", "core.user.disabled", "core.role_assignment.removed", "core.user.removed" })
        {
            Assert.True(await CountAsync("select count(*) from core.audit_log where action = $1", action) >= 1, action);
        }

        // Enable again; the user signs in afresh.
        version = (await MemberAsync(admin, targets[2].Id)).GetProperty("version").GetInt32();
        var enabled = await admin.JsonAsync(HttpMethod.Patch, $"/api/v1/users/{targets[2].Id}", new { status = "active", version });
        Assert.Equal("active", enabled.GetProperty("status").GetString());
    }

    [Fact]
    public async Task Unlock_clears_a_lockout_and_rename_checks_the_version()
    {
        var (admin, _) = await SignedInAsync();
        var email = NewEmail("lock");
        var added = await AddUserAsync(admin, email);
        var id = added.GetProperty("user").GetProperty("id").GetGuid();
        await TestUsers.ExecOn(server, server.TenantA, "update core.user_credentials set failed_count = 5, locked_until = $2 where user_id = $1",
            id, server.Time.GetUtcNow().AddMinutes(15));
        Assert.Equal("locked", (await MemberAsync(admin, id)).GetProperty("status").GetString());

        await admin.JsonAsync(HttpMethod.Post, $"/api/v1/users/{id}/unlock", expected: HttpStatusCode.NoContent);

        Assert.Equal("active", (await MemberAsync(admin, id)).GetProperty("status").GetString());
        Assert.Equal(1L, await CountAsync("select count(*) from core.audit_log where action = 'core.user.unlocked' and target_id = $1", id.ToString()));

        var version = (await MemberAsync(admin, id)).GetProperty("version").GetInt32();
        var renamed = await admin.JsonAsync(HttpMethod.Patch, $"/api/v1/users/{id}", new { displayName = "Ann Lee-Smith", version });
        Assert.Equal("Ann Lee-Smith", renamed.GetProperty("displayName").GetString());
        var stale = await admin.PatchAsync($"/api/v1/users/{id}", new { displayName = "Someone Else", version });
        Assert.Equal(HttpStatusCode.Conflict, stale.StatusCode);
        Assert.Equal("conflict.version", await AuthClient.CodeOf(stale));
    }

    [Fact]
    public async Task TC_CORE_16_the_built_in_administrator_cannot_be_reset_disabled_removed_or_demoted()
    {
        var (admin, _) = await SignedInAsync();
        var builtIn = await TestUsers.Scalar<Guid>(server, server.TenantA, "select id from core.users where built_in");
        var member = await MemberAsync(admin, builtIn);
        var assignmentId = member.GetProperty("id").GetGuid();
        Assert.True(member.GetProperty("builtIn").GetBoolean());

        Assert.Equal("forbidden.built_in_administrator", await AuthClient.CodeOf(await admin.PostAsync($"/api/v1/users/{builtIn}/reset-password")));
        Assert.Equal("forbidden.built_in_administrator", await AuthClient.CodeOf(await admin.PostAsync($"/api/v1/users/{builtIn}/reset-mfa")));
        var disable = await admin.PatchAsync($"/api/v1/users/{builtIn}", new { status = "disabled", version = 1 });
        Assert.Equal(HttpStatusCode.Conflict, disable.StatusCode);
        Assert.Equal("conflict.built_in_administrator", await AuthClient.CodeOf(disable));
        var demote = await admin.PatchAsync($"/api/v1/role-assignments/{assignmentId}",
            new { roleId = await RoleAsync("analyst"), scope = (object?)null, version = member.GetProperty("version").GetInt32() });
        Assert.Equal("conflict.built_in_administrator", await AuthClient.CodeOf(demote));
        var remove = await admin.JsonAsync(HttpMethod.Post, "/api/v1/role-assignments/remove", new { ids = new[] { assignmentId } });
        var result = remove.GetProperty("results")[0];
        Assert.Equal("failed", result.GetProperty("status").GetString());
        Assert.Equal("conflict.built_in_administrator", result.GetProperty("error").GetProperty("code").GetString());

        Assert.Equal(1L, await CountAsync("select count(*) from core.users where id = $1 and status = 'active' and removed_at is null", builtIn));
        Assert.Equal("platform_admin", await TestUsers.Scalar<string>(server, server.TenantA,
            "select r.built_in_key from core.role_assignments a join core.roles r on r.id = a.role_id where a.principal_id = $1", builtIn));
    }

    [Fact]
    public async Task A_user_cannot_change_their_own_access()
    {
        var (admin, adminId) = await SignedInAsync();
        var member = await MemberAsync(admin, adminId);

        var disable = await admin.PatchAsync($"/api/v1/users/{adminId}", new { status = "disabled", version = 1 });
        Assert.Equal("conflict.self", await AuthClient.CodeOf(disable));
        var demote = await admin.PatchAsync($"/api/v1/role-assignments/{member.GetProperty("id").GetGuid()}",
            new { roleId = await RoleAsync("analyst"), scope = (object?)null, version = member.GetProperty("version").GetInt32() });
        Assert.Equal("conflict.self", await AuthClient.CodeOf(demote));
        var remove = await admin.JsonAsync(HttpMethod.Post, "/api/v1/role-assignments/remove", new { ids = new[] { member.GetProperty("id").GetGuid() } });
        Assert.Equal("conflict.self", remove.GetProperty("results")[0].GetProperty("error").GetProperty("code").GetString());
    }

    [Fact]
    public async Task TC_CORE_12_a_changed_role_takes_effect_within_a_minute_without_signing_out()
    {
        var (admin, _) = await SignedInAsync();
        var email = NewEmail("t12");
        var added = await AddUserAsync(admin, email, "platform_admin");
        var userId = added.GetProperty("user").GetProperty("id").GetGuid();
        var user = NewClient();
        await user.SignInWithTemporaryPasswordAsync(email, added.GetProperty("temporaryPassword").GetString()!, NewPassword);
        Assert.Equal(HttpStatusCode.OK, (await user.GetAsync("/api/v1/roles")).StatusCode);

        var member = await MemberAsync(admin, userId);
        var changed = await admin.JsonAsync(HttpMethod.Patch, $"/api/v1/role-assignments/{member.GetProperty("id").GetGuid()}",
            new { roleId = await RoleAsync("analyst"), scope = (object?)null, version = member.GetProperty("version").GetInt32() });
        Assert.Equal("Analyst", changed.GetProperty("role").GetProperty("name").GetString());

        server.Time.Advance(TimeSpan.FromSeconds(61));
        var refused = await user.GetAsync("/api/v1/roles");
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await user.GetAsync("/api/v1/session")).StatusCode);

        // A user left with no role at all (as when a group loses its role) has their sessions revoked.
        await TestUsers.ExecOn(server, server.TenantA, "delete from core.role_assignments where principal_id = $1", userId);
        server.Time.Advance(TimeSpan.FromSeconds(61));
        Assert.Equal(HttpStatusCode.Unauthorized, (await user.GetAsync("/api/v1/session")).StatusCode);
        Assert.Equal(0L, await CountAsync("select count(*) from core.sessions where user_id = $1 and revoked_at is null", userId));
    }

    [Fact]
    public async Task The_members_list_pages_searches_filters_and_sorts_on_the_server()
    {
        var (admin, _) = await SignedInAsync();
        var stem = $"pg{Guid.NewGuid():N}"[..10];
        for (var i = 0; i < 12; i++)
        {
            await AddUserAsync(admin, $"{stem}{i:00}@corp.example.com", i % 2 == 0 ? "analyst" : "auditor", $"{stem} Person {i:00}");
        }

        var page2 = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/role-assignments?q={stem}&page=2&pageSize=10&sort=displayName");
        Assert.Equal(12, page2.GetProperty("total").GetInt32());
        Assert.Equal(2, page2.GetProperty("page").GetInt32());
        Assert.False(page2.GetProperty("totalIsEstimate").GetBoolean());
        Assert.Equal([$"{stem} Person 10", $"{stem} Person 11"],
            page2.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("displayName").GetString()!).ToArray());
        var item = page2.GetProperty("items")[0];
        Assert.Equal("local_user", item.GetProperty("type").GetString());
        Assert.Equal("user", item.GetProperty("principalKind").GetString());
        Assert.Equal(0, item.GetProperty("throughGroups").GetArrayLength());
        Assert.False(item.GetProperty("mfaEnrolled").GetBoolean());

        var auditors = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/role-assignments?q={stem}&pageSize=10&filter[roleId]={await RoleAsync("auditor")}&sort=-displayName");
        Assert.Equal(6, auditors.GetProperty("total").GetInt32());
        Assert.Equal($"{stem} Person 11", auditors.GetProperty("items")[0].GetProperty("displayName").GetString());
        var locals = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/role-assignments?q={stem}&filter[type]=local_user&pageSize=25");
        Assert.Equal(12, locals.GetProperty("total").GetInt32());

        Assert.Equal("request.page_out_of_range", await AuthClient.CodeOf(await admin.GetAsync("/api/v1/role-assignments?page=101&pageSize=100")));
        Assert.Equal("request.filter_unknown_field", await AuthClient.CodeOf(await admin.GetAsync("/api/v1/role-assignments?filter[colour]=red")));
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.GetAsync("/api/v1/role-assignments?pageSize=7")).StatusCode);
    }

    [Fact]
    public async Task TC_CORE_25_a_repeated_add_with_the_same_idempotency_key_returns_the_same_user_without_the_password()
    {
        var (admin, _) = await SignedInAsync();
        var email = NewEmail("idem");
        var body = new { displayName = "Ann Lee", email, roleId = await RoleAsync("analyst"), scope = (object?)null, signInMethod = "password" };
        var key = new Dictionary<string, string> { ["Idempotency-Key"] = Guid.NewGuid().ToString() };

        var first = await admin.JsonAsync(HttpMethod.Post, "/api/v1/users", body, HttpStatusCode.Created, key);
        var second = await admin.JsonAsync(HttpMethod.Post, "/api/v1/users", body, HttpStatusCode.Created, key);

        Assert.Equal(first.GetProperty("user").GetProperty("id").GetGuid(), second.GetProperty("user").GetProperty("id").GetGuid());
        Assert.Equal(JsonValueKind.Null, second.GetProperty("temporaryPassword").ValueKind);
        Assert.True(second.GetProperty("secretAlreadyReturned").GetBoolean());
        Assert.Equal(1L, await CountAsync("select count(*) from core.users where login = $1", email));

        var reused = await admin.SendAsync(HttpMethod.Post, "/api/v1/users", body with { displayName = "Someone Else" }, headers: key);
        Assert.Equal(HttpStatusCode.Conflict, reused.StatusCode);
        Assert.Equal("conflict.idempotency_key_reused", await AuthClient.CodeOf(reused));
    }

    private async Task<JsonElement> MemberAsync(AuthClient admin, Guid userId)
    {
        var login = await TestUsers.Scalar<string>(server, server.TenantA, "select login from core.users where id = $1", userId);
        var list = await admin.JsonAsync(HttpMethod.Get, "/api/v1/role-assignments?pageSize=100&q=" + Uri.EscapeDataString(login));
        return list.GetProperty("items").EnumerateArray().Single(i => i.GetProperty("userId").GetGuid() == userId);
    }
}

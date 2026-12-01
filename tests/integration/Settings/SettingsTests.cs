using System.Net;
using System.Text.Json;
using Lepide.Tests.Integration.Access;
using Lepide.Tests.Integration.Infrastructure;

namespace Lepide.Tests.Integration.Settings;

/// <summary>core.md §4.3, §8.1, §9.3: reading and changing tenant settings.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class SettingsTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private static int _address = 10;

    private AuthClient NewClient() => new(server, ServerFixture.HostA, $"203.0.113.{Interlocked.Increment(ref _address)}");

    private async Task<(AuthClient Client, Guid UserId)> SignedInAsync(string role = "platform_admin", Guid? customRole = null)
    {
        var email = $"s{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        var id = await TestUsers.AddLocalUserAsync(server, server.TenantA, email, MembersTests.Password, role, "Setter " + email[..6]);
        if (customRole is { } roleId)
        {
            await TestUsers.AssignRoleAsync(server, server.TenantA, id, roleId);
        }

        var client = NewClient();
        await client.SignInAsync(email, MembersTests.Password);
        return (client, id);
    }

    private Task<long> CountAsync(string sql, params object[] values) => TestUsers.Scalar<long>(server, server.TenantA, sql, values);

    private static async Task<JsonElement> SettingAsync(AuthClient client, string key) => await client.JsonAsync(HttpMethod.Get, $"/api/v1/settings/{key}");

    [Fact]
    public async Task Every_registered_setting_is_listed_with_its_default()
    {
        var (admin, _) = await SignedInAsync();

        var all = await admin.JsonAsync(HttpMethod.Get, "/api/v1/settings");
        var security = await admin.JsonAsync(HttpMethod.Get, "/api/v1/settings?prefix=core.security.");

        var items = all.GetProperty("items").EnumerateArray().ToDictionary(i => i.GetProperty("key").GetString()!);
        Assert.Contains("core.retention.audit_log_months", items.Keys);
        var lockout = items["core.security.lockout_threshold"];
        Assert.Equal(5, lockout.GetProperty("default").GetInt32());
        Assert.Equal(5, lockout.GetProperty("value").GetInt32());
        Assert.Equal(0, lockout.GetProperty("version").GetInt32());
        Assert.Equal(JsonValueKind.Null, lockout.GetProperty("updatedAt").ValueKind);
        Assert.Equal("Tenant A Ltd", items["core.organisation.name"].GetProperty("default").GetString());
        Assert.All(security.GetProperty("items").EnumerateArray(), i => Assert.StartsWith("core.security.", i.GetProperty("key").GetString(), StringComparison.Ordinal));
        Assert.Equal("not_found.setting", await AuthClient.CodeOf(await admin.GetAsync("/api/v1/settings/core.no_such_key")));
    }

    [Fact]
    public async Task A_setting_is_changed_with_its_version_and_audited_with_before_and_after()
    {
        var (admin, adminId) = await SignedInAsync();
        var current = await SettingAsync(admin, "core.retention.operational_days");
        var version = current.GetProperty("version").GetInt32();

        var saved = await admin.JsonAsync(HttpMethod.Put, "/api/v1/settings/core.retention.operational_days", new { value = 45, version });

        Assert.Equal(45, saved.GetProperty("value").GetInt32());
        Assert.Equal(version + 1, saved.GetProperty("version").GetInt32());
        Assert.Equal(adminId, saved.GetProperty("updatedBy").GetGuid());
        Assert.Equal(server.Time.GetUtcNow(), saved.GetProperty("updatedAt").GetDateTimeOffset());
        Assert.Equal(adminId, (await TestUsers.Scalar<Guid[]>(server, server.TenantA,
            "select changed_by_user_ids from core.settings where key = 'core.retention.operational_days'")).Single());
        var details = await TestUsers.Scalar<string>(server, server.TenantA,
            "select details::text from core.audit_log where action = 'core.setting.updated' order by seq desc limit 1");
        using (var doc = JsonDocument.Parse(details))
        {
            Assert.Equal("core.retention.operational_days", doc.RootElement.GetProperty("key").GetString());
            Assert.Equal(current.GetProperty("value").GetInt32(), doc.RootElement.GetProperty("before").GetInt32());
            Assert.Equal(45, doc.RootElement.GetProperty("after").GetInt32());
        }

        var stale = await admin.PutAsync("/api/v1/settings/core.retention.operational_days", new { value = 50, version });
        Assert.Equal(HttpStatusCode.Conflict, stale.StatusCode);
        Assert.Equal("conflict.version", await AuthClient.CodeOf(stale));

        var invalid = await admin.PutAsync("/api/v1/settings/core.retention.operational_days", new { value = 91, version = version + 1 });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, invalid.StatusCode);
        Assert.Contains("Enter a whole number from 7 to 90.", await invalid.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Equal("not_found.setting", await AuthClient.CodeOf(await admin.PutAsync("/api/v1/settings/core.no_such_key", new { value = 1, version = 0 })));
    }

    [Fact]
    public async Task Each_key_needs_its_own_write_permission()
    {
        var settingsOnly = await TestUsers.AddCustomRoleAsync(server, server.TenantA, $"Settings {Guid.NewGuid():N}"[..20], "core.settings.view", "core.settings.manage");
        var (editor, _) = await SignedInAsync(customRole: settingsOnly);

        var security = await editor.PutAsync("/api/v1/settings/core.security.lockout_threshold", new { value = 6, version = 0 });
        Assert.Equal(HttpStatusCode.Forbidden, security.StatusCode);
        Assert.Equal("forbidden.permission", await AuthClient.CodeOf(security));
        var name = await SettingAsync(editor, "core.organisation.name");
        await editor.JsonAsync(HttpMethod.Put, "/api/v1/settings/core.organisation.name",
            new { value = "Tenant A Group", version = name.GetProperty("version").GetInt32() });

        var (productAdmin, _) = await SignedInAsync("product_admin");
        Assert.Equal("forbidden.permission", await AuthClient.CodeOf(await productAdmin.PutAsync("/api/v1/settings/core.organisation.name",
            new { value = "Nope", version = 0 })));
    }

    [Fact]
    public async Task TC_CORE_60_new_approver_wait_hours_is_bounded_and_needs_the_security_permission()
    {
        var (admin, _) = await SignedInAsync();
        var (productAdmin, _) = await SignedInAsync("product_admin");
        var version = (await SettingAsync(admin, "core.actions.new_approver_wait_hours")).GetProperty("version").GetInt32();

        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await admin.PutAsync("/api/v1/settings/core.actions.new_approver_wait_hours", new { value = 0, version })).StatusCode);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await admin.PutAsync("/api/v1/settings/core.actions.new_approver_wait_hours", new { value = 169, version })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await productAdmin.PutAsync("/api/v1/settings/core.actions.new_approver_wait_hours", new { value = 12, version })).StatusCode);

        await admin.JsonAsync(HttpMethod.Put, "/api/v1/settings/core.actions.new_approver_wait_hours", new { value = 12, version });

        var details = await TestUsers.Scalar<string>(server, server.TenantA,
            "select details::text from core.audit_log where action = 'core.setting.updated' and details->>'key' = 'core.actions.new_approver_wait_hours' order by seq desc limit 1");
        using var doc = JsonDocument.Parse(details);
        Assert.Equal(24, doc.RootElement.GetProperty("before").GetInt32());
        Assert.Equal(12, doc.RootElement.GetProperty("after").GetInt32());
    }

    [Fact]
    public async Task Several_settings_change_in_one_transaction_or_not_at_all()
    {
        var (admin, adminId) = await SignedInAsync();
        var a = await SettingAsync(admin, "core.retention.export_files_days");
        var b = await SettingAsync(admin, "core.retention.expired_sessions_days");

        var refused = await admin.SendAsync(HttpMethod.Patch, "/api/v1/settings", new
        {
            items = new object[]
            {
                new { key = "core.retention.export_files_days", value = 10, version = a.GetProperty("version").GetInt32() },
                new { key = "core.retention.expired_sessions_days", value = 400, version = b.GetProperty("version").GetInt32() },
            },
        });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, refused.StatusCode);
        Assert.Contains("\"core.retention.expired_sessions_days\"", await refused.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Equal(a.GetProperty("value").GetInt32(), (await SettingAsync(admin, "core.retention.export_files_days")).GetProperty("value").GetInt32());

        var url = await admin.SendAsync(HttpMethod.Patch, "/api/v1/settings", new { items = new[] { new { key = "core.application_url", value = "https://x.lab.lepide.test", version = 1 } } });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, url.StatusCode);

        var saved = await admin.JsonAsync(HttpMethod.Patch, "/api/v1/settings", new
        {
            items = new object[]
            {
                new { key = "core.retention.export_files_days", value = 10, version = a.GetProperty("version").GetInt32() },
                new { key = "core.retention.expired_sessions_days", value = 14, version = b.GetProperty("version").GetInt32() },
            },
        });

        Assert.Equal(2, saved.GetProperty("items").GetArrayLength());
        Assert.Equal(2L, await CountAsync("""
            select count(*) from core.audit_log l join core.settings s on s.key = l.details->>'key'
            where l.action = 'core.setting.updated' and l.actor_id = $1 and l.occurred_at = s.updated_at
              and s.key in ('core.retention.export_files_days', 'core.retention.expired_sessions_days')
            """, adminId));
    }

    [Fact]
    public async Task TC_CORE_61_a_change_by_an_api_key_names_the_people_behind_the_key()
    {
        var (_, creator) = await SignedInAsync();
        var (_, rotator) = await SignedInAsync();
        var role = await TestUsers.AddCustomRoleAsync(server, server.TenantA, $"Setter {Guid.NewGuid():N}"[..18], "core.settings.view", "core.settings.manage");
        var key = await TestUsers.AddApiKeyAsync(server, server.TenantA, role, creator, "Settings key");
        await TestUsers.ExecOn(server, server.TenantA, "update core.api_keys set last_rotated_by = $1 where created_by = $2", rotator, creator);
        var client = NewClient();
        client.ApiKey = key;
        var version = (await client.JsonAsync(HttpMethod.Get, "/api/v1/settings/core.retention.notifications_sent_days")).GetProperty("version").GetInt32();

        await client.JsonAsync(HttpMethod.Put, "/api/v1/settings/core.retention.notifications_sent_days", new { value = 120, version });

        var people = await TestUsers.Scalar<Guid[]>(server, server.TenantA, "select changed_by_user_ids from core.settings where key = 'core.retention.notifications_sent_days'");
        Assert.Equal([creator, rotator], people);
        var security = await client.PutAsync("/api/v1/settings/core.security.lockout_minutes", new { value = 20, version = 0 });
        Assert.Equal("forbidden.interactive_only", await AuthClient.CodeOf(security));
    }

    [Fact]
    public async Task TC_CORE_39_an_allow_list_that_leaves_out_the_caller_is_refused()
    {
        var (admin, _) = await SignedInAsync();
        var version = (await SettingAsync(admin, "core.security.ip_allow_list")).GetProperty("version").GetInt32();

        var refused = await admin.PutAsync("/api/v1/settings/core.security.ip_allow_list", new { value = new { enabled = true, ranges = new[] { "192.0.2.0/24" } }, version });

        Assert.Equal(HttpStatusCode.UnprocessableEntity, refused.StatusCode);
        Assert.Contains($"Your current address {admin.Address} is not in the list. Add it so you are not locked out.",
            await refused.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        var saved = await admin.JsonAsync(HttpMethod.Put, "/api/v1/settings/core.security.ip_allow_list",
            new { value = new { enabled = true, ranges = new[] { "203.0.113.0/24" } }, version });
        await admin.JsonAsync(HttpMethod.Put, "/api/v1/settings/core.security.ip_allow_list",
            new { value = new { enabled = false, ranges = Array.Empty<string>() }, version = saved.GetProperty("version").GetInt32() });
    }

    [Fact]
    public async Task With_more_than_one_tenant_the_application_url_is_left_to_the_operator()
    {
        var (admin, _) = await SignedInAsync();
        var response = await admin.PutAsync("/api/v1/settings/core.application_url", new { value = "https://new.lab.lepide.test", version = 1 });

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("forbidden.operator_only", await AuthClient.CodeOf(response));
    }

    [Fact]
    public async Task The_address_check_reports_an_unreachable_address_and_changes_nothing()
    {
        var (admin, _) = await SignedInAsync();
        var before = await CountAsync("select count(*) from core.audit_log");

        var check = await admin.JsonAsync(HttpMethod.Post, "/api/v1/application-url/check", new { url = "https://nowhere.lab.lepide.test" });

        Assert.False(check.GetProperty("reachable").GetBoolean());
        Assert.False(string.IsNullOrEmpty(check.GetProperty("detail").GetString()));
        Assert.Equal(before, await CountAsync("select count(*) from core.audit_log"));
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await admin.PostAsync("/api/v1/application-url/check", new { url = "http://plain.lab.lepide.test" })).StatusCode);
        Assert.Equal(0, (await admin.JsonAsync(HttpMethod.Get, "/api/v1/retention/partitions")).GetProperty("items").GetArrayLength());
    }
}

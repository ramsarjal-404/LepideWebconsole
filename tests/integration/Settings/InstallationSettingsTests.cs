using System.Net;
using System.Text.Json;
using Lepide.Core.Settings;
using Lepide.Infrastructure.Tenancy;
using Lepide.Tests.Integration.Access;
using Lepide.Tests.Integration.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Tests.Integration.Settings;

/// <summary>core.md §4.4, §8.2, §9.11: installation settings, in the primary tenant of a self-hosted installation only.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class InstallationSettingsTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private static int _address = 30;

    private async Task<AuthClient> SignedInAsync(string host = ServerFixture.HostA, string role = "platform_admin")
    {
        var email = $"i{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        await TestUsers.AddLocalUserAsync(server, host == ServerFixture.HostA ? server.TenantA : server.TenantB, email, MembersTests.Password, role);
        var client = new AuthClient(server, host, $"192.0.2.{Interlocked.Increment(ref _address)}");
        await client.SignInAsync(email, MembersTests.Password);
        return client;
    }

    private static JsonElement Item(JsonElement list, string key) => list.GetProperty("items").EnumerateArray().Single(i => i.GetProperty("key").GetString() == key);

    [Fact]
    public async Task The_logging_settings_are_listed_with_defaults_and_changed_with_an_audit_entry()
    {
        var admin = await SignedInAsync();

        var list = await admin.JsonAsync(HttpMethod.Get, "/api/v1/installation/settings");
        var size = Item(list, "installation.logging.max_file_size_mb");
        Assert.Equal(15, size.GetProperty("value").GetInt32());
        Assert.Equal(@"C:\ProgramData\Lepide\Logs", Item(list, "installation.logging.directory").GetProperty("value").GetString());
        Assert.False(Item(list, "installation.backup.passphrase_set").GetProperty("value").GetBoolean());
        Assert.DoesNotContain(list.GetProperty("items").EnumerateArray(), i => i.GetProperty("key").GetString() is "installation.id" or "installation.primary_tenant_id");

        var saved = await admin.JsonAsync(HttpMethod.Patch, "/api/v1/installation/settings",
            new { items = new[] { new { key = "installation.logging.max_file_size_mb", value = (object)50, version = size.GetProperty("version").GetInt32() } } });

        Assert.Equal(50, Item(saved, "installation.logging.max_file_size_mb").GetProperty("value").GetInt32());
        var details = await TestUsers.Scalar<string>(server, server.TenantA,
            "select details::text from core.audit_log where action = 'core.installation_setting.updated' order by seq desc limit 1");
        using var doc = JsonDocument.Parse(details);
        Assert.Equal("installation.logging.max_file_size_mb", doc.RootElement.GetProperty("key").GetString());
        Assert.Equal(15, doc.RootElement.GetProperty("before").GetInt32());
        Assert.Equal(50, doc.RootElement.GetProperty("after").GetInt32());
        Assert.True(doc.RootElement.GetProperty("version").GetInt32() >= 1);
    }

    [Fact]
    public async Task Values_are_checked_and_read_only_keys_cannot_be_changed()
    {
        var admin = await SignedInAsync();

        var zero = await admin.SendAsync(HttpMethod.Patch, "/api/v1/installation/settings",
            new { items = new[] { new { key = "installation.logging.max_file_size_mb", value = (object)0, version = 0 } } });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, zero.StatusCode);
        Assert.Contains("Enter a size from 1 to 1,024 MB.", await zero.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        var directory = await admin.SendAsync(HttpMethod.Patch, "/api/v1/installation/settings",
            new { items = new[] { new { key = "installation.logging.directory", value = (object)@"D:\Logs", version = 0 } } });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, directory.StatusCode);

        var unknown = await admin.SendAsync(HttpMethod.Patch, "/api/v1/installation/settings",
            new { items = new[] { new { key = "installation.no_such", value = (object)1, version = 0 } } });
        Assert.Equal("not_found.setting", await AuthClient.CodeOf(unknown));
    }

    [Fact]
    public async Task Another_tenant_than_the_primary_one_has_no_installation_settings()
    {
        var other = await SignedInAsync(ServerFixture.HostB);

        var response = await other.GetAsync("/api/v1/installation/settings");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("forbidden.installation_scope", await AuthClient.CodeOf(response));
    }

    [Fact]
    public async Task TC_CORE_34_a_change_cut_off_between_its_two_commits_is_recorded_as_failed_once()
    {
        const string key = "installation.logging.retention_days";
        var admin = await SignedInAsync();
        var list = await admin.JsonAsync(HttpMethod.Get, "/api/v1/installation/settings");
        await admin.JsonAsync(HttpMethod.Patch, "/api/v1/installation/settings",
            new { items = new[] { new { key, value = (object)21, version = Item(list, key).GetProperty("version").GetInt32() } } });

        // As if the server stopped after the tenant commit (the audit entry, carrying the new version) and before the control-plane row changed.
        var controlPlane = server.Factory.Services.GetRequiredService<ControlPlane>();
        await using (var control = await controlPlane.OpenAsync(CancellationToken.None))
        {
            await TestUsers.Exec(control, "update installation_settings set version = version - 1 where key = $1", key);
        }

        const string failures = "select count(*) from core.audit_log where action = 'core.installation_setting.update_failed' and details -> 'keys' ? $1";
        var before = await TestUsers.Scalar<long>(server, server.TenantA, failures, key);
        var reconciler = server.Factory.Services.GetRequiredService<InstallationSettingsReconciler>();

        await reconciler.RunAsync(CancellationToken.None);
        Assert.Equal(before + 1, await TestUsers.Scalar<long>(server, server.TenantA, failures, key));

        // Run again (the next start-up): the same gap is not recorded twice.
        await reconciler.RunAsync(CancellationToken.None);
        Assert.Equal(before + 1, await TestUsers.Scalar<long>(server, server.TenantA, failures, key));
    }

    [Fact]
    public async Task A_product_admin_can_read_but_not_change_them()
    {
        var productAdmin = await SignedInAsync(role: "product_admin");

        Assert.Equal(HttpStatusCode.OK, (await productAdmin.GetAsync("/api/v1/installation/settings")).StatusCode);
        var change = await productAdmin.SendAsync(HttpMethod.Patch, "/api/v1/installation/settings",
            new { items = new[] { new { key = "installation.logging.retention_days", value = (object)10, version = 0 } } });
        Assert.Equal("forbidden.permission", await AuthClient.CodeOf(change));
    }
}

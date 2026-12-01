using System.Net;
using Lepide.Core.Settings;
using Lepide.Tests.Integration.Access;
using Lepide.Tests.Integration.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Tests.Integration.Settings;

/// <summary>core.md §9.8, §9.11: changing the Application URL on an installation with one tenant, and the start-up reconciler.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class ApplicationUrlTests(SingleTenantServerFixture server) : IClassFixture<SingleTenantServerFixture>
{
    private static int _address = 60;

    private async Task<AuthClient> SignedInAsync()
    {
        var email = $"u{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        await TestUsers.AddLocalUserAsync(server, server.TenantA, email, MembersTests.Password);
        var client = new AuthClient(server, ServerFixture.HostA, $"203.0.113.{Interlocked.Increment(ref _address)}");
        await client.SignInAsync(email, MembersTests.Password);
        return client;
    }

    private async Task<(string Host, bool Primary)[]> HostsAsync()
    {
        await using var db = await server.Installation.OpenControlAsOwnerAsync();
        await using var command = new Npgsql.NpgsqlCommand("select host, is_primary from tenant_hosts where tenant_id = $1 order by host", db);
        command.Parameters.AddWithValue(server.TenantA.Id);
        await using var reader = await command.ExecuteReaderAsync();
        var rows = new List<(string, bool)>();
        while (await reader.ReadAsync())
        {
            rows.Add((reader.GetString(0), reader.GetBoolean(1)));
        }

        return [.. rows];
    }

    [Fact]
    public async Task The_new_address_is_added_and_made_primary_and_the_old_one_keeps_working()
    {
        var admin = await SignedInAsync();
        var current = await admin.JsonAsync(HttpMethod.Get, "/api/v1/settings/core.application_url");

        var saved = await admin.JsonAsync(HttpMethod.Put, "/api/v1/settings/core.application_url",
            new { value = "HTTPS://Console.Lab.Lepide.Test:8443/", version = current.GetProperty("version").GetInt32() });

        Assert.Equal("https://console.lab.lepide.test:8443", saved.GetProperty("value").GetString());
        var hosts = await HostsAsync();
        Assert.Contains(("console.lab.lepide.test", true), hosts);
        Assert.Contains((ServerFixture.HostA, false), hosts);
        Assert.Equal(HttpStatusCode.OK, (await admin.GetAsync("/api/v1/session")).StatusCode);
        var onNewHost = await server.ClientFor("console.lab.lepide.test").GetAsync(new Uri("/api/v1/session", UriKind.Relative));
        Assert.Equal(HttpStatusCode.Unauthorized, onNewHost.StatusCode); // the tenant resolves there; the cookie belongs to the old host

        var invalid = await admin.PutAsync("/api/v1/settings/core.application_url", new { value = "https://console.lab.lepide.test/path", version = saved.GetProperty("version").GetInt32() });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, invalid.StatusCode);
    }

    [Fact]
    public async Task TC_CORE_34_the_reconciler_makes_the_primary_host_follow_the_setting()
    {
        // As if the server stopped after the tenant commit (step 2) and before the primary moved (step 3).
        await TestUsers.ExecOn(server, server.TenantA, """
            insert into core.settings (key, value, version) values ('core.application_url', '"https://half.lab.lepide.test"', 1)
            on conflict (key) do update set value = excluded.value, version = core.settings.version + 1
            """);

        await server.Factory.Services.GetRequiredService<ApplicationUrlReconciler>().RunAsync(CancellationToken.None);

        var hosts = await HostsAsync();
        Assert.Contains(("half.lab.lepide.test", true), hosts);
        Assert.Single(hosts, h => h.Primary);
    }
}

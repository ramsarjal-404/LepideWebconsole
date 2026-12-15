using System.Net;
using System.Text.Json;
using Lepide.Tests.Integration.Infrastructure;

namespace Lepide.Tests.Integration.Collection;

/// <summary>
/// What the file server screens read beyond the data source endpoints (M4 phase 6): the File server tile on Add data source, a list of
/// several kinds for the user group pickers, the identity search behind them (core-collection.md §4.5), how a user group's members are
/// described (settings-add-data-source-file-server-users.md §3), and the collector settings of the General settings tab
/// (settings-add-data-source-file-server-general.md, TC-…-GENERAL-06 and 07).
/// </summary>
[Collection(DatabaseCollection.Name)]
public sealed class FileServerScreenApiTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private const string Password = "Long-Enough-Password-2026";
    private static int _address = 60;

    private async Task<AuthClient> SignedInAsync(string role = "platform_admin", params string[] onlyPermissions)
    {
        var email = $"s{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        var user = await TestUsers.AddLocalUserAsync(server, server.TenantA, email, Password, role);
        if (onlyPermissions.Length > 0)
        {
            await TestUsers.AssignRoleAsync(server, server.TenantA, user, await TestUsers.AddCustomRoleAsync(server, server.TenantA, $"Only {Guid.NewGuid():N}", onlyPermissions));
        }

        var client = new AuthClient(server, ServerFixture.HostA, $"192.0.2.{Interlocked.Increment(ref _address) % 250 + 1}");
        await client.SignInAsync(email, Password);
        return client;
    }

    private static IEnumerable<JsonElement> Items(JsonElement list) => list.GetProperty("items").EnumerateArray();

    /// <summary>A directory source with its domain row, and a file server source with its host; returns both IDs.</summary>
    private async Task<(Guid Domain, Guid Files, string Dns, string Host)> SourcesAsync()
    {
        var domain = await CollectionSetup.NewSourceAsync(server, server.TenantA, null);
        var dns = $"d{Guid.NewGuid():N}"[..9] + ".corp.example.com";
        await TestUsers.ExecOn(server, server.TenantA,
            "insert into core.directory_domains (data_source_id, dns_name, netbios_name, account_upn) values ($1, $2, null, 'svc@corp.example.com')", domain, dns);
        var files = await CollectionSetup.NewSourceAsync(server, server.TenantA, null, "windows_file_server");
        var host = $"fs{Guid.NewGuid():N}"[..8] + ".lab.lepide.test";
        await TestUsers.ExecOn(server, server.TenantA,
            """
            insert into core.file_servers (data_source_id, host, mode, agent_status, policy_id)
            select $1, $2, 'local', 'not_installed', id from core.file_audit_policies where built_in_key is not null limit 1
            """, files, host);
        return (domain, files, dns, host);
    }

    private Task<Guid> IdentityAsync(Guid source, string key, string kind, string name, string? displayName = null, bool deleted = false) =>
        TestUsers.Scalar<Guid>(server, server.TenantA,
            """
            insert into core.identities (id, data_source_id, source_key, kind, sid, name, display_name, first_seen_at, last_seen_at, deleted_at, attributes)
            values (gen_random_uuid(), $1, $2, $3, 'S-1-5-21-9-9-9-' || (random() * 1000000)::int, $4, $5, now(), now(), case when $6 then now() end,
                    case when $3 = 'user' and exists (select 1 from core.file_servers where data_source_id = $1) then '{"local": true}'::jsonb else '{}'::jsonb end)
            returning id
            """, source, key, kind, name, (object?)displayName ?? DBNull.Value, deleted);

    [Fact]
    public async Task The_summary_offers_the_file_server_tile_and_the_list_takes_several_kinds()
    {
        var admin = await SignedInAsync();
        var (domain, files, _, _) = await SourcesAsync();

        var summary = await admin.JsonAsync(HttpMethod.Get, "/api/v1/data-sources/summary");
        var fileServer = summary.GetProperty("kinds").EnumerateArray().Single(k => k.GetProperty("kind").GetString() == "windows_file_server");
        Assert.True(fileServer.GetProperty("available").GetBoolean());

        var both = Items(await admin.JsonAsync(HttpMethod.Get, "/api/v1/data-sources?filter[kind][in]=active_directory,windows_file_server")).ToList();
        Assert.Contains(both, s => s.GetProperty("id").GetGuid() == domain);
        Assert.Contains(both, s => s.GetProperty("id").GetGuid() == files);
        Assert.All(both, s => Assert.Contains(s.GetProperty("kind").GetString(), new[] { "active_directory", "windows_file_server" }));

        var refused = await admin.GetAsync("/api/v1/data-sources?filter[kind][in]=active_directory,printer");
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
    }

    [Fact]
    public async Task Identity_search_filters_by_source_kind_and_text_pages_and_needs_core_identities_view()
    {
        var admin = await SignedInAsync();
        var (domain, files, _, _) = await SourcesAsync();
        var ann = await IdentityAsync(domain, "ann", "user", "ann.lee", "Ann Lee");
        var team = await IdentityAsync(domain, "team", "group", "Finance-All", "Finance team");
        await IdentityAsync(domain, "pc", "computer", "PC01$");
        await IdentityAsync(domain, "gone", "user", "old.user", "Old User", deleted: true);
        var local = await IdentityAsync(files, "local", "user", "backup", "Backup operator");

        var found = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/identities?filter[dataSourceId]={domain}&filter[kind][in]=user,service_account,group&page=1&pageSize=50");
        Assert.Equal(new[] { team, ann }.Order(), Items(found).Select(i => i.GetProperty("id").GetGuid()).Order());
        Assert.Equal(2, found.GetProperty("total").GetInt32());
        var annItem = Items(found).Single(i => i.GetProperty("id").GetGuid() == ann);
        Assert.Equal("Ann Lee", annItem.GetProperty("displayName").GetString());
        Assert.Equal("user", annItem.GetProperty("kind").GetString());

        var byText = Items(await admin.JsonAsync(HttpMethod.Get, $"/api/v1/identities?filter[dataSourceId]={domain}&q=FINANCE")).ToList();
        Assert.Equal(team, Assert.Single(byText).GetProperty("id").GetGuid());

        var localUsers = Items(await admin.JsonAsync(HttpMethod.Get, $"/api/v1/identities?filter[dataSourceId]={files}&filter[kind][in]=user")).ToList();
        Assert.Equal(local, Assert.Single(localUsers).GetProperty("id").GetGuid());

        var paged = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/identities?filter[dataSourceId]={domain}&pageSize=1&page=2");
        Assert.Single(Items(paged));
        Assert.Equal(3, paged.GetProperty("total").GetInt32());

        Assert.Equal(HttpStatusCode.BadRequest, (await admin.GetAsync("/api/v1/identities?filter[kind][in]=printer")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await admin.GetAsync($"/api/v1/identities/{ann}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync($"/api/v1/identities/{Guid.NewGuid()}")).StatusCode);

        var analyst = await SignedInAsync("analyst");
        Assert.Equal(HttpStatusCode.OK, (await analyst.GetAsync($"/api/v1/identities?filter[dataSourceId]={domain}")).StatusCode);
        var none = await SignedInAsync("analyst", "core.data_sources.view");
        Assert.Equal(HttpStatusCode.Forbidden, (await none.GetAsync($"/api/v1/identities?filter[dataSourceId]={domain}")).StatusCode);
    }

    [Fact]
    public async Task A_user_group_describes_each_member_by_account_origin_type_and_whether_it_was_deleted()
    {
        var admin = await SignedInAsync();
        var (domain, files, dns, host) = await SourcesAsync();
        var ann = await IdentityAsync(domain, "ann", "user", "ann.lee", "Ann Lee");
        var team = await IdentityAsync(domain, "team", "group", "Finance-All", "Finance team");
        var local = await IdentityAsync(files, "local", "user", "backup", "Backup operator");
        var gone = await IdentityAsync(domain, "gone", "user", "old.user", "Old User");

        var id = (await admin.JsonAsync(HttpMethod.Post, "/api/v1/file-audit-user-groups",
            new { name = $"Members {Guid.NewGuid():N}", memberIdentityIds = new[] { ann, team, local, gone } }, HttpStatusCode.Created)).GetProperty("id").GetGuid();
        await TestUsers.ExecOn(server, server.TenantA, "update core.identities set deleted_at = now() where id = $1", gone);

        var members = (await admin.JsonAsync(HttpMethod.Get, $"/api/v1/file-audit-user-groups/{id}")).GetProperty("members").EnumerateArray()
            .ToDictionary(m => m.GetProperty("identityId").GetGuid());
        var shortDomain = dns.Split('.')[0].ToUpperInvariant();
        var shortHost = host.Split('.')[0].ToUpperInvariant();

        Assert.Equal("domain_user", members[ann].GetProperty("userType").GetString());
        Assert.Equal($@"{shortDomain}\ann.lee", members[ann].GetProperty("account").GetString());
        Assert.Equal(dns, members[ann].GetProperty("origin").GetString());
        Assert.False(members[ann].GetProperty("deleted").GetBoolean());

        Assert.Equal("domain_group", members[team].GetProperty("userType").GetString());
        Assert.Equal($@"{shortDomain}\Finance-All", members[team].GetProperty("account").GetString());

        Assert.Equal("local_user", members[local].GetProperty("userType").GetString());
        Assert.Equal($@"{shortHost}\backup", members[local].GetProperty("account").GetString());
        Assert.Equal(host, members[local].GetProperty("origin").GetString());

        Assert.True(members[gone].GetProperty("deleted").GetBoolean());
    }

    [Fact]
    public async Task TC_GENERAL_06_07_collector_settings_are_checked_saved_with_a_version_and_reach_the_collector_configuration()
    {
        var (collector, _) = await CollectionSetup.EnrolledWithSourceAsync(server);
        using var _ = collector;
        var admin = await SignedInAsync();
        const string path = "/api/v1/settings/core.collectors.settings";

        var current = await admin.JsonAsync(HttpMethod.Get, path);
        var version = current.GetProperty("version").GetInt32();
        var before = await collector.SendAsync(HttpMethod.Get, "/config");
        var etag = before.Headers.ETag?.Tag;

        var bad = await admin.PutAsync(path, new { value = new { bufferLimitGb = 0, autoUpdate = false }, version });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, bad.StatusCode);
        Assert.Equal(HttpStatusCode.UnprocessableEntity,
            (await admin.PutAsync(path, new { value = new { bufferLimitGb = 2.5, autoUpdate = false }, version })).StatusCode);

        var saved = await admin.JsonAsync(HttpMethod.Put, path, new { value = new { bufferLimitGb = 20, autoUpdate = true }, version });
        Assert.Equal(20, saved.GetProperty("value").GetProperty("bufferLimitGb").GetInt32());

        var stale = await admin.PutAsync(path, new { value = new { bufferLimitGb = 30, autoUpdate = true }, version });
        Assert.Equal("conflict.version", await AuthClient.CodeOf(stale));

        var productAdmin = await SignedInAsync("product_admin");
        Assert.Equal(HttpStatusCode.OK, (await productAdmin.GetAsync(path)).StatusCode);
        var refused = await productAdmin.PutAsync(path, new { value = new { bufferLimitGb = 40, autoUpdate = true }, version = saved.GetProperty("version").GetInt32() });
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);

        var after = await collector.SendAsync(HttpMethod.Get, "/config");
        Assert.NotEqual(etag, after.Headers.ETag?.Tag);
        var config = JsonDocument.Parse(await after.Content.ReadAsStringAsync()).RootElement;
        Assert.Equal(20L * 1024 * 1024 * 1024, config.GetProperty("bufferLimitBytes").GetInt64());
        Assert.True(config.GetProperty("autoUpdate").GetBoolean());

        // Put it back for the other tests of this tenant.
        await admin.JsonAsync(HttpMethod.Put, path, new { value = new { bufferLimitGb = 10, autoUpdate = false }, version = saved.GetProperty("version").GetInt32() });
    }
}

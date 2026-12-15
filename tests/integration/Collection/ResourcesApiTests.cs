using System.Net;
using System.Text.Json;
using Lepide.Tests.Integration.Infrastructure;

namespace Lepide.Tests.Integration.Collection;

/// <summary>
/// <c>GET /resources</c> and <c>GET /resources/{id}</c> (core-collection.md §4.5) over the worked-example lab: the share and four folders of
/// <c>\\fs01.lab.lepide.test\Finance</c>. GT-03's comparison finds the lab's folders by path through this list.
/// </summary>
public sealed class ResourcesApiTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private const string Password = "Long-Enough-Password-2026";
    private static int _address = 140;

    private async Task<AuthClient> SignedInAsync(string role = "platform_admin", params string[] onlyPermissions)
    {
        var email = $"r{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        var user = await TestUsers.AddLocalUserAsync(server, server.TenantA, email, Password, role);
        if (onlyPermissions.Length > 0)
        {
            await TestUsers.AssignRoleAsync(server, server.TenantA, user, await TestUsers.AddCustomRoleAsync(server, server.TenantA, $"Only {Guid.NewGuid():N}", onlyPermissions));
        }

        var client = new AuthClient(server, ServerFixture.HostA, $"192.0.2.{Interlocked.Increment(ref _address) % 250 + 1}");
        await client.SignInAsync(email, Password);
        return client;
    }

    private static List<JsonElement> Items(JsonElement list) => [.. list.GetProperty("items").EnumerateArray()];

    private static string Names(JsonElement list) => string.Join(',', Items(list).Select(i => i.GetProperty("name").GetString()));

    private Task<Guid> ResourceAsync(GraphLab lab, string key) => TestUsers.Scalar<Guid>(server, server.TenantA,
        "select id from core.resources where data_source_id = $1 and source_key = $2", lab.Files, key);

    [Fact]
    public async Task Resources_are_found_by_source_kind_parent_root_and_path_and_need_core_resources_view()
    {
        var lab = await GraphLab.BuildAsync(server);
        using var _ = lab.Collector;
        var client = await SignedInAsync("analyst");
        var scope = $"filter[dataSourceId]={lab.Files}";

        // Sorted by path by default: the share and the root folder share a path; the id breaks the tie.
        var all = await client.JsonAsync(HttpMethod.Get, $"/api/v1/resources?{scope}");
        Assert.Equal(5, all.GetProperty("total").GetInt64());
        Assert.Equal(["Finance", "Finance", "Notices", "Payroll", "Public"], Items(all).Select(i => i.GetProperty("name").GetString()).Order());

        Assert.Equal("Finance,Notices,Payroll,Public", Names(await client.JsonAsync(HttpMethod.Get, $"/api/v1/resources?{scope}&filter[kind][in]=folder&sort=name")));
        Assert.Equal("Finance", Names(await client.JsonAsync(HttpMethod.Get, $"/api/v1/resources?{scope}&filter[kind][in]=share")));

        var finance = await ResourceAsync(lab, "v:1");
        Assert.Equal("Notices,Payroll,Public", Names(await client.JsonAsync(HttpMethod.Get, $"/api/v1/resources?{scope}&filter[parentId]={finance}&sort=name")));
        Assert.Equal(5, Items(await client.JsonAsync(HttpMethod.Get, $"/api/v1/resources?{scope}&filter[permissionRoot]=true")).Count);

        // q searches name and path without regard to case; a backslash in the text is matched literally.
        var payroll = Items(await client.JsonAsync(HttpMethod.Get, $"/api/v1/resources?{scope}&q={Uri.EscapeDataString(@"finance\PAYROLL")}"));
        var row = Assert.Single(payroll);
        Assert.Equal(@"\\fs01.lab.lepide.test\Finance\Payroll", row.GetProperty("path").GetString());
        Assert.Equal("folder", row.GetProperty("kind").GetString());
        Assert.Equal(finance, row.GetProperty("parentId").GetGuid());
        Assert.True(row.GetProperty("permissionRoot").GetBoolean());
        Assert.Equal(lab.Files, row.GetProperty("dataSourceId").GetGuid());

        var one = await client.JsonAsync(HttpMethod.Get, $"/api/v1/resources/{row.GetProperty("id").GetGuid()}");
        Assert.Equal("Payroll", one.GetProperty("name").GetString());
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync($"/api/v1/resources/{Guid.NewGuid()}")).StatusCode);

        Assert.Single(Items(await client.JsonAsync(HttpMethod.Get, $"/api/v1/resources?{scope}&pageSize=1&page=2")));
        Assert.Equal(HttpStatusCode.BadRequest, (await client.GetAsync("/api/v1/resources?filter[kind][in]=printer")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.GetAsync("/api/v1/resources?sort=size")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await client.GetAsync("/api/v1/resources?filter[permissionRoot]=maybe")).StatusCode);

        var none = await SignedInAsync("analyst", "core.data_sources.view");
        Assert.Equal(HttpStatusCode.Forbidden, (await none.GetAsync($"/api/v1/resources?{scope}")).StatusCode);
    }
}

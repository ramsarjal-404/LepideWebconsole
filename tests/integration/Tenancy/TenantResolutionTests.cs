using System.Net;
using System.Text.Json;
using Lepide.Tests.Integration.Infrastructure;

namespace Lepide.Tests.Integration.Tenancy;

/// <summary>core.md §9.2: the tenant comes from the host name on every request.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class TenantResolutionTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private static async Task<string?> Code(HttpResponseMessage response)
    {
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return body.RootElement.TryGetProperty("code", out var code) ? code.GetString() : null;
    }

    [Fact]
    public async Task TC_CORE_42_a_host_with_no_row_is_404_not_found_tenant()
    {
        var response = await server.ClientFor("unknown.lab.lepide.test").GetAsync(new Uri("/api/v1/session", UriKind.Relative));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("not_found.tenant", await Code(response));
    }

    [Theory]
    [InlineData(ServerFixture.HostA)]
    [InlineData(ServerFixture.HostB)]
    [InlineData("A.LAB.LEPIDE.TEST")]
    public async Task A_known_host_resolves_and_an_unknown_api_route_is_then_404_route(string host)
    {
        var response = await server.ClientFor(host).GetAsync(new Uri("/api/v1/does-not-exist", UriKind.Relative));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("not_found.route", await Code(response));
    }

    // Moved from the M0 UnknownRouteTests: an unknown API address is a 404 problem, never the web page.
    [Theory]
    [InlineData("/api/v1/does-not-exist")]
    [InlineData("/api/v2/health")]
    [InlineData("/api")]
    public async Task Unknown_api_address_is_404_problem_json(string path)
    {
        var response = await server.ClientFor(ServerFixture.HostA).GetAsync(new Uri(path, UriKind.Relative));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("not_found.route", await Code(response));
    }

    [Theory]
    [InlineData("/api/v1/health")]
    [InlineData("/api/v1/installation/maintenance")]
    public async Task Health_and_maintenance_answer_on_any_host_without_a_tenant(string path)
    {
        var response = await server.ClientFor("unknown.lab.lepide.test").GetAsync(new Uri(path, UriKind.Relative));

        Assert.NotEqual("not_found.tenant", response.StatusCode == HttpStatusCode.NotFound ? await Code(response) : null);
    }

    [Fact]
    public async Task Health_reports_status_instance_and_version()
    {
        var response = await server.ClientFor(ServerFixture.HostA).GetAsync(new Uri("/api/v1/health", UriKind.Relative));

        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal("ok", body.RootElement.GetProperty("status").GetString());
        Assert.True(Guid.TryParse(body.RootElement.GetProperty("instanceId").GetString(), out _));
        Assert.False(string.IsNullOrEmpty(body.RootElement.GetProperty("version").GetString()));
    }
}

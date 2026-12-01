using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;

namespace Lepide.Tests.Integration;

/// <summary>API §1.4: an unknown API address is a 404 problem, never the web page.</summary>
public sealed class UnknownRouteTests(WebApplicationFactory<Program> factory) : IClassFixture<WebApplicationFactory<Program>>
{
    [Theory]
    [InlineData("/api/v1/does-not-exist")]
    [InlineData("/api/v2/health")]
    [InlineData("/api")]
    public async Task Unknown_api_address_is_404_problem_json(string path)
    {
        var response = await factory.CreateClient().GetAsync(new Uri(path, UriKind.Relative));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal("not_found.route", body.RootElement.GetProperty("code").GetString());
    }
}

using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;

namespace Lepide.Tests.Integration.Hosting;

/// <summary>M0-R13: the API description is served while building and testing the product, never by an installed (Production) server.</summary>
public sealed class ApiDescriptionTests
{
    private static async Task<string> FetchAsync(string environment)
    {
        await using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b => b.UseEnvironment(environment).UseSetting("Jobs:Run", "false"));
        using var response = await factory.CreateClient().GetAsync(new Uri("/openapi/v1.json", UriKind.Relative));
        return $"{(int)response.StatusCode} {await response.Content.ReadAsStringAsync()}";
    }

    [Fact]
    public async Task An_installed_server_does_not_publish_the_api_description()
    {
        var production = await FetchAsync("Production");
        Assert.DoesNotContain("\"openapi\"", production, StringComparison.Ordinal);
        Assert.StartsWith("200 ", await FetchAsync("Development"), StringComparison.Ordinal);
        Assert.Contains("\"openapi\"", await FetchAsync("Development"), StringComparison.Ordinal);
    }
}

using Lepide.Infrastructure.Api;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Tests.Architecture;

/// <summary>Stack §7: every endpoint declares exactly one kind of access.</summary>
public sealed class EndpointAccessRuleTests(WebApplicationFactory<Program> factory) : IClassFixture<WebApplicationFactory<Program>>
{
    [Fact]
    public void Every_endpoint_declares_exactly_one_kind_of_access()
    {
        using var scope = factory.Services.CreateScope();
        var endpoints = scope.ServiceProvider.GetServices<EndpointDataSource>()
            .SelectMany(s => s.Endpoints)
            .OfType<RouteEndpoint>()
            .ToList();

        Assert.NotEmpty(endpoints);
        var offenders = endpoints
            .Where(e => e.Metadata.GetOrderedMetadata<EndpointAccess>().Count != 1)
            .Select(e => e.RoutePattern.RawText)
            .ToList();
        Assert.True(offenders.Count == 0, "Endpoints without exactly one access declaration: " + string.Join(", ", offenders));
    }
}

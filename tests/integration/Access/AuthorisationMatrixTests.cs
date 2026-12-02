using System.Net;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Modules;
using Lepide.Infrastructure.Security;
using Lepide.Tests.Integration.Infrastructure;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Tests.Integration.Access;

/// <summary>
/// TC-CORE-02: each built-in role against every endpoint the server maps under /api/v1 (read from the running server, so a new endpoint is
/// covered without editing this test), allowed and refused exactly as the permission table says; every endpoint declares one kind of
/// access; and an API key is refused every interactive-only endpoint.
/// </summary>
[Collection(DatabaseCollection.Name)]
public sealed class AuthorisationMatrixTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private static int _address = 200;

    private sealed record Route(string Method, string Template, EndpointAccess? Access, bool InteractiveOnly)
    {
        public override string ToString() => $"{Method} {Template}";
    }

    private IReadOnlyList<Route> ApiRoutes()
    {
        var sources = server.Factory.Services.GetRequiredService<IEnumerable<EndpointDataSource>>();
        return sources.SelectMany(s => s.Endpoints).OfType<RouteEndpoint>()
            .Where(e => e.RoutePattern.RawText?.TrimStart('/').StartsWith("api/v1/", StringComparison.Ordinal) == true)
            .SelectMany(e => (e.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods ?? ["GET"]).Select(m =>
                new Route(m, "/" + e.RoutePattern.RawText!.TrimStart('/'), e.DeclaredAccess(), e.Metadata.GetMetadata<InteractiveOnlyAttribute>() is not null)))
            .Where(r => !r.Template.Contains("{**", StringComparison.Ordinal))
            .ToList();
    }

    // A value each placeholder's constraint accepts, so the route always matches: a number for :long and :int, otherwise an ID.
    private static string PathOf(Route route) =>
        System.Text.RegularExpressions.Regex.Replace(route.Template, "\\{[^}]+\\}",
            m => m.Value.EndsWith(":long}", StringComparison.Ordinal) || m.Value.EndsWith(":int}", StringComparison.Ordinal) ? "1" : Guid.NewGuid().ToString());

    private HashSet<string> PermissionsOf(string builtInRole) =>
        server.Factory.Services.GetServices<IModule>().SelectMany(m => m.Permissions)
            .Where(p => p.BuiltInRoles.Contains(builtInRole)).Select(p => p.Key).ToHashSet(StringComparer.Ordinal);

    [Fact]
    public void Every_api_endpoint_declares_exactly_one_kind_of_access()
    {
        var routes = ApiRoutes();
        Assert.NotEmpty(routes);
        Assert.All(routes, r => Assert.True(r.Access is not null, $"{r} declares no single kind of access"));
    }

    [Fact]
    public void An_endpoint_whose_permissions_an_api_key_can_never_hold_is_interactive_only()
    {
        var forbidden = server.Factory.Services.GetServices<IModule>().SelectMany(m => m.Permissions).Where(p => p.ApiKeyForbidden)
            .Select(p => p.Key).ToHashSet(StringComparer.Ordinal);
        var routes = ApiRoutes().Where(r => r.Access is { Kind: AccessKind.Permission } a && a.Permissions.All(forbidden.Contains)).ToList();
        Assert.NotEmpty(routes);
        Assert.All(routes, r => Assert.True(r.InteractiveOnly, $"{r} needs a permission no key can hold but is not marked interactive only"));
    }

    [Fact]
    public async Task TC_CORE_02_each_built_in_role_is_allowed_and_refused_as_the_permission_table_says()
    {
        var routes = ApiRoutes().Where(r => r.Access is { Kind: AccessKind.Permission }).ToList();
        var failures = new List<string>();

        foreach (var role in new[] { BuiltInRoles.PlatformAdmin, BuiltInRoles.ProductAdmin, BuiltInRoles.Analyst, BuiltInRoles.Auditor })
        {
            var held = PermissionsOf(role);
            var email = $"m{role[..3]}{Guid.NewGuid():N}"[..20] + "@corp.example.com";
            await TestUsers.AddLocalUserAsync(server, server.TenantA, email, MembersTests.Password, role);
            var client = new AuthClient(server, ServerFixture.HostA, $"198.51.100.{Interlocked.Increment(ref _address)}");
            await client.SignInAsync(email, MembersTests.Password);

            foreach (var route in routes)
            {
                var allowed = route.Access!.Permissions.Any(held.Contains);
                var response = await client.SendAsync(new HttpMethod(route.Method), PathOf(route), new { });
                var code = response.StatusCode == HttpStatusCode.Forbidden ? await AuthClient.CodeOf(response) : null;
                var refused = code == "forbidden.permission";
                if (allowed == refused)
                {
                    failures.Add($"{role} {route}: expected {(allowed ? "allowed" : "403 forbidden.permission")}, got {(int)response.StatusCode} {code}");
                }

                if (response.StatusCode == HttpStatusCode.InternalServerError)
                {
                    failures.Add($"{role} {route}: 500 {await response.Content.ReadAsStringAsync()}");
                }
            }
        }

        Assert.True(failures.Count == 0, string.Join(Environment.NewLine, failures) + Environment.NewLine + server.Logs.Errors());
    }

    [Fact]
    public async Task Without_a_session_every_endpoint_but_the_anonymous_ones_answers_401()
    {
        var client = new AuthClient(server, ServerFixture.HostA, $"198.51.100.{Interlocked.Increment(ref _address)}");
        var failures = new List<string>();
        foreach (var route in ApiRoutes().Where(r => r.Access is not { Kind: AccessKind.Anonymous }))
        {
            var response = await client.SendAsync(new HttpMethod(route.Method), PathOf(route), new { });
            if (response.StatusCode != HttpStatusCode.Unauthorized)
            {
                failures.Add($"{route}: {(int)response.StatusCode}");
            }
        }

        Assert.True(failures.Count == 0, string.Join(Environment.NewLine, failures));
    }

    [Fact]
    public async Task An_api_key_is_refused_every_interactive_only_endpoint()
    {
        var adminId = await TestUsers.AddLocalUserAsync(server, server.TenantA, $"k{Guid.NewGuid():N}"[..20] + "@corp.example.com", MembersTests.Password);
        var client = new AuthClient(server, ServerFixture.HostA, $"198.51.100.{Interlocked.Increment(ref _address)}")
        {
            ApiKey = await TestUsers.AddApiKeyAsync(server, server.TenantA, await TestUsers.BuiltInRoleIdAsync(server, server.TenantA, BuiltInRoles.PlatformAdmin), adminId),
        };
        var failures = new List<string>();
        foreach (var route in ApiRoutes().Where(r => r.InteractiveOnly))
        {
            var response = await client.SendAsync(new HttpMethod(route.Method), PathOf(route), new { });
            var code = await AuthClient.CodeOf(response);
            if (code != "forbidden.interactive_only")
            {
                failures.Add($"{route}: {(int)response.StatusCode} {code}");
            }
        }

        Assert.True(failures.Count == 0, string.Join(Environment.NewLine, failures));
    }
}

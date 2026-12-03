using System.Net;
using System.Net.Http.Json;
using System.Text.RegularExpressions;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Modules;
using Lepide.Infrastructure.Security;
using Lepide.Tests.Integration.Access;
using Lepide.Tests.Integration.Infrastructure;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Tests.Integration.Tenancy;

/// <summary>
/// GT-10 checks 1 and 2 (core.md §9.13): tenant A's session cookie and API key are refused on tenant B's host on every endpoint, and
/// nothing of tenant B (its marker values, in bodies, headers or log lines) reaches A's Platform administrator, even when A asks with B's
/// IDs, which answer exactly as an ID that exists nowhere.
/// </summary>
[Collection(DatabaseCollection.Name)]
public sealed class IsolationTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private static int _address = 120;

    private sealed record Route(string Method, string Template, EndpointAccess? Access);

    private IReadOnlyList<Route> ApiRoutes() =>
        server.Factory.Services.GetRequiredService<IEnumerable<EndpointDataSource>>()
            .SelectMany(s => s.Endpoints).OfType<RouteEndpoint>()
            .Where(e => e.RoutePattern.RawText?.TrimStart('/').StartsWith("api/v1/", StringComparison.Ordinal) == true)
            .SelectMany(e => (e.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods ?? ["GET"])
                .Select(m => new Route(m, "/" + e.RoutePattern.RawText!.TrimStart('/'), e.DeclaredAccess())))
            .Where(r => !r.Template.Contains("{**", StringComparison.Ordinal))
            .ToList();

    private static string PathOf(Route route, string id) =>
        Regex.Replace(route.Template, "\\{[^}]+\\}",
            m => m.Value.EndsWith(":long}", StringComparison.Ordinal) || m.Value.EndsWith(":int}", StringComparison.Ordinal) ? "1" : id);

    private string NextAddress() => $"203.0.113.{Interlocked.Increment(ref _address)}";

    private async Task<(AuthClient Client, Guid UserId)> AdminOnAsync(string host)
    {
        var tenant = host == ServerFixture.HostA ? server.TenantA : server.TenantB;
        var email = $"g{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        var id = await TestUsers.AddLocalUserAsync(server, tenant, email, MembersTests.Password);
        var client = new AuthClient(server, host, NextAddress());
        await client.SignInAsync(email, MembersTests.Password);
        return (client, id);
    }

    /// <summary>A client on <paramref name="host"/> that sends exactly the headers given, with no cookie store of its own.</summary>
    private HttpClient RawClient(string host) =>
        server.Factory.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://" + host), HandleCookies = false, AllowAutoRedirect = false });

    private HttpRequestMessage Raw(Route route, string host, string? cookie, string? csrf, string? apiKey)
    {
        var request = new HttpRequestMessage(new HttpMethod(route.Method), PathOf(route, Guid.NewGuid().ToString()));
        request.Headers.Add("X-Test-Remote-Address", NextAddress());
        request.Headers.Add("Origin", "https://" + host);
        if (cookie is not null)
        {
            request.Headers.Add("Cookie", $"{AuthCookies.Session}={cookie}");
        }

        if (csrf is not null)
        {
            request.Headers.Add(AuthCookies.CsrfHeader, csrf);
        }

        if (apiKey is not null)
        {
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", apiKey);
        }

        if (route.Method != "GET")
        {
            request.Content = JsonContent.Create(new { });
        }

        return request;
    }

    [Fact]
    public async Task GT_10_A_session_cookie_from_tenant_A_is_refused_on_tenant_B_host_on_every_endpoint()
    {
        var (a, _) = await AdminOnAsync(ServerFixture.HostA);
        Assert.NotNull(a.SessionCookie);
        using var onB = RawClient(ServerFixture.HostB);
        var failures = new List<string>();

        foreach (var route in ApiRoutes().Where(r => r.Access is not { Kind: AccessKind.Anonymous }))
        {
            var response = await onB.SendAsync(Raw(route, ServerFixture.HostB, a.SessionCookie, a.CsrfToken, null));
            if (response.StatusCode != HttpStatusCode.Unauthorized)
            {
                failures.Add($"{route.Method} {route.Template}: {(int)response.StatusCode}");
            }
        }

        Assert.True(failures.Count == 0, string.Join(Environment.NewLine, failures));

        // The same cookie still works on its own host: the refusal above is about the host, not a broken cookie.
        Assert.Equal(HttpStatusCode.OK, (await a.GetAsync("/api/v1/session")).StatusCode);
    }

    [Fact]
    public async Task GT_10_An_api_key_from_tenant_A_is_refused_on_tenant_B_host_on_every_endpoint()
    {
        var (_, adminId) = await AdminOnAsync(ServerFixture.HostA);
        var key = await TestUsers.AddApiKeyAsync(server, server.TenantA,
            await TestUsers.BuiltInRoleIdAsync(server, server.TenantA, BuiltInRoles.PlatformAdmin), adminId);
        using var onB = RawClient(ServerFixture.HostB);
        var failures = new List<string>();

        foreach (var route in ApiRoutes().Where(r => r.Access is not { Kind: AccessKind.Anonymous }))
        {
            var response = await onB.SendAsync(Raw(route, ServerFixture.HostB, null, null, key));
            if (response.StatusCode != HttpStatusCode.Unauthorized)
            {
                failures.Add($"{route.Method} {route.Template}: {(int)response.StatusCode}");
            }
        }

        Assert.True(failures.Count == 0, string.Join(Environment.NewLine, failures));
    }

    [Fact]
    public async Task GT_10_Nothing_of_tenant_B_reaches_tenant_A_and_B_IDs_answer_as_IDs_that_exist_nowhere()
    {
        // Tenant B's markers: a user, a custom role and an API key whose names carry a value that must never appear on A's side.
        var marker = "zqmarker" + Guid.NewGuid().ToString("N")[..12];
        var bUser = await TestUsers.AddLocalUserAsync(server, server.TenantB, $"{marker}@corp.example.com", MembersTests.Password, displayName: $"B {marker}");
        var bRole = await TestUsers.AddCustomRoleAsync(server, server.TenantB, $"Role {marker}", "core.settings.view");
        var bKey = await TestUsers.AddApiKeyAsync(server, server.TenantB, bRole, bUser, $"Key {marker}");
        var bKeyId = await TestUsers.Scalar<Guid>(server, server.TenantB, "select id from core.api_keys where name = $1", $"Key {marker}");
        var bAssignment = await TestUsers.Scalar<Guid>(server, server.TenantB, "select id from core.role_assignments where principal_id = $1", bUser);
        var bIds = new[] { bUser, bRole, bKeyId, bAssignment }.Select(g => g.ToString()).ToList();
        Assert.NotEmpty(bKey);

        var (a, _) = await AdminOnAsync(ServerFixture.HostA);
        var logsBefore = server.Logs.Lines.Count;
        var leaks = new List<string>();
        var differences = new List<string>();

        foreach (var route in ApiRoutes().Where(r => r.Access is not { Kind: AccessKind.Anonymous } && !IsSignOut(r)))
        {
            var withId = route.Template.Contains('{', StringComparison.Ordinal);
            foreach (var id in withId ? bIds : [Guid.NewGuid().ToString()])
            {
                var response = await a.SendAsync(new HttpMethod(route.Method), PathOf(route, id), new { });
                var text = await response.Content.ReadAsStringAsync() + string.Join("\n", response.Headers.Concat(response.Content.Headers).Select(h => $"{h.Key}: {string.Join(",", h.Value)}"));
                if (text.Contains(marker, StringComparison.OrdinalIgnoreCase) || bIds.Any(b => text.Contains(b, StringComparison.OrdinalIgnoreCase) && !route.Template.Contains('{', StringComparison.Ordinal)))
                {
                    leaks.Add($"{route.Method} {route.Template} with {id}");
                }

                if (withId && route.Method != "GET")
                {
                    // The same request with an ID that exists nowhere must get the same answer.
                    var nowhere = await a.SendAsync(new HttpMethod(route.Method), PathOf(route, Guid.NewGuid().ToString()), new { });
                    var (s1, c1) = ((int)response.StatusCode, await AuthClient.CodeOf(response));
                    var (s2, c2) = ((int)nowhere.StatusCode, await AuthClient.CodeOf(nowhere));
                    if (s1 != s2 || c1 != c2)
                    {
                        differences.Add($"{route.Method} {route.Template}: B's ID {s1} {c1}, unknown ID {s2} {c2}");
                    }
                }
                else if (withId)
                {
                    var nowhere = await a.SendAsync(HttpMethod.Get, PathOf(route, Guid.NewGuid().ToString()));
                    if (response.StatusCode != nowhere.StatusCode || await AuthClient.CodeOf(response) != await AuthClient.CodeOf(nowhere))
                    {
                        differences.Add($"GET {route.Template}: B's ID {(int)response.StatusCode}, unknown ID {(int)nowhere.StatusCode}");
                    }
                }
            }
        }

        var logLeaks = server.Logs.Lines.Skip(logsBefore).Where(l => l.Contains(marker, StringComparison.OrdinalIgnoreCase)).ToList();

        Assert.True(leaks.Count == 0, "B's markers reached A: " + string.Join(Environment.NewLine, leaks));
        Assert.True(differences.Count == 0, string.Join(Environment.NewLine, differences));
        Assert.True(logLeaks.Count == 0, "B's markers in log lines of A's requests: " + string.Join(Environment.NewLine, logLeaks));

        // B's objects are untouched by everything A sent with their IDs.
        Assert.Equal(1L, await TestUsers.Scalar<long>(server, server.TenantB, "select count(*) from core.users where id = $1 and status = 'active'", bUser));
        Assert.Equal(1L, await TestUsers.Scalar<long>(server, server.TenantB, "select count(*) from core.roles where id = $1", bRole));
        Assert.Equal(1L, await TestUsers.Scalar<long>(server, server.TenantB, "select count(*) from core.api_keys where id = $1 and revoked_at is null", bKeyId));
    }

    // A's own sign-in steps (a wrong code counts towards A's own lock-out, signing out ends the walk) and the Testing hooks (they move the
    // shared clock and A's entitlements) hold nothing of any tenant's data; they are covered by the host checks above.
    private static bool IsSignOut(Route r) =>
        r.Template.StartsWith("/api/v1/auth/", StringComparison.Ordinal) || r.Template.StartsWith("/api/v1/testing/", StringComparison.Ordinal);
}

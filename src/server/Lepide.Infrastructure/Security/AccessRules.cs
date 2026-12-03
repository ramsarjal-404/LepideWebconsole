using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Tenancy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Infrastructure.Security;

/// <summary>Authenticates a request inside its tenant (session cookie, pre-auth cookie or API key). Implemented by Core.</summary>
public interface IRequestAuthenticator
{
    /// <summary>Fills <paramref name="caller"/>. Returns a result to answer the request at once (for example 401), or null to continue.</summary>
    Task<IResult?> AuthenticateAsync(HttpContext context, Caller caller, CancellationToken ct);

    /// <summary>The anti-forgery token for a session token (core.md §9.11).</summary>
    ValueTask<string> CsrfTokenAsync(string sessionToken, CancellationToken ct);
}

/// <summary>Marks an endpoint that an API key may never call (core.md §5): <c>403 forbidden.interactive_only</c>.</summary>
public sealed class InteractiveOnlyAttribute : Attribute;

/// <summary>Marks a changing endpoint that still works while the licence is expired and the console is read-only (core.md §9.5).</summary>
public sealed class AllowedWhenReadOnlyAttribute : Attribute;

/// <summary>Marks the endpoints of a product module: refused with 403 forbidden.licence when the module is not licensed (core.md §9.5).</summary>
public sealed class ModuleEndpointAttribute(string module) : Attribute
{
    public string Module { get; } = module;
}

/// <summary>Marks a successful mutating endpoint that is exempt from the audit-entry rule, with the reason (core.md §9.11).</summary>
public sealed class NoAuditEntryAttribute(string reason) : Attribute
{
    public string Reason { get; } = reason;
}

public static class AccessRuleExtensions
{
    public static TBuilder InteractiveOnly<TBuilder>(this TBuilder builder) where TBuilder : IEndpointConventionBuilder
        => builder.WithMetadata(new InteractiveOnlyAttribute());

    public static TBuilder AllowedWhenReadOnly<TBuilder>(this TBuilder builder) where TBuilder : IEndpointConventionBuilder
        => builder.WithMetadata(new AllowedWhenReadOnlyAttribute());

    public static TBuilder NoAuditEntry<TBuilder>(this TBuilder builder, string reason) where TBuilder : IEndpointConventionBuilder
        => builder.WithMetadata(new NoAuditEntryAttribute(reason));
}

/// <summary>
/// Runs after tenant resolution for every tenant-bound API request: sets the caller's address, authenticates, then applies the request
/// rules of core.md §9.11: anti-forgery for cookie sessions; JSON and an Origin check for anonymous and pre-sign-in POSTs.
/// </summary>
public sealed class RequestAuthenticationMiddleware(RequestDelegate next)
{
    public async Task InvokeAsync(HttpContext context, TenantContext tenant)
    {
        // Collector calls carry a client certificate, never a cookie or key: CollectorAuthenticationMiddleware handles them.
        if (!tenant.IsSet || context.Request.Path.StartsWithSegments("/collector"))
        {
            await next(context);
            return;
        }

        // Resolved only for tenant-bound API requests: other paths (web files, OpenAPI) never touch keys or databases.
        var services = context.RequestServices;
        var caller = services.GetRequiredService<Caller>();
        var actor = services.GetRequiredService<ICurrentActor>();
        var testing = services.GetRequiredService<TestingSwitches>();
        var authenticator = services.GetRequiredService<IRequestAuthenticator>();
        var registry = services.GetRequiredService<TenantRegistry>();
        var controlPlane = services.GetRequiredService<ControlPlane>();

        caller.RemoteAddress = testing.RemoteAddress(context);
        ((CurrentActor)actor).SetRequest(caller.RemoteAddress.ToString(), context.TraceIdentifier);

        var early = await authenticator.AuthenticateAsync(context, caller, context.RequestAborted);
        if (early is not null)
        {
            await early.ExecuteAsync(context);
            return;
        }

        ((CurrentActor)actor).Set(caller.AsAuditActor());

        if (!HttpMethods.IsGet(context.Request.Method) && !HttpMethods.IsHead(context.Request.Method) && !HttpMethods.IsOptions(context.Request.Method))
        {
            var refusal = await CheckUnsafeRequestAsync(context, tenant, caller, authenticator, registry, controlPlane);
            if (refusal is not null)
            {
                await refusal.ExecuteAsync(context);
                return;
            }
        }

        await next(context);
    }

    private static async Task<IResult?> CheckUnsafeRequestAsync(HttpContext context, TenantContext tenant, Caller caller, IRequestAuthenticator authenticator,
        TenantRegistry registry, ControlPlane controlPlane)
    {
        if (caller.Kind == CallerKind.ApiKey)
        {
            return null; // An API key carries no cookie: exempt from both checks.
        }

        if (caller.Kind == CallerKind.User)
        {
            var expected = await authenticator.CsrfTokenAsync(caller.SessionToken!, context.RequestAborted);
            var sent = context.Request.Headers[AuthCookies.CsrfHeader].ToString();
            return System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(
                System.Text.Encoding.UTF8.GetBytes(sent), System.Text.Encoding.UTF8.GetBytes(expected))
                ? null
                : AuthProblems.Forbidden("forbidden.csrf", "This request could not be verified. Reload the page and try again.");
        }

        // Anonymous and pre-sign-in: JSON only, and the Origin (when the browser sends one) must be a host of this tenant.
        if (context.Request.HasFormContentType || !(context.Request.ContentType?.StartsWith("application/json", StringComparison.OrdinalIgnoreCase) ?? false))
        {
            return ApiProblem.Create(StatusCodes.Status415UnsupportedMediaType, "request.unsupported_media_type", "Unsupported media type",
                "Send the request as application/json.");
        }

        var origin = context.Request.Headers.Origin.ToString();
        if (origin.Length > 0)
        {
            if (!Uri.TryCreate(origin, UriKind.Absolute, out var originUri))
            {
                return AuthProblems.Forbidden("forbidden.origin", "This request came from another site.");
            }

            var originHost = originUri.Host.ToLowerInvariant();
            var hosts = await controlPlane.GetHostsAsync(tenant.TenantId, context.RequestAborted);
            var allowed = hosts.Contains(originHost) ||
                          (hosts.Count == 0 && string.Equals(originHost, context.Request.Host.Host, StringComparison.OrdinalIgnoreCase));
            if (!allowed)
            {
                return AuthProblems.Forbidden("forbidden.origin", "This request came from another site.");
            }
        }

        return null;
    }
}

/// <summary>
/// Enforces each endpoint's declared access (API §1.2) and the audit-entry rule (core.md §9.11). Added to every API endpoint group.
/// </summary>
public sealed class AccessEnforcementFilter : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var http = context.HttpContext;
        var endpoint = http.GetEndpoint();
        var access = endpoint?.Metadata.GetOrderedMetadata<EndpointAccess>() ?? [];
        if (access.Count != 1)
        {
            // Fails closed: an endpoint without exactly one declaration is never served (the architecture test also refuses it).
            return ApiProblem.Create(StatusCodes.Status500InternalServerError, "server.access_undeclared", "Server error", "Something went wrong.");
        }

        var caller = http.RequestServices.GetRequiredService<Caller>();
        var declared = access[0];
        switch (declared.Kind)
        {
            case AccessKind.Anonymous:
                break;
            case AccessKind.Collector:
                // Collector endpoints are served only under /collector/v1, where the certificate decides; never through the API group.
                return ApiProblem.Create(StatusCodes.Status500InternalServerError, "server.access_undeclared", "Server error", "Something went wrong.");
            case AccessKind.PreSignIn:
                if (caller.Kind != CallerKind.PreSignIn)
                {
                    return AuthProblems.PreAuthExpired();
                }

                break;
            case AccessKind.Authenticated:
                if (!caller.IsSignedIn)
                {
                    return caller.SessionExpired ? AuthProblems.SessionExpired() : AuthProblems.Unauthenticated();
                }

                break;
            case AccessKind.Permission:
                if (!caller.IsSignedIn)
                {
                    return caller.SessionExpired ? AuthProblems.SessionExpired() : AuthProblems.Unauthenticated();
                }

                // An API key never holds the permissions of an interactive-only endpoint, so it is told why, not "no permission" (core.md §5).
                if (caller.Kind == CallerKind.ApiKey && endpoint!.Metadata.GetMetadata<InteractiveOnlyAttribute>() is not null)
                {
                    return AuthProblems.InteractiveOnly();
                }

                if (!declared.Permissions.Any(caller.Has))
                {
                    return AuthProblems.MissingPermission();
                }

                break;
        }

        if (caller.Kind == CallerKind.ApiKey && endpoint!.Metadata.GetMetadata<InteractiveOnlyAttribute>() is not null)
        {
            return AuthProblems.InteractiveOnly();
        }

        // Licensing (core.md §9.5): a module's endpoints need its licence; an expired licence makes the console read-only.
        if (caller.IsSignedIn && http.RequestServices.GetService<IEntitlements>() is { } entitlements)
        {
            if (endpoint!.Metadata.GetMetadata<ModuleEndpointAttribute>() is { } module && !await entitlements.IsLicensedAsync(module.Module, http.RequestAborted))
            {
                return AuthProblems.Forbidden("forbidden.licence", "Your licence does not include this module.");
            }

            if (IsMutating(http.Request.Method) && endpoint.Metadata.GetMetadata<AllowedWhenReadOnlyAttribute>() is null
                && await entitlements.GetStateAsync(http.RequestAborted) == "expired")
            {
                return AuthProblems.Forbidden("forbidden.licence_expired", "Your licence has expired. The console is read-only until a licence is activated.");
            }
        }

        var result = await next(context);

        // The audit-entry rule: a successful mutating request that appended no entry is turned into a 500.
        // A repeat answered from its Idempotency-Key changed nothing, so it appends nothing.
        if (IsMutating(http.Request.Method) && IsSuccess(result, http) && endpoint!.Metadata.GetMetadata<NoAuditEntryAttribute>() is null
            && !Data.IdempotencyStore.IsReplay(http))
        {
            var audit = http.RequestServices.GetRequiredService<IAuditLog>();
            if (audit.CommittedCount == 0)
            {
                return ApiProblem.Create(StatusCodes.Status500InternalServerError, "server.audit_entry_missing", "Server error", "Something went wrong.");
            }
        }

        return result;
    }

    private static bool IsMutating(string method) =>
        HttpMethods.IsPost(method) || HttpMethods.IsPut(method) || HttpMethods.IsPatch(method) || HttpMethods.IsDelete(method);

    private static bool IsSuccess(object? result, HttpContext http)
    {
        var status = result is IStatusCodeHttpResult s ? s.StatusCode ?? StatusCodes.Status200OK : http.Response.StatusCode;
        return status is >= 200 and < 300;
    }
}

public static class AccessEnforcement
{
    /// <summary>Adds the access and audit rules to a group of API endpoints.</summary>
    public static RouteGroupBuilder WithAccessRules(this RouteGroupBuilder group)
    {
        group.AddEndpointFilter<AccessEnforcementFilter>();
        return group;
    }

    /// <summary>For tests and diagnostics: the declared access of an endpoint.</summary>
    public static EndpointAccess? DeclaredAccess(this Endpoint endpoint) =>
        endpoint.Metadata.GetOrderedMetadata<EndpointAccess>() is { Count: 1 } list ? list[0] : null;

}

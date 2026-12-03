using Microsoft.Extensions.DependencyInjection;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Security;
using Lepide.Infrastructure.Tenancy;
using Microsoft.AspNetCore.Http;

namespace Lepide.Infrastructure.Collection;

/// <summary>The enrolled collector making a <c>/collector/v1</c> call; set by <see cref="CollectorAuthenticationMiddleware"/>.</summary>
public sealed class CollectorCaller
{
    public Guid? CollectorId { get; private set; }

    public string? Thumbprint { get; private set; }

    public void Set(Guid collectorId, string thumbprint)
    {
        if (CollectorId is not null)
        {
            throw new InvalidOperationException("The collector of a request cannot change.");
        }

        CollectorId = collectorId;
        Thumbprint = thumbprint;
    }
}

/// <summary>
/// The tenant and the collector of a <c>/collector/v1</c> call (core-collection.md §9.2 items 4 and 7). <c>POST /enrol</c> is resolved by
/// host name, as an API request. Every other call must present a client certificate that chains to the installation's collector authority
/// and is on record, not revoked and not expired; the certificate decides the tenant, and the host must belong to that same tenant. Nothing
/// in a body can choose the tenant.
/// </summary>
public sealed class CollectorAuthenticationMiddleware(RequestDelegate next)
{
    public static readonly PathString Prefix = "/collector/v1";
    private static readonly PathString Enrol = "/collector/v1/enrol";

    public async Task InvokeAsync(HttpContext context, TenantRegistry registry, TenantContext tenantContext, CollectorCaller caller,
        TestingSwitches switches, TimeProvider time)
    {
        if (!context.Request.Path.StartsWithSegments(Prefix))
        {
            await next(context);
            return;
        }

        var hostTenant = await registry.ResolveHostAsync(context.Request.Host.Host, context.RequestAborted);
        if (hostTenant is null)
        {
            await ApiProblem.Create(StatusCodes.Status404NotFound, "not_found.tenant", "Not found",
                "This address is not linked to an organisation. Check the address or contact your administrator.").ExecuteAsync(context);
            return;
        }

        if (hostTenant.Status == "suspended")
        {
            await ApiProblem.Create(StatusCodes.Status503ServiceUnavailable, "unavailable.tenant_suspended", "Unavailable",
                "This organisation's console is suspended. Contact Lepide.").ExecuteAsync(context);
            return;
        }

        if (context.Request.Path.Equals(Enrol, StringComparison.OrdinalIgnoreCase))
        {
            tenantContext.Set(hostTenant);
            await next(context);
            return;
        }

        using var certificate = await switches.ClientCertificateAsync(context);
        // Resolved only for collector calls: the authority needs the master key, which a server without an installation does not have.
        var authority = context.RequestServices.GetRequiredService<CollectorCertificateAuthority>();
        var record = certificate is null ? null : await authority.IdentifyAsync(certificate, context.RequestAborted);
        if (record is null || record.TenantId != hostTenant.Id || record.NotAfter <= time.GetUtcNow())
        {
            await Unknown().ExecuteAsync(context);
            return;
        }

        if (record.RevokedAt is { } revokedAt && revokedAt <= time.GetUtcNow())
        {
            await ApiProblem.Create(StatusCodes.Status401Unauthorized, "auth.collector_revoked", "Collector revoked",
                "This collector has been revoked. It stops collecting and calling the server.").ExecuteAsync(context);
            return;
        }

        tenantContext.Set(hostTenant);
        caller.Set(record.CollectorId, record.Thumbprint);
        await next(context);
    }

    private static IResult Unknown() => ApiProblem.Create(StatusCodes.Status401Unauthorized, "auth.collector_unknown", "Collector not recognised",
        "The client certificate is not recognised.");
}

/// <summary>
/// Refuses a <c>/collector/v1</c> endpoint whose declared access is not met: collector endpoints need an identified collector; enrolment
/// alone is anonymous. Fails closed like the API's enforcement filter.
/// </summary>
public sealed class CollectorAccessFilter : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var access = context.HttpContext.GetEndpoint()?.Metadata.GetOrderedMetadata<EndpointAccess>() ?? [];
        if (access.Count != 1 || access[0].Kind is not (AccessKind.Collector or AccessKind.Anonymous))
        {
            return ApiProblem.Create(StatusCodes.Status500InternalServerError, "server.access_undeclared", "Server error", "Something went wrong.");
        }

        if (access[0].Kind == AccessKind.Collector &&
            context.HttpContext.RequestServices.GetService(typeof(CollectorCaller)) is not CollectorCaller { CollectorId: not null })
        {
            return ApiProblem.Create(StatusCodes.Status401Unauthorized, "auth.collector_unknown", "Collector not recognised",
                "The client certificate is not recognised.");
        }

        return await next(context);
    }
}

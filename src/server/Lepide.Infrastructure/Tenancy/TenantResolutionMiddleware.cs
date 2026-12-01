using Lepide.Infrastructure.Api;
using Microsoft.AspNetCore.Http;

namespace Lepide.Infrastructure.Tenancy;

/// <summary>
/// Finds the tenant of every API request from its host name, before anything else (core.md §9.2, API §1.1). Nothing in the path, query
/// or body can choose the tenant. <c>GET /api/v1/health</c> and <c>GET /api/v1/installation/maintenance</c> answer on any host and touch
/// no tenant. Requests outside <c>/api</c> (the web application's files) need no tenant.
/// </summary>
public sealed class TenantResolutionMiddleware(RequestDelegate next)
{
    private static readonly PathString Api = "/api";
    private static readonly string[] TenantFreePaths = ["/api/v1/health", "/api/v1/installation/maintenance"];

    public async Task InvokeAsync(HttpContext context, TenantRegistry registry, TenantContext tenantContext)
    {
        if (!context.Request.Path.StartsWithSegments(Api) || IsTenantFree(context.Request))
        {
            await next(context);
            return;
        }

        var tenant = await registry.ResolveHostAsync(context.Request.Host.Host, context.RequestAborted);
        if (tenant is null)
        {
            await ApiProblem.Create(StatusCodes.Status404NotFound, "not_found.tenant", "Not found",
                "This address is not linked to an organisation. Check the address or contact your administrator.").ExecuteAsync(context);
            return;
        }

        if (tenant.Status == "suspended")
        {
            await ApiProblem.Create(StatusCodes.Status503ServiceUnavailable, "unavailable.tenant_suspended", "Unavailable",
                "This organisation's console is suspended. Contact Lepide.").ExecuteAsync(context);
            return;
        }

        tenantContext.Set(tenant);
        await next(context);
    }

    private static bool IsTenantFree(HttpRequest request) =>
        HttpMethods.IsGet(request.Method) && TenantFreePaths.Any(p => string.Equals(request.Path.Value?.TrimEnd('/'), p, StringComparison.OrdinalIgnoreCase));
}

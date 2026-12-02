using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Jobs;
using Lepide.Infrastructure.Security;
using Lepide.Infrastructure.Tenancy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Infrastructure.Testing;

/// <summary>A clock the Testing hooks can move forward (core.md §9.14).</summary>
public interface IAdvanceableClock
{
    void Advance(TimeSpan by);
}

/// <summary>The Testing build's clock: real time plus an offset that only grows.</summary>
public sealed class TestingTimeProvider : TimeProvider, IAdvanceableClock
{
    private long _offsetTicks;

    public override DateTimeOffset GetUtcNow() => base.GetUtcNow().AddTicks(Interlocked.Read(ref _offsetTicks));

    public void Advance(TimeSpan by)
    {
        if (by < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(by), "Time only moves forward.");
        }

        Interlocked.Add(ref _offsetTicks, by.Ticks);
    }
}

public sealed record AdvanceTimeRequest(int? Seconds);

/// <summary>The Testing build's entitlement override for one tenant (core.md §9.14); each part optional.</summary>
public sealed record EntitlementOverride(string[]? Modules, string? State, Dictionary<string, long?>? Limits);

/// <summary>Holds the Testing overrides; implemented by Core's entitlements.</summary>
public interface IEntitlementOverrides
{
    void Set(Guid tenantId, EntitlementOverride value);

    void Clear(Guid tenantId);
}

public sealed record RunJobRequest(JsonNode? Payload);

/// <summary>
/// The hooks of the <c>Testing</c> build configuration (core.md §9.14). Mapped only when <see cref="TestingSwitches.Enabled"/>, which a release
/// build never is. Exempt from the audit-entry rule (§9.11).
/// </summary>
public static class TestingHooks
{
    public static void Map(IEndpointRouteBuilder api)
    {
        var group = api.MapGroup("/testing").WithTags("Testing").ExcludeFromDescription().AllowedWhenReadOnly();
        group.MapPost("/advance-time", (AdvanceTimeRequest body, IAdvanceableClock clock) =>
        {
            if (body.Seconds is not > 0)
            {
                return ApiProblem.Create(StatusCodes.Status422UnprocessableEntity, "validation.failed", "Validation failed", "seconds must be positive.");
            }

            clock.Advance(TimeSpan.FromSeconds(body.Seconds.Value));
            return Results.NoContent();
        }).RequireAuthenticated().NoAuditEntry("Testing hook (core.md 9.14)");

        group.MapPost("/run-job/{type}", RunJobAsync).RequireAuthenticated().NoAuditEntry("Testing hook (core.md 9.14)");

        group.MapPut("/entitlements", (EntitlementOverride body, TenantContext tenant, IEntitlementOverrides overrides) =>
        {
            overrides.Set(tenant.TenantId, body);
            return Results.NoContent();
        }).RequireAuthenticated().NoAuditEntry("Testing hook (core.md 9.14)");
        group.MapDelete("/entitlements", (TenantContext tenant, IEntitlementOverrides overrides) =>
        {
            overrides.Clear(tenant.TenantId);
            return Results.NoContent();
        }).RequireAuthenticated().NoAuditEntry("Testing hook (core.md 9.14)");
    }

    /// <summary>Queues one job of the type in the caller's tenant, runs it now and returns how it ended.</summary>
    private static async Task<IResult> RunJobAsync(string type, RunJobRequest? body, TenantContext tenant, IServiceProvider services, JobEngine engine,
        IModuleGate gate, CancellationToken ct)
    {
        if (services.GetServices<IJobHandler>().All(h => h.Type != type))
        {
            return ApiProblem.Create(StatusCodes.Status404NotFound, "not_found.job_type", "Not found", $"There is no job type {type}.");
        }

        var id = await services.GetRequiredService<IJobScheduler>().EnqueueAsync(type, body?.Payload, null, ct);
        var allowed = await gate.ForTenantAsync(tenant.Tenant, ct);
        if (await engine.TakeAsync(tenant.Tenant, [type], id, ct) is not { } job)
        {
            return ApiProblem.Create(StatusCodes.Status409Conflict, "conflict.job_not_runnable", "Conflict", "The job could not be taken.");
        }

        var outcome = allowed(services.GetServices<IJobHandler>().First(h => h.Type == type).Module)
            ? await engine.RunAsync(tenant.Tenant, job, ct)
            : new JobOutcome(job.Id, type, "skipped", null, null);
        return Results.Ok(new { jobId = outcome.Id, outcome.Status, outcome.Result, outcome.Error });
    }
}

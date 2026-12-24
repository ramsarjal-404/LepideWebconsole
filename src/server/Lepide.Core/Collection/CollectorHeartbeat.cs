using System.Text.Json;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Collection;
using Lepide.Infrastructure.Data;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Lepide.Core.Collection;

public sealed record HeartbeatUpdate(string? Status, string? Error);

public sealed record HeartbeatSource(Guid DataSourceId, string? State, string? Detail, DateTimeOffset? LastEventAt, long? LagSeconds, long? Read24h,
    long? DroppedFixed24h, long? DroppedByPolicy24h);

public sealed record HeartbeatRequest(string? Version, string[]? Capabilities, long? BufferBytes, long? BufferLimitBytes, string? ConfigEtag,
    HeartbeatUpdate? Update, bool? TamperSuspected, HeartbeatSource[]? Sources);

public sealed record HeartbeatResponse(DateTimeOffset ServerTime, string? ConfigEtag, int CommandsWaiting);

/// <summary>§9.3 heartbeat: every 60 seconds; the first one after enrolment makes the collector <c>online</c>.</summary>
public static partial class CollectorProtocolEndpoints
{
    static partial void MapRunning(IEndpointRouteBuilder collector)
    {
        collector.MapPost("/heartbeat", HeartbeatAsync).RequireCollector();
        collector.MapPost("/batches", BatchesAsync).RequireCollector().DisableAntiforgery();
        collector.MapPost("/checkpoints", CheckpointsAsync).RequireCollector();
        collector.MapGet("/config", ConfigAsync).RequireCollector();
        collector.MapGet("/commands", CommandsAsync).RequireCollector();
        collector.MapPost("/commands/{id:guid}/result", CommandResultAsync).RequireCollector();
        collector.MapGet("/credentials/{reference}", CredentialAsync).RequireCollector();
        collector.MapGet("/packages/{version}", PackageAsync).RequireCollector();
    }

    /// <summary>The header that carries the package's signature (§9.5 step 3): the <c>update</c> command names only version, hash and size.</summary>
    public const string PackageSignatureHeader = "X-Lepide-Package-Signature";

    /// <summary>§4.6: the installer an <c>update</c> command names, only for a collector that is being updated to it. Supports <c>Range</c>.</summary>
    private static async Task<IResult> PackageAsync(string version, HttpContext http, TenantSession session, CollectorCaller caller, CollectorPackages packages, CancellationToken ct)
    {
        var asked = await session.ScalarAsync<bool?>(
            "select true from core.collectors where id = $1 and desired_version = $2 and update_status in ('requested', 'installing')", ct, caller.CollectorId!.Value, version);
        if (asked is not true || await packages.CurrentAsync(ct) is not { } package || package.Manifest.Version != version)
        {
            return ApiProblem.Create(StatusCodes.Status404NotFound, "not_found.collector_package", "Not found", "There is no update for this collector.");
        }

        http.Response.Headers[PackageSignatureHeader] = package.Manifest.Signature;
        return Results.File(package.Path, "application/octet-stream", enableRangeProcessing: true);
    }

    private static async Task<IResult> HeartbeatAsync(HeartbeatRequest body, TenantSession session, CollectorCaller caller, CollectorUpdates updates, IJobScheduler scheduler, TimeProvider time, CancellationToken ct)
    {
        var collectorId = caller.CollectorId!.Value;
        var now = time.GetUtcNow();
        await session.BeginAsync(ct);
        var previous = await session.ScalarAsync<string>("select status from core.collectors where id = $1 for update", ct, collectorId);
        if (previous is null or "revoked")
        {
            await session.RollbackAsync(ct);
            return ApiProblem.Create(StatusCodes.Status401Unauthorized, "auth.collector_revoked", "Collector revoked",
                "This collector has been revoked. It stops collecting and calling the server.");
        }

        var versionBefore = await session.ScalarAsync<string>("select version from core.collectors where id = $1", ct, collectorId);
        var etag = await session.ScalarAsync<string>(
            """
            update core.collectors set status = 'online', last_heartbeat_at = $2, version = coalesce($3, version), capabilities = coalesce($4, capabilities),
                buffer_bytes = $5, buffer_limit_bytes = $6, tamper_suspected = coalesce($7, tamper_suspected), updated_at = $2
            where id = $1
            returning config_etag
            """, ct, collectorId, now, body.Version, body.Capabilities, body.BufferBytes, body.BufferLimitBytes, body.TamperSuspected);

        await updates.OnHeartbeatAsync(collectorId, versionBefore, body.Version, body.Update, ct);

        foreach (var source in body.Sources ?? [])
        {
            // Only sources assigned to this collector are touched; the counts are shown with the source's health (§4.2.1).
            await session.ExecuteAsync(
                """
                update core.data_sources set collection_counts = $3::jsonb, collector_state = $4, collector_state_detail = $5,
                    unreachable_beats = case when $4 = 'unreachable' then unreachable_beats + 1 else 0 end
                where id = $1 and collector_id = $2
                """, ct, source.DataSourceId, collectorId,
                JsonSerializer.Serialize(new { read24h = source.Read24h, droppedFixed24h = source.DroppedFixed24h, droppedByPolicy24h = source.DroppedByPolicy24h, reportedAt = now }),
                source.State, source.Detail);
        }

        if (previous != "online")
        {
            session.Publish("core.collector.status_changed.v1", new { collectorId, status = "online", previous }, "collector", collectorId.ToString());
            if (previous == "pending" && await session.ScalarAsync<Guid?>(
                    "select f.data_source_id from core.file_servers f join core.data_sources s on s.id = f.data_source_id where f.installed_collector_id = $1 and s.removed_at is null", ct, collectorId) is { } installedOn)
            {
                // §9.9.6: a local-mode file server is saved before its collector exists, so its test runs now that the collector can answer.
                await scheduler.EnqueueAsync(DataSources.DataSourceJobs.TestType, new System.Text.Json.Nodes.JsonObject { ["dataSourceId"] = installedOn.ToString() }, $"test:{installedOn}", ct);
            }
        }

        var waiting = await session.ScalarAsync<long>(
            "select count(*) from core.collector_commands where collector_id = $1 and status = 'queued' and not_after > $2", ct, collectorId, now);
        await session.CommitAsync(ct);
        return Results.Ok(new HeartbeatResponse(now, etag, (int)waiting));
    }
}

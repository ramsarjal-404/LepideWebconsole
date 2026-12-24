using System.Text.Json.Nodes;
using Lepide.Contracts;
using Lepide.Contracts.Platform;
using Lepide.Core.Access;
using Lepide.Core.Collection.Commands;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Lepide.Core.Collection.DataSources;

public sealed record DetectDomainRequest(Guid? CollectorId);

public sealed record ScanRequest(string[]? Kinds);

public sealed record BulkRequest(string? Command, Guid[]? Ids);

/// <summary>Health, bulk commands and the commands that go to the collector: detect domain, native auditing check, controller rescan, scan now (core-collection.md §4.2).</summary>
public static partial class DataSourcesEndpoints
{
    public static readonly string[] ScanKinds = ["identities", "structure", "permissions"];
    public static readonly string[] BulkCommands = ["start", "stop", "remove", "uninstall_agent", "update_agent"];

    private static void MapOperations(RouteGroupBuilder group)
    {
        MapConnection(group);
        group.MapGet("/{id:guid}/health", HealthAsync).RequirePermission(CorePermissions.DataSourcesView);
        group.MapPost("/bulk", BulkAsync).RequirePermission(CorePermissions.DataSourcesManage);
        group.MapPost("/detect-domain", DetectDomainAsync).RequirePermission(CorePermissions.DataSourcesManage).Produces<JobAccepted>(StatusCodes.Status202Accepted);
        group.MapPost("/{id:guid}/native-auditing/check", (Guid id, TenantSession session, IJobScheduler scheduler, Caller caller, CancellationToken ct) =>
                EnqueueSavedAsync(id, DataSourceCommandJob.CheckNativeAuditing, "asked to check native auditing of", session, scheduler, caller, ct))
            .RequirePermission(CorePermissions.DataSourcesManage).Produces<JobAccepted>(StatusCodes.Status202Accepted);
        group.MapPost("/{id:guid}/domain-controllers/rescan", (Guid id, TenantSession session, IJobScheduler scheduler, Caller caller, CancellationToken ct) =>
                EnqueueSavedAsync(id, DataSourceCommandJob.Rescan, "asked to rescan the domain controllers of", session, scheduler, caller, ct))
            .RequirePermission(CorePermissions.DataSourcesManage).Produces<JobAccepted>(StatusCodes.Status202Accepted);
        group.MapPost("/{id:guid}/scan", ScanAsync).RequirePermission(CorePermissions.DataSourcesManage).Produces<JobAccepted>(StatusCodes.Status202Accepted);
    }

    // ---- Health ----

    private static async Task<IResult> HealthAsync(Guid id, TenantSession session, TimeProvider time, CancellationToken ct)
    {
        if (await RemovedAsync(session, id, ct))
        {
            return SourceNotFound();
        }

        var now = time.GetUtcNow();
        await using var command = await session.CommandAsync(
            "select status, status_detail, last_event_at, last_batch_at, collection_counts::text from core.data_sources where id = $1", ct, id);
        await using var reader = await command.ExecuteReaderAsync(ct);
        await reader.ReadAsync(ct);
        DateTimeOffset? lastEvent = reader.IsDBNull(2) ? null : reader.GetFieldValue<DateTimeOffset>(2);
        var health = new JsonObject
        {
            ["status"] = reader.GetString(0),
            ["statusDetail"] = reader.IsDBNull(1) ? null : reader.GetString(1),
            ["lastEventAt"] = lastEvent,
            ["lastBatchAt"] = reader.IsDBNull(3) ? null : reader.GetFieldValue<DateTimeOffset>(3),
            ["lagSeconds"] = lastEvent is { } at ? (long)Math.Max(0, (now - at).TotalSeconds) : null,
            ["counts24h"] = reader.IsDBNull(4) ? null : CountsOf(JsonNode.Parse(reader.GetString(4))!),
        };
        await reader.DisposeAsync();
        health["openEvents"] = await EventsAsync(session, id, "cleared_at is null", "raised_at desc", 100, ct);
        health["recentEvents"] = await EventsAsync(session, id, "true", "raised_at desc", 50, ct);
        health["lastScans"] = await LastScansAsync(session, id, ct);
        return Results.Text(health.ToJsonString(), "application/json");
    }

    private static JsonObject CountsOf(JsonNode stored) => new()
    {
        ["read"] = stored["read24h"]?.DeepClone(), ["droppedFixed"] = stored["droppedFixed24h"]?.DeepClone(),
        ["droppedByPolicy"] = stored["droppedByPolicy24h"]?.DeepClone(), ["reportedAt"] = stored["reportedAt"]?.DeepClone(),
    };

    private static async Task<JsonArray> EventsAsync(TenantSession session, Guid id, string where, string order, int limit, CancellationToken ct)
    {
        var events = new JsonArray();
        await using var command = await session.CommandAsync(
            $"select id, kind, severity, detail, raised_at, cleared_at from core.source_health_events where data_source_id = $1 and {where} order by {order} limit {limit}", ct, id);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            events.Add(new JsonObject
            {
                ["id"] = reader.GetGuid(0).ToString(), ["kind"] = reader.GetString(1), ["severity"] = reader.GetString(2),
                ["detail"] = reader.IsDBNull(3) ? null : reader.GetString(3), ["raisedAt"] = reader.GetFieldValue<DateTimeOffset>(4),
                ["clearedAt"] = reader.IsDBNull(5) ? null : reader.GetFieldValue<DateTimeOffset>(5),
            });
        }

        return events;
    }

    private static async Task<JsonArray> LastScansAsync(TenantSession session, Guid id, CancellationToken ct)
    {
        var scans = new JsonArray();
        await using var command = await session.CommandAsync(
            """
            select distinct on (kind) kind, status, started_at, finished_at, counts::text from core.scan_runs
            where data_source_id = $1 order by kind, coalesce(started_at, created_at) desc
            """, ct, id);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            scans.Add(new JsonObject
            {
                ["kind"] = reader.GetString(0), ["status"] = reader.GetString(1),
                ["startedAt"] = reader.IsDBNull(2) ? null : reader.GetFieldValue<DateTimeOffset>(2),
                ["finishedAt"] = reader.IsDBNull(3) ? null : reader.GetFieldValue<DateTimeOffset>(3),
                ["counts"] = reader.IsDBNull(4) ? null : JsonNode.Parse(reader.GetString(4)),
            });
        }

        return scans;
    }

    // ---- Bulk ----

    private static async Task<IResult> BulkAsync(BulkRequest body, TenantSession session, ISecretVault vault, Caller caller, CollectorConfigService configs,
        CollectorUpdates updates, TimeProvider time, CancellationToken ct)
    {
        if (body.Command is null || !BulkCommands.Contains(body.Command))
        {
            return AccessData.Validation("command", "Choose start, stop, remove, uninstall_agent or update_agent.");
        }

        if (body.Ids is not { Length: >= 1 and <= 200 })
        {
            return AccessData.Validation("ids", "Choose between 1 and 200 data sources.");
        }

        if (body.Command is "uninstall_agent" or "update_agent" && !caller.Has(CorePermissions.CollectorsManage))
        {
            return AuthProblems.MissingPermission();
        }

        var results = new JsonArray();
        var asked = new HashSet<Guid>();
        foreach (var id in body.Ids.Distinct())
        {
            if (body.Command == "update_agent")
            {
                var refusal = await UpdateAgentAsync(id, asked, session, updates, caller, ct);
                results.Add(new JsonObject { ["id"] = id.ToString(), ["status"] = refusal is null ? "succeeded" : "failed", ["error"] = refusal?.Code, ["detail"] = refusal?.Detail });
                continue;
            }

            if (body.Command == "uninstall_agent")
            {
                var (state, error) = await UninstallAgentAsync(id, session, caller, configs, time, ct);
                results.Add(new JsonObject { ["id"] = id.ToString(), ["status"] = state, ["error"] = error });
                continue;
            }

            var outcome = body.Command switch
            {
                "start" => await StartStopAsync(id, true, session, caller, configs, time, ct),
                "stop" => await StartStopAsync(id, false, session, caller, configs, time, ct),
                _ => await RemoveAsync(id, session, vault, caller, configs, time, ct),
            };
            var status = (outcome as IStatusCodeHttpResult)?.StatusCode ?? StatusCodes.Status200OK;
            results.Add(new JsonObject
            {
                ["id"] = id.ToString(),
                ["status"] = status < 300 ? "succeeded" : "failed",
                ["error"] = status switch { < 300 => null, 404 => "not_found.data_source", 409 => "conflict.state", _ => "failed" },
            });
        }

        // Each source's own change is audited as it happens; this entry records that the bulk command was run.
        await session.BeginAsync(ct);
        session.Append(new AuditEntry("core.data_source.bulk_command", $"{caller.DisplayName} ran {body.Command} on {body.Ids.Distinct().Count()} data sources",
            Details: new JsonObject { ["command"] = body.Command, ["succeeded"] = results.Count(r => r!["status"]!.GetValue<string>() == "succeeded"), ["failed"] = results.Count(r => r!["status"]!.GetValue<string>() == "failed") }));
        await session.CommitAsync(ct);
        return Results.Text(new JsonObject { ["results"] = results }.ToJsonString(), "application/json");
    }

    /// <summary>Bulk <c>update_agent</c> for one source. Two sources of one collector ask it once, and both succeed.</summary>
    private static async Task<UpdateRefusal?> UpdateAgentAsync(Guid id, HashSet<Guid> asked, TenantSession session, CollectorUpdates updates, Caller caller, CancellationToken ct)
    {
        if (await RemovedAsync(session, id, ct))
        {
            return new UpdateRefusal("not_found.data_source", "This data source no longer exists.");
        }

        if (await session.ScalarAsync<Guid?>("select collector_id from core.data_sources where id = $1", ct, id) is not { } collectorId)
        {
            return new UpdateRefusal("conflict.state", "No agent is installed");
        }

        if (asked.Contains(collectorId))
        {
            return null;
        }

        await session.BeginAsync(ct);
        var (_, refusal) = await updates.RequestAsync(collectorId, caller.DisplayName, ct);
        if (refusal is not null)
        {
            await session.RollbackAsync(ct);
            return refusal;
        }

        await session.CommitAsync(ct);
        asked.Add(collectorId);
        return null;
    }

    // ---- Commands to the collector ----

    private static async Task<IResult> DetectDomainAsync(DetectDomainRequest body, TenantSession session, IJobScheduler scheduler, Caller caller, CancellationToken ct)
    {
        if (body.CollectorId is not { } collectorId)
        {
            return AccessData.Validation("collectorId", "Choose a collector.");
        }

        if (await session.ScalarAsync<bool?>("select true from core.collectors where id = $1", ct, collectorId) is null)
        {
            return AccessData.Validation("collectorId", "This collector no longer exists.");
        }

        await session.BeginAsync(ct);
        session.Append(new AuditEntry("core.data_source.detect_domain_requested", $"{caller.DisplayName} asked a collector which domain its computer belongs to", TargetKind: "collector", TargetId: collectorId.ToString()));
        await session.CommitAsync(ct);
        var jobId = await scheduler.EnqueueAsync(DataSourceCommandJob.JobType, new JsonObject { ["kind"] = DataSourceCommandJob.DetectDomain, ["collectorId"] = collectorId.ToString() }, null, ct);
        return Results.Json(new JobAccepted(jobId), statusCode: StatusCodes.Status202Accepted);
    }

    private static async Task<IResult> EnqueueSavedAsync(Guid id, string kind, string asked, TenantSession session, IJobScheduler scheduler, Caller caller, CancellationToken ct)
    {
        if (await RemovedAsync(session, id, ct))
        {
            return SourceNotFound();
        }

        await session.BeginAsync(ct);
        session.Append(new AuditEntry($"core.data_source.{kind}_requested", $"{caller.DisplayName} {asked} the data source", TargetKind: "data_source", TargetId: id.ToString()));
        await session.CommitAsync(ct);
        var jobId = await scheduler.EnqueueAsync(DataSourceCommandJob.JobType, new JsonObject { ["kind"] = kind, ["dataSourceId"] = id.ToString() }, $"{kind}:{id}", ct);
        return Results.Json(new JobAccepted(jobId), statusCode: StatusCodes.Status202Accepted);
    }

    private static async Task<IResult> ScanAsync(Guid id, ScanRequest body, TenantSession session, Caller caller, IJobScheduler scheduler, CancellationToken ct)
    {
        var kinds = body.Kinds?.Distinct().ToArray() ?? [];
        if (kinds.Length == 0 || kinds.Any(k => !ScanKinds.Contains(k)))
        {
            return AccessData.Validation("kinds", "Choose identities, structure or permissions.");
        }

        if (await RemovedAsync(session, id, ct))
        {
            return SourceNotFound();
        }

        foreach (var kind in kinds)
        {
            if (await session.ScalarAsync<bool?>("select true from core.scan_runs where data_source_id = $1 and kind = $2 and status in ('queued', 'running') limit 1", ct, id, kind) is true)
            {
                return AccessData.Conflict("conflict.scan_running", $"A {kind} scan is already running.");
            }
        }

        await session.BeginAsync(ct);
        session.Append(new AuditEntry("core.data_source.scan_requested", $"{caller.DisplayName} asked for a {string.Join(" and ", kinds)} scan", TargetKind: "data_source", TargetId: id.ToString(),
            Details: new JsonObject { ["kinds"] = new JsonArray(kinds.Select(k => (JsonNode)k).ToArray()) }));
        await session.CommitAsync(ct);
        var jobId = await scheduler.EnqueueAsync(DataSourceCommandJob.JobType, new JsonObject
        {
            ["kind"] = DataSourceCommandJob.Scan, ["dataSourceId"] = id.ToString(), ["scanKinds"] = new JsonArray(kinds.Select(k => (JsonNode)k).ToArray()),
            ["requestedBy"] = caller.DisplayName,
        }, null, ct);
        return Results.Json(new JobAccepted(jobId), statusCode: StatusCodes.Status202Accepted);
    }
}

/// <summary>The jobs behind detect domain, native auditing check, controller rescan and scan now: each sends one command and records what comes back.</summary>
public sealed class DataSourceCommandJob(TenantSession session, CollectorCommandQueue queue, CollectorConfigService configs, TimeProvider time) : IJobHandler
{
    public const string JobType = "core.data_source.command";
    public const string DetectDomain = "detect_domain";
    public const string CheckNativeAuditing = "check_native_auditing";
    public const string Rescan = "discover_controllers";
    public const string Scan = "scan_now";

    public string Type => JobType;

    public string Module => ModuleNames.Core;

    public int MaxAttempts => 1;

    public TimeSpan TimeLimit => TimeSpan.FromMinutes(5);

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
    {
        var payload = context.Payload!;
        var kind = payload["kind"]!.GetValue<string>();
        if (kind == DetectDomain)
        {
            var result = await Send(Guid.Parse(payload["collectorId"]!.GetValue<string>()), null, kind, new JsonObject(), null, ct);
            var domain = (result as JsonObject)?["domainName"]?.GetValue<string>();
            return string.IsNullOrWhiteSpace(domain)
                ? throw new JobFailedException(DataSourceJobs.Problem(404, "not_found.domain", "Domain not found", "This collector's computer is not joined to a domain."))
                : new JsonObject { ["domainName"] = domain };
        }

        var id = Guid.Parse(payload["dataSourceId"]!.GetValue<string>());
        await using var row = await session.CommandAsync(
            """
            select s.collector_id, s.secret_ref, coalesce(d.dns_name, f.host), coalesce(d.account_upn, f.account_upn), s.kind, f.mode
            from core.data_sources s left join core.directory_domains d on d.data_source_id = s.id left join core.file_servers f on f.data_source_id = s.id
            where s.id = $1 and s.removed_at is null and (d.data_source_id is not null or f.data_source_id is not null)
            """, ct, id);
        await using var reader = await row.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            throw new JobFailedException(DataSourceJobs.Problem(404, "not_found.data_source", "Not found", "This data source no longer exists."));
        }

        if (reader.IsDBNull(0))
        {
            throw new JobFailedException(DataSourceJobs.Problem(409, "conflict.no_collector", "No collector", "Install the agent first."));
        }

        var (collectorId, secret, address, account, sourceKind) = (reader.GetGuid(0), reader.IsDBNull(1) ? null : reader.GetString(1), reader.GetString(2),
            reader.IsDBNull(3) ? null : reader.GetString(3), reader.GetString(4));
        var fileServer = sourceKind == "windows_file_server";
        var mode = reader.IsDBNull(5) ? null : reader.GetString(5);
        await reader.DisposeAsync();
        Guid? credentialRef = Guid.TryParse(secret, out var parsed) ? parsed : null;
        var connection = fileServer
            ? new JsonObject { ["sourceKind"] = sourceKind, ["host"] = address, ["mode"] = mode, ["account"] = account }
            : new JsonObject { ["sourceKind"] = sourceKind, ["domainName"] = address, ["account"] = account };
        if (credentialRef is { } reference)
        {
            connection["credentialRef"] = reference.ToString();
        }

        switch (kind)
        {
            case CheckNativeAuditing:
                return await CheckAuditingAsync(id, collectorId, fileServer, connection, credentialRef, ct);
            case Rescan when fileServer:
                throw new JobFailedException(DataSourceJobs.Problem(409, "conflict.state", "Not a domain", "A file server has no domain controllers."));
            case Rescan:
                return await RescanAsync(id, collectorId, connection, credentialRef, ct);
            default:
                return await ScanAsync(id, collectorId, sourceKind, payload, ct);
        }
    }

    private async Task<JsonNode?> CheckAuditingAsync(Guid id, Guid collectorId, bool fileServer, JsonObject connection, Guid? credentialRef, CancellationToken ct)
    {
        var result = await Send(collectorId, id, CheckNativeAuditing, connection, credentialRef, ct) as JsonObject
            ?? throw new JobFailedException(DataSourceJobs.Problem(502, "unavailable.collector_failed", "The check could not run", "The collector sent no answer."));
        var status = result["status"]?.GetValue<string>() is "enabled" or "not_enabled" ? result["status"]!.GetValue<string>() : "unknown";
        var checkedAt = time.GetUtcNow();
        var detail = fileServer && result["nativeAuditingDetail"] is JsonObject found ? (JsonObject)found.DeepClone() : [];
        detail["detail"] = result["detail"]?.DeepClone();
        await session.ExecuteAsync(
            $"update core.{(fileServer ? "file_servers" : "directory_domains")} set native_auditing = $2, native_auditing_checked_at = $3, native_auditing_detail = $4::jsonb where data_source_id = $1",
            ct, id, status, checkedAt, detail.ToJsonString());
        return new JsonObject { ["status"] = status, ["detail"] = result["detail"]?.DeepClone(), ["checkedAt"] = checkedAt };
    }

    private async Task<JsonNode?> RescanAsync(Guid id, Guid collectorId, JsonObject connection, Guid? credentialRef, CancellationToken ct)
    {
        var found = (await Send(collectorId, id, Rescan, connection, credentialRef, ct))?.AsArray()
            ?? throw new JobFailedException(DataSourceJobs.Problem(502, "unavailable.collector_failed", "The rescan could not run", "The collector sent no answer."));
        var now = time.GetUtcNow();
        var hasPreferred = await session.ScalarAsync<bool?>("select true from core.domain_controllers where data_source_id = $1 and preferred limit 1", ct, id) is true;
        var added = 0;
        foreach (var item in found.OfType<JsonObject>())
        {
            var name = item["name"]?.GetValue<string>();
            if (string.IsNullOrWhiteSpace(name))
            {
                continue;
            }

            var preferNow = !hasPreferred && item["isPdc"]?.GetValue<bool>() == true;
            var inserted = await session.ScalarAsync<bool?>(
                """
                insert into core.domain_controllers (id, data_source_id, name, ip, site, is_pdc, read_only, preferred, last_checked_at)
                values ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                on conflict (data_source_id, lower(name)) do update set ip = excluded.ip, site = excluded.site, is_pdc = excluded.is_pdc, read_only = excluded.read_only,
                    last_checked_at = excluded.last_checked_at, updated_at = excluded.last_checked_at
                returning (xmax = 0)
                """, ct, Guid.CreateVersion7(), id, name, item["ip"]?.GetValue<string>(), item["site"]?.GetValue<string>(), item["isPdc"]?.GetValue<bool>() ?? false,
                item["readOnly"]?.GetValue<bool>() ?? false, preferNow, now);
            added += inserted is true ? 1 : 0;
            hasPreferred |= preferNow;
        }

        await configs.RefreshForSourceAsync(id, null, ct);
        return new JsonObject { ["found"] = found.Count, ["added"] = added };
    }

    private async Task<JsonNode?> ScanAsync(Guid id, Guid collectorId, string sourceKind, JsonNode payload, CancellationToken ct)
    {
        var runs = new JsonObject();
        foreach (var kind in payload["scanKinds"]!.AsArray().Select(k => k!.GetValue<string>()))
        {
            var runId = Guid.CreateVersion7();
            await session.ExecuteAsync(
                "insert into core.scan_runs (id, data_source_id, kind, trigger, requested_by, status) values ($1, $2, $3, 'manual', $4, 'queued')",
                ct, runId, id, kind, payload["requestedBy"]?.GetValue<string>());
            runs[kind] = runId.ToString();
        }

        await queue.EnqueueAsync(collectorId, id, Scan, new JsonObject { ["sourceKind"] = sourceKind, ["scanRuns"] = runs.DeepClone() }, null, ct);
        return new JsonObject { ["scanRuns"] = runs };
    }

    private async Task<JsonNode?> Send(Guid collectorId, Guid? dataSourceId, string kind, JsonObject payload, Guid? credentialRef, CancellationToken ct)
    {
        var name = await session.ScalarAsync<string>("select name from core.collectors where id = $1", ct, collectorId) ?? "The collector";
        var outcome = await queue.SendAsync(collectorId, dataSourceId, kind, payload, credentialRef, DataSourceJobs.TestTimeout, ct);
        return outcome.Status switch
        {
            "completed" => outcome.Result,
            "collector_offline" => throw new JobFailedException(DataSourceJobs.Problem(503, "unavailable.collector_offline", "Collector offline",
                $"{name} is not online. Check that its service is running.")),
            "timed_out" or "expired" => throw new JobFailedException(DataSourceJobs.Problem(504, "unavailable.collector_timed_out", "No answer from the collector",
                $"{name} did not answer within {DataSourceJobs.TestTimeout.TotalSeconds:N0} seconds. Check that its service is running and try again.")),
            _ => throw new JobFailedException(DataSourceJobs.Problem(502, "unavailable.collector_failed", "The command could not run",
                $"{name} could not run the command" + (outcome.Result?["reason"] is { } reason ? $" ({reason})." : "."))),
        };
    }
}

using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Contracts.Collection.V1;
using Lepide.Infrastructure.Data;

namespace Lepide.Core.Collection.Ingestion;

/// <summary>
/// Full scans (core-collection.md §9.7.5). The scan markers arrive in the events lane; the run is closed only when every state batch the
/// <c>scan_finished</c> marker names is processed, so <see cref="TryCloseAsync"/> runs after the marker and after each state batch. A
/// failed, cancelled or incomplete scan deletes nothing; a completed one that would delete more than 30% and more than 100 rows deletes
/// nothing and fails with <c>scan.suspicious_deletion</c>.
/// </summary>
public sealed class ScanRuns(TenantSession session, SourceHealth health, TimeProvider time)
{
    public const string StartedEvent = "core.scan.started.v1";
    public const string CompletedEvent = "core.scan.completed.v1";
    private static readonly string[] Kinds = ["identities", "permissions", "structure"];

    /// <summary>Applies a scan marker. False when the marker is not usable (no run ID or kind).</summary>
    public async Task<bool> MarkerAsync(Guid sourceId, HealthRecordV1 marker, DateTimeOffset at, CancellationToken ct)
    {
        if (marker.ScanRunId is not { } runId)
        {
            return false;
        }

        switch (marker.Kind)
        {
            case "scan_started":
                if (marker.ScanKind is not { } kind || !Kinds.Contains(kind))
                {
                    return false;
                }

                // core.scan.run creates the row when the server asks for the scan; one the collector started by itself is "requested".
                var started = await session.ScalarAsync<string>(
                    """
                    insert into core.scan_runs (id, data_source_id, kind, trigger, status, started_at)
                    values ($1, $2, $3, 'requested', 'running', $4)
                    on conflict (id) do update set status = 'running', started_at = coalesce(core.scan_runs.started_at, excluded.started_at)
                        where core.scan_runs.status in ('queued', 'running')
                    returning trigger
                    """, ct, runId, sourceId, kind, at);
                if (started is not null)
                {
                    session.Publish(StartedEvent, new { scanRunId = runId, dataSourceId = sourceId, sourceKind = await SourceKindAsync(sourceId, ct), kind, trigger = started },
                        "data_source", sourceId.ToString());
                }

                return true;

            case "scan_progress":
                await session.ExecuteAsync("update core.scan_runs set counts = $3::jsonb where id = $1 and data_source_id = $2 and status = 'running'", ct,
                    runId, sourceId, marker.Counts?.ToJsonString());
                return true;

            case "scan_finished":
                var finish = new JsonObject
                {
                    ["outcome"] = marker.Outcome,
                    ["complete"] = marker.Complete ?? false,
                    ["lastSequences"] = JsonSerializer.SerializeToNode(marker.LastSequences ?? []),
                    ["error"] = marker.Error?.DeepClone(),
                    ["observedAt"] = at,
                };
                var updated = await session.ExecuteAsync(
                    "update core.scan_runs set finish_marker = $3::jsonb, counts = coalesce($4::jsonb, counts) where id = $1 and data_source_id = $2 and status = 'running'",
                    ct, runId, sourceId, finish.ToJsonString(), marker.Counts?.ToJsonString());
                if (updated > 0)
                {
                    await TryCloseAsync(sourceId, ct);
                }

                return true;

            default:
                return false;
        }
    }

    /// <summary>Closes every running scan of the source whose finish marker has arrived and whose named batches are all done.</summary>
    public async Task TryCloseAsync(Guid sourceId, CancellationToken ct)
    {
        var waiting = new List<(Guid Id, string Kind, string Trigger, DateTimeOffset StartedAt, JsonObject Marker, string? Counts)>();
        await using (var command = await session.CommandAsync(
            "select id, kind, trigger, started_at, finish_marker::text, counts::text from core.scan_runs where data_source_id = $1 and status = 'running' and finish_marker is not null",
            ct, sourceId))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                waiting.Add((reader.GetGuid(0), reader.GetString(1), reader.GetString(2), reader.GetFieldValue<DateTimeOffset>(3),
                    JsonNode.Parse(reader.GetString(4))!.AsObject(), reader.IsDBNull(5) ? null : reader.GetString(5)));
            }
        }

        foreach (var run in waiting)
        {
            var lastSequences = run.Marker["lastSequences"]?.AsObject() ?? [];
            var ready = true;
            var rejected = false;
            foreach (var (stream, value) in lastSequences)
            {
                var through = value!.GetValue<long>();
                var done = await session.ScalarAsync<long>(
                    "select count(*) from core.ingestion_batches where data_source_id = $1 and stream = $2 and sequence <= $3 and status in ('processed', 'rejected')",
                    ct, sourceId, stream, through);
                ready &= done >= through;
                rejected |= await session.ScalarAsync<bool>(
                    "select exists (select 1 from core.ingestion_batches where data_source_id = $1 and stream = $2 and sequence <= $3 and status = 'rejected')",
                    ct, sourceId, stream, through);
            }

            if (rejected)
            {
                await FinishAsync(sourceId, run.Id, run.Kind, run.StartedAt, "failed", false, new { code = "scan.batch_rejected" }, 0, run.Counts, ct);
                continue;
            }

            if (!ready)
            {
                continue;
            }

            var complete = run.Marker["complete"]?.GetValue<bool>() == true;
            if (run.Marker["outcome"]?.GetValue<string>() != "succeeded" || !complete)
            {
                var status = run.Marker["outcome"]?.GetValue<string>() == "cancelled" ? "cancelled" : "failed";
                await FinishAsync(sourceId, run.Id, run.Kind, run.StartedAt, status, complete, run.Marker["error"]?.DeepClone(), 0, run.Counts, ct);
                continue;
            }

            var deleted = await DeleteUnseenAsync(sourceId, run.Id, run.Kind, run.StartedAt, ct);
            if (deleted < 0)
            {
                await FinishAsync(sourceId, run.Id, run.Kind, run.StartedAt, "failed", true, new { code = "scan.suspicious_deletion" }, 0, run.Counts, ct);
                await health.RaiseAsync(sourceId, "scan_suspicious_deletion", "warning",
                    "A full scan would have deleted more than 30% of this source's objects. Nothing was deleted.", "server",
                    new JsonObject { ["scanRunId"] = run.Id.ToString() }, run.Id.ToString(), ct: ct);
                continue;
            }

            await FinishAsync(sourceId, run.Id, run.Kind, run.StartedAt, "succeeded", true, null, deleted, run.Counts, ct);
        }
    }

    /// <summary>Marks deleted what the scan did not see. -1 when that would be more than 30% and more than 100 rows.</summary>
    private async Task<int> DeleteUnseenAsync(Guid sourceId, Guid runId, string kind, DateTimeOffset startedAt, CancellationToken ct)
    {
        if (kind == "permissions")
        {
            return await CloseUnseenPermissionsAsync(sourceId, startedAt, ct);
        }

        var table = kind == "identities" ? "core.identities" : kind == "structure" ? "core.resources" : null;
        if (table is null)
        {
            return 0;
        }

        var total = await session.ScalarAsync<long>($"select count(*) from {table} where data_source_id = $1 and deleted_at is null", ct, sourceId);
        var unseen = await session.ScalarAsync<long>(
            $"select count(*) from {table} where data_source_id = $1 and deleted_at is null and last_seen_at < $2", ct, sourceId, startedAt);
        if (unseen > 100 && unseen * 10 > total * 3)
        {
            return -1;
        }

        if (unseen == 0)
        {
            return 0;
        }

        var now = time.GetUtcNow();
        if (kind == "identities")
        {
            var gone = new List<Guid>();
            await using (var command = await session.CommandAsync(
                "update core.identities set deleted_at = $3 where data_source_id = $1 and deleted_at is null and last_seen_at < $2 returning id", ct,
                sourceId, startedAt, now))
            await using (var reader = await command.ExecuteReaderAsync(ct))
            {
                while (await reader.ReadAsync(ct))
                {
                    gone.Add(reader.GetGuid(0));
                }
            }

            await Closure.RemoveIdentitiesAsync(session, gone, now, ct);
            return gone.Count;
        }

        // A deleted root loses its rows when its turn in the queue comes.
        var deletedResources = new List<Guid>();
        await using (var command = await session.CommandAsync(
            "update core.resources set deleted_at = $3 where data_source_id = $1 and deleted_at is null and last_seen_at < $2 returning id", ct, sourceId, startedAt, now))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                deletedResources.Add(reader.GetGuid(0));
            }
        }

        await Graph.EffectiveAccessQueue.EnqueueAsync(session, deletedResources, Graph.EffectiveAccessQueue.Scan, now, ct);
        return deletedResources.Count;
    }

    /// <summary>
    /// Closes the current <c>has_permission</c> edges of every resource of the source whose permissions the scan did not send (§9.7.5).
    /// -1 when that would be more than 30% and more than 100 edges.
    /// </summary>
    private async Task<int> CloseUnseenPermissionsAsync(Guid sourceId, DateTimeOffset startedAt, CancellationToken ct)
    {
        const string Edges =
            """
            from core.edges e join core.resources r on r.id = e.to_id
            where e.kind = 'has_permission' and e.valid_to is null and r.data_source_id = $1
            """;
        var total = await session.ScalarAsync<long>($"select count(*) {Edges}", ct, sourceId);
        var unseen = await session.ScalarAsync<long>(
            $"select count(*) {Edges} and coalesce(r.permissions_seen_at, '-infinity') < $2", ct, sourceId, startedAt);
        if (unseen > 100 && unseen * 10 > total * 3)
        {
            return -1;
        }

        if (unseen == 0)
        {
            return 0;
        }

        var now = time.GetUtcNow();
        var resources = new HashSet<Guid>();
        await using (var command = await session.CommandAsync(
            $"""
            update core.edges set valid_to = $3 where id in (
                select e.id {Edges} and coalesce(r.permissions_seen_at, '-infinity') < $2)
            returning to_id
            """, ct, sourceId, startedAt, now))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                resources.Add(reader.GetGuid(0));
            }
        }

        await Graph.EffectiveAccessQueue.EnqueueWithRootsBelowAsync(session, resources, Graph.EffectiveAccessQueue.Scan, now, ct);
        return (int)unseen;
    }

    private async Task FinishAsync(Guid sourceId, Guid runId, string kind, DateTimeOffset startedAt, string status, bool complete, object? error, int deleted,
        string? counts, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var reported = counts is null ? new JsonObject() : JsonNode.Parse(counts)!.AsObject();
        var summary = new JsonObject
        {
            ["upserted"] = reported["upserted"]?.DeepClone() ?? reported["objects"]?.DeepClone() ?? 0,
            ["deleted"] = deleted,
            ["unchanged"] = reported["unchanged"]?.DeepClone() ?? 0,
        };
        await session.ExecuteAsync(
            "update core.scan_runs set status = $2, finished_at = $3, complete = $4, error = $5::jsonb, counts = $6::jsonb where id = $1", ct,
            runId, status, now, complete, error is null ? null : JsonSerializer.Serialize(error), summary.ToJsonString());
        session.Publish(CompletedEvent, new
        {
            scanRunId = runId,
            dataSourceId = sourceId,
            sourceKind = await SourceKindAsync(sourceId, ct),
            kind,
            status,
            complete,
            counts = summary,
            startedAt,
            finishedAt = now,
        }, "data_source", sourceId.ToString());
    }

    private Task<string?> SourceKindAsync(Guid sourceId, CancellationToken ct) =>
        session.ScalarAsync<string>("select kind from core.data_sources where id = $1", ct, sourceId);

    /// <summary>True when the batch belongs to a baseline scan: identity and permission events are not published for it (§6.1).</summary>
    public async Task<bool> IsBaselineAsync(Guid? scanRunId, CancellationToken ct) =>
        scanRunId is { } id && await session.ScalarAsync<string>("select trigger from core.scan_runs where id = $1", ct, id) == "baseline";
}

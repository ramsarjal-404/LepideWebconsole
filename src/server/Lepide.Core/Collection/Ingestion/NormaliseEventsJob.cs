using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Contracts.Auditing;
using Lepide.Contracts.Collection.V1;
using Lepide.Infrastructure.Data;
using Microsoft.Extensions.Logging;

namespace Lepide.Core.Collection.Ingestion;

/// <summary>
/// <c>core.ingestion.normalise_events</c> (core-collection.md §9.7.3, §7): the events lane of one source. <c>health</c> batches before
/// <c>events</c> batches, then by sequence; it never waits for a missing sequence. An acknowledged events batch is never discarded: a record
/// at fault is quarantined alone and the rest stored; any other failure rolls the batch back and retries it with a delay that doubles from
/// 1 to 30 minutes, without limit.
/// </summary>
public sealed class NormaliseEventsJob(TenantSession session, SourceHealth health, IdentityResolver identities, IAuditEventSink sink, ScanRuns scans,
    TimeProvider time, ILogger<NormaliseEventsJob> logger) : IngestionLane(session, health, time, logger)
{
    public override string Type => CollectorProtocolEndpoints.NormaliseEventsJob;

    protected override string Lane => "events";

    private static readonly string[] IdentityKinds = ["user", "group", "computer", "service_account"];

    protected override async Task<StagedBatch?> NextAsync(Guid sourceId, DateTimeOffset now, CancellationToken ct)
    {
        await using var command = await Session.CommandAsync(
            """
            select batch_id, stream, sequence, attempts, scan_run_id, received_at from core.ingestion_batches
            where data_source_id = $1 and status = 'staged' and stream in ('health', 'events') and stuck_reason is null
              and (next_attempt_at is null or next_attempt_at <= $2)
            order by case stream when 'health' then 0 else 1 end, sequence
            limit 1
            """, ct, sourceId, now);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct)
            ? new StagedBatch(reader.GetGuid(0), reader.GetString(1), reader.GetInt64(2), reader.GetInt32(3), reader.IsDBNull(4) ? null : reader.GetGuid(4),
                reader.GetFieldValue<DateTimeOffset>(5))
            : null;
    }

    protected override async Task<JsonObject> ProcessAsync(Guid sourceId, StagedBatch batch, BatchPayload payload, CancellationToken ct)
    {
        var now = Time.GetUtcNow();
        var result = batch.Stream == "health" ? await HealthAsync(sourceId, payload, now, ct) : await EventsAsync(sourceId, batch, payload, now, ct);
        await Session.ExecuteAsync(
            "update core.ingestion_batches set status = 'processed', processed_at = $2, quarantined_count = $3, error = null where batch_id = $1", ct,
            batch.BatchId, now, result["quarantined"]?.GetValue<int>() ?? 0);
        await Session.ExecuteAsync("delete from core.ingestion_batch_payloads where batch_id = $1", ct, batch.BatchId);
        return result;
    }

    /// <summary>Not the data's fault: retried with a delay doubling from 1 to 30 minutes, without limit; after three failures in a row
    /// <c>ingestion_failed</c> is raised and stays until the batch is processed. The batch stays staged.</summary>
    protected override async Task FailedAsync(Guid sourceId, StagedBatch batch, Exception error, DateTimeOffset now, CancellationToken ct)
    {
        var attempts = batch.Attempts + 1;
        var delay = TimeSpan.FromMinutes(Math.Min(30, Math.Pow(2, Math.Min(attempts - 1, 5))));
        await Session.ExecuteAsync(
            "update core.ingestion_batches set attempts = $2, next_attempt_at = $3, error = $4::jsonb where batch_id = $1", ct,
            batch.BatchId, attempts, now + delay, JsonSerializer.Serialize(new { category = error.GetType().Name, message = Describe(error), at = now }));
        if (attempts >= 3)
        {
            await Health.RaiseAsync(sourceId, "ingestion_failed", "error",
                $"Batch {batch.Sequence} of stream {batch.Stream} has failed {attempts} times. It is kept and retried.", "server",
                new JsonObject { ["batchId"] = batch.BatchId.ToString(), ["attempts"] = attempts }, batch.BatchId.ToString(), ct: ct);
        }
    }

    private async Task<JsonObject> HealthAsync(Guid sourceId, BatchPayload payload, DateTimeOffset now, CancellationToken ct)
    {
        var applied = 0;
        var ignored = 0;
        foreach (var line in payload.Lines)
        {
            var record = BatchPayload.Read<HealthRecordV1>(line);
            if (record?.Kind is not { Length: > 0 } kind)
            {
                ignored++;
                continue;
            }

            var at = record.ObservedAt ?? now;
            if (kind is "scan_started" or "scan_progress" or "scan_finished")
            {
                if (await scans.MarkerAsync(sourceId, record, at, ct))
                {
                    applied++;
                }
                else
                {
                    ignored++;
                }

                continue;
            }

            var data = new JsonObject();
            if (record.GapFrom is { } from)
            {
                data["gapFrom"] = from;
            }

            if (record.GapTo is { } to)
            {
                data["gapTo"] = to;
            }

            if (record.Host is { } host)
            {
                data["host"] = host;
            }

            var severity = record.Severity is "info" or "warning" or "error" ? record.Severity : "warning";
            switch (record.State)
            {
                case "raised":
                    await Health.RaiseAsync(sourceId, kind, severity, record.Detail ?? kind, "collector", data, record.OccurrenceKey ?? "", at, ct);
                    break;
                case "cleared":
                    await Health.ClearAsync(sourceId, kind, record.OccurrenceKey ?? "", ct: ct);
                    break;
                case "notice":
                    await Health.NoticeAsync(sourceId, kind, record.Detail ?? kind, "collector", data, at, ct);
                    break;
                default:
                    ignored++;
                    continue;
            }

            applied++;
        }

        return new JsonObject { ["status"] = "processed", ["applied"] = applied, ["ignored"] = ignored, ["quarantined"] = 0 };
    }

    private async Task<JsonObject> EventsAsync(Guid sourceId, StagedBatch batch, BatchPayload payload, DateTimeOffset now, CancellationToken ct)
    {
        var aheadLimit = now.AddMonths(1);
        var quarantine = new List<(int Ordinal, string Reason, JsonObject Detail)>();
        var records = new List<AuditEventRecord>();
        var ordinals = new List<int>();

        for (var i = 0; i < payload.Lines.Count; i++)
        {
            var ordinal = i + 1;
            var record = BatchPayload.Read<EventRecordV1>(payload.Lines[i]);
            if (record is null)
            {
                quarantine.Add((ordinal, "schema_invalid", new JsonObject { ["message"] = "The record is not valid JSON of the events schema." }));
                continue;
            }

            if (string.IsNullOrEmpty(record.DedupeKey) || record.OccurredAt is null)
            {
                quarantine.Add((ordinal, "missing_key", new JsonObject { ["message"] = "The record has no dedupeKey or occurredAt." }));
                continue;
            }

            if (string.IsNullOrEmpty(record.Category) || string.IsNullOrEmpty(record.Operation) || string.IsNullOrEmpty(record.Outcome))
            {
                quarantine.Add((ordinal, "schema_invalid", new JsonObject { ["message"] = "The record has no category, operation or outcome." }));
                continue;
            }

            if (record.OccurredAt.Value > aheadLimit)
            {
                quarantine.Add((ordinal, "time_in_future", new JsonObject { ["occurredAt"] = record.OccurredAt.Value }));
                continue;
            }

            records.Add(await ToAuditEventAsync(sourceId, record, now, ct));
            ordinals.Add(ordinal);
        }

        var outcomes = records.Count == 0 ? [] : await sink.AppendAsync(records, ct);
        var stored = 0;
        var duplicates = 0;
        var tooOld = 0;
        for (var i = 0; i < outcomes.Count; i++)
        {
            switch (outcomes[i].Status)
            {
                case "stored":
                    stored++;
                    break;
                case "duplicate":
                    duplicates++;
                    break;
                case "older_than_retention":
                    tooOld++;
                    break;
                default:
                    quarantine.Add((ordinals[i], "sink_refused",
                        new JsonObject { ["reason"] = outcomes[i].Reason, ["field"] = outcomes[i].Field, ["message"] = "The audit store refused the record." }));
                    break;
            }
        }

        // A successful logon moves the account's last logon forward, never back.
        foreach (var r in records.Where((r, i) => r is { Category: "logon", Operation: "logon", Outcome: "success" } && r.ActorIdentityId is not null
                                                  && outcomes[i].Status is "stored"))
        {
            await Session.ExecuteAsync(
                "update core.identities set last_logon_at = $2 where id = $1 and (last_logon_at is null or last_logon_at < $2)", ct,
                r.ActorIdentityId, r.OccurredAt);
        }

        foreach (var (ordinal, reason, detail) in quarantine)
        {
            await Session.ExecuteAsync(
                """
                insert into core.ingestion_quarantine (id, batch_id, data_source_id, stream, ordinal, raw_record, reason, detail, quarantined_at)
                values ($1, $2, $3, 'events', $4, $5, $6, $7::jsonb, $8)
                on conflict (batch_id, ordinal) do nothing
                """, ct, Guid.CreateVersion7(), batch.BatchId, sourceId, ordinal, payload.Lines[ordinal - 1], reason, detail.ToJsonString(), now);
        }

        if (quarantine.Count > 0)
        {
            var held = await Session.ScalarAsync<long>(
                "select count(*) from core.ingestion_quarantine where data_source_id = $1 and reprocessed_at is null and reprocess_outcome is null", ct, sourceId);
            await Health.RaiseAsync(sourceId, "events_quarantined", "warning", $"{held} events could not be read and were set aside.", "server",
                new JsonObject { ["count"] = held }, ct: ct);
        }

        if (tooOld > 0)
        {
            await Health.NoticeAsync(sourceId, "events_older_than_retention", $"{tooOld} events older than the retention period were not stored.", "server",
                new JsonObject { ["count"] = tooOld, ["batchId"] = batch.BatchId.ToString() }, ct: ct);
        }

        return new JsonObject
        {
            ["status"] = "processed",
            ["stored"] = stored,
            ["duplicates"] = duplicates,
            ["olderThanRetention"] = tooOld,
            ["quarantined"] = quarantine.Count,
        };
    }

    /// <summary>
    /// Resolves actor, target and member to identity and resource IDs (§9.7.3 step 5). An actor known only by SID gets its placeholder; a
    /// directory target not collected yet gets a stub row; a file-server target that is not a resource keeps its path only.
    /// </summary>
    private async Task<AuditEventRecord> ToAuditEventAsync(Guid sourceId, EventRecordV1 r, DateTimeOffset now, CancellationToken ct)
    {
        var occurred = r.OccurredAt!.Value;
        var actorId = r.Actor is null ? null : await identities.ResolveAsync(sourceId, r.Actor.SourceKey, r.Actor.Sid, occurred, ct);

        Guid? targetIdentity = null;
        Guid? targetResource = null;
        if (r.Target is { } target)
        {
            if (target.Kind is not null && IdentityKinds.Contains(target.Kind))
            {
                targetIdentity = await identities.ResolveAsync(sourceId, target.SourceKey, target.Sid, occurred, ct);
                if (targetIdentity is null && !string.IsNullOrEmpty(target.SourceKey))
                {
                    targetIdentity = await identities.StubAsync(sourceId, target.SourceKey, target.Kind, target.Sid, target.Name ?? target.SourceKey, occurred, ct);
                }
            }
            else if (!string.IsNullOrEmpty(target.SourceKey))
            {
                targetResource = await Session.ScalarAsync<Guid?>(
                    "select id from core.resources where data_source_id = $1 and source_key = $2", ct, sourceId, target.SourceKey);
            }
            else if (target.Kind == "file" && !string.IsNullOrEmpty(target.Path))
            {
                // A file is a resource only when a module registered it (§9.9.3 step 3); the collector does not know, so it is found by path.
                targetResource = await Session.ScalarAsync<Guid?>(
                    "select id from core.resources where data_source_id = $1 and kind = 'file' and lower(path) = lower($2) and deleted_at is null limit 1", ct,
                    sourceId, target.Path);
            }
        }

        var extra = r.Extra;
        if (r.Target is { Kind: "file" or "folder" } fileTarget && await FolderOfAsync(sourceId, fileTarget, targetResource, ct) is { } folder)
        {
            // The nearest registered folder, so that reports can ask for everything under a folder without a path scan (§9.9.5).
            extra = r.Extra?.DeepClone().AsObject() ?? [];
            extra["folderResourceId"] = folder.ToString();
        }

        return new AuditEventRecord
        {
            DataSourceId = sourceId,
            OccurredAt = occurred,
            Category = r.Category!,
            Operation = r.Operation!,
            Outcome = r.Outcome!,
            DedupeKey = r.DedupeKey!,
            ActorIdentityId = actorId,
            ActorName = r.Actor?.Name,
            TargetKind = r.Target?.Kind,
            TargetIdentityId = targetIdentity,
            TargetResourceId = targetResource,
            TargetPath = r.Target?.Path,
            TargetClass = r.Target?.Class,
            Changes = (r.What ?? []).Where(w => w.Attribute is not null).Select(w => new AuditEventChange(w.Attribute!, Text(w.Old), Text(w.New))).ToList(),
            Extra = extra,
            SourceRecords = r.SourceRecords ?? [],
            WhereHost = r.WhereHost,
            FromHost = r.FromHost,
            FromIp = r.FromIp,
            SourceEventId = r.SourceEventId,
            MemberIdentityId = await MemberAsync(sourceId, r, occurred, ct),
        };
    }

    /// <summary>A folder target's own resource, else the folder or share with the longest path that the target's path is under.</summary>
    private async Task<Guid?> FolderOfAsync(Guid sourceId, EventTarget target, Guid? targetResource, CancellationToken ct)
    {
        if (target.Kind == "folder" && targetResource is { } own)
        {
            return own;
        }

        if (string.IsNullOrEmpty(target.Path))
        {
            return null;
        }

        return await Session.ScalarAsync<Guid?>(
            """
            select id from core.resources
            where data_source_id = $1 and kind in ('folder', 'share') and deleted_at is null and length($2) > length(path)
              and lower(left($2, length(path) + 1)) = lower(path) || '\'
            order by length(path) desc, kind = 'folder' desc
            limit 1
            """, ct, sourceId, target.Path);
    }

    /// <summary>The member of an <c>add_member</c> or <c>remove_member</c>: <c>extra.member</c> when the connector names it, else the
    /// distinguished name in the <c>member</c> change, looked up in the source.</summary>
    private async Task<Guid?> MemberAsync(Guid sourceId, EventRecordV1 r, DateTimeOffset occurred, CancellationToken ct)
    {
        if (r.Operation is not ("add_member" or "remove_member"))
        {
            return null;
        }

        if (r.Extra?["member"] is JsonObject member)
        {
            var key = member["sourceKey"]?.GetValue<string>();
            var sid = member["sid"]?.GetValue<string>();
            if (await identities.ResolveAsync(sourceId, key, sid, occurred, ct) is { } resolved)
            {
                return resolved;
            }
        }

        var dn = r.What?.FirstOrDefault(w => string.Equals(w.Attribute, "member", StringComparison.OrdinalIgnoreCase)) is { } change
            ? Text(change.New) ?? Text(change.Old)
            : null;
        return dn is null
            ? null
            : await Session.ScalarAsync<Guid?>(
                "select id from core.identities where data_source_id = $1 and lower(distinguished_name) = lower($2) and deleted_at is null limit 1", ct,
                sourceId, dn);
    }

    private static string? Text(JsonNode? node) => node switch
    {
        null => null,
        JsonValue v when v.TryGetValue<string>(out var s) => s,
        _ => node.ToJsonString(),
    };
}

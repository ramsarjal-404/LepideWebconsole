using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Infrastructure.Data;

namespace Lepide.Core.Collection.Ingestion;

/// <summary>
/// Raises and clears a source's health events (core-collection.md §9.12) in the session's open transaction, and publishes
/// <c>core.source_health_event.raised.v1</c> / <c>.cleared.v1</c>. One open event per (source, kind, occurrence key).
/// </summary>
public sealed class SourceHealth(TenantSession session, TimeProvider time)
{
    public const string RaisedEvent = "core.source_health_event.raised.v1";
    public const string ClearedEvent = "core.source_health_event.cleared.v1";

    /// <summary>Raises the event, or updates the detail of the one already open. Publishes only when it is newly raised.</summary>
    public async Task RaiseAsync(Guid sourceId, string kind, string severity, string detail, string raisedBy, JsonObject? data = null,
        string occurrenceKey = "", DateTimeOffset? at = null, CancellationToken ct = default)
    {
        var now = at ?? time.GetUtcNow();
        await using var command = await session.CommandAsync(
            """
            insert into core.source_health_events (id, data_source_id, kind, severity, raised_by, occurrence_key, detail, data, raised_at)
            values ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9)
            on conflict (data_source_id, kind, occurrence_key) where cleared_at is null
            do update set severity = excluded.severity, detail = excluded.detail, data = excluded.data
            returning id, (xmax = 0)
            """, ct, Guid.CreateVersion7(), sourceId, kind, severity, raisedBy, occurrenceKey, detail, data?.ToJsonString(), now);
        Guid id;
        bool inserted;
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            await reader.ReadAsync(ct);
            (id, inserted) = (reader.GetGuid(0), reader.GetBoolean(1));
        }

        if (inserted)
        {
            await PublishAsync(RaisedEvent, id, sourceId, kind, severity, detail, now, null, null, data, ct);
        }
    }

    /// <summary>An information note: stored raised and cleared at once, so it shows in the history and changes no status.</summary>
    public async Task NoticeAsync(Guid sourceId, string kind, string detail, string raisedBy, JsonObject? data = null, DateTimeOffset? at = null,
        CancellationToken ct = default)
    {
        var now = at ?? time.GetUtcNow();
        var id = Guid.CreateVersion7();
        await session.ExecuteAsync(
            """
            insert into core.source_health_events (id, data_source_id, kind, severity, raised_by, occurrence_key, detail, data, raised_at, cleared_at, cleared_reason)
            values ($1, $2, $3, 'info', $4, $1::text, $5, $6::jsonb, $7, $7, 'condition_ended')
            """, ct, id, sourceId, kind, raisedBy, detail, data?.ToJsonString(), now);
        await PublishAsync(RaisedEvent, id, sourceId, kind, "info", detail, now, null, null, data, ct);
    }

    /// <summary>Clears the open event of that kind and occurrence key, if there is one.</summary>
    public async Task ClearAsync(Guid sourceId, string kind, string occurrenceKey = "", string reason = "condition_ended", CancellationToken ct = default)
    {
        var now = time.GetUtcNow();
        await using var command = await session.CommandAsync(
            """
            update core.source_health_events set cleared_at = $4, cleared_reason = $5
            where data_source_id = $1 and kind = $2 and occurrence_key = $3 and cleared_at is null
            returning id, severity, detail, raised_at
            """, ct, sourceId, kind, occurrenceKey, now, reason);
        var cleared = new List<(Guid Id, string Severity, string? Detail, DateTimeOffset RaisedAt)>();
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                cleared.Add((reader.GetGuid(0), reader.GetString(1), reader.IsDBNull(2) ? null : reader.GetString(2), reader.GetFieldValue<DateTimeOffset>(3)));
            }
        }

        foreach (var (id, severity, detail, raisedAt) in cleared)
        {
            await PublishAsync(ClearedEvent, id, sourceId, kind, severity, detail, raisedAt, now, reason, null, ct);
        }
    }

    /// <summary>Clears every open event of the source (§9.12 stop: <c>stopped_by_user</c>; removal: <c>source_removed</c>).</summary>
    public async Task ClearAllAsync(Guid sourceId, string reason, CancellationToken ct = default)
    {
        var open = new List<(string Kind, string Key)>();
        await using (var command = await session.CommandAsync("select kind, occurrence_key from core.source_health_events where data_source_id = $1 and cleared_at is null", ct, sourceId))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                open.Add((reader.GetString(0), reader.GetString(1)));
            }
        }

        foreach (var (kind, key) in open)
        {
            await ClearAsync(sourceId, kind, key, reason, ct);
        }
    }

    private async Task PublishAsync(string type, Guid id, Guid sourceId, string kind, string severity, string? detail, DateTimeOffset raisedAt,
        DateTimeOffset? clearedAt, string? clearedReason, JsonObject? data, CancellationToken ct)
    {
        string? sourceKind = null, sourceName = null;
        await using (var command = await session.CommandAsync("select kind, name from core.data_sources where id = $1", ct, sourceId))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            if (await reader.ReadAsync(ct))
            {
                (sourceKind, sourceName) = (reader.GetString(0), reader.GetString(1));
            }
        }

        var payload = new Dictionary<string, object?>
        {
            ["healthEventId"] = id,
            ["dataSourceId"] = sourceId,
            ["sourceKind"] = sourceKind,
            ["sourceName"] = sourceName,
            ["kind"] = kind,
            ["severity"] = severity,
            ["detail"] = detail,
            ["raisedAt"] = raisedAt,
            ["clearedAt"] = clearedAt,
            ["clearedReason"] = clearedReason,
        };
        if (kind == "events_missed" && data is not null)
        {
            payload["gapFrom"] = data["gapFrom"]?.DeepClone();
            payload["gapTo"] = data["gapTo"]?.DeepClone();
            payload["host"] = data["host"]?.DeepClone();
        }

        session.Publish(type, JsonSerializer.SerializeToElement(payload), "data_source", sourceId.ToString());
    }
}

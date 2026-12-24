using System.Text.Json.Nodes;
using Lepide.Contracts;
using Lepide.Contracts.Platform;
using Lepide.Core.Collection.Ingestion;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Hosting;
using Lepide.Packaging;

namespace Lepide.Core.Collection;

/// <summary>
/// <c>core.source.evaluate_health</c> (core-collection.md §7, §9.12), every 60 seconds. First marks a collector <c>offline</c> when it has not
/// sent a heartbeat for 180 seconds; then, for every source that is not stopped, raises and clears the events that follow from what the
/// collector last reported, and sets the status by the §9.12 order: stopped, failed, configuring, degraded, healthy.
/// </summary>
public sealed class SourceHealthJob(TenantSession session, SourceHealth health, CollectorUpdates updates, TimeProvider time) : IJobHandler
{
    public const string JobType = "core.source.evaluate_health";

    /// <summary>How long a collector may stay silent before it is <c>offline</c> (§9.3).</summary>
    public static readonly TimeSpan OfflineAfter = TimeSpan.FromSeconds(180);

    public string Type => JobType;

    public string Module => ModuleNames.Core;

    private sealed record Source(Guid Id, string Name, string Status, string? Detail, Guid CollectorId, string CollectorName, string CollectorStatus,
        DateTimeOffset? LastHeartbeat, long? BufferBytes, long? BufferLimit, bool Tamper, string? State, string? StateDetail, int UnreachableBeats, string Account,
        bool BaselineRunning, string? CollectorVersion);

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        await session.BeginAsync(ct);
        var offline = await MarkOfflineAsync(now, ct);
        var (timedOut, requested) = await updates.SweepAsync(ct);
        var changed = 0;
        foreach (var source in await LoadAsync(ct))
        {
            if (await EvaluateAsync(source, now, ct))
            {
                changed++;
            }
        }

        await session.CommitAsync(ct);
        return new JsonObject { ["collectorsOffline"] = offline, ["sourcesChanged"] = changed, ["updatesTimedOut"] = timedOut, ["updatesRequested"] = requested };
    }

    private async Task<int> MarkOfflineAsync(DateTimeOffset now, CancellationToken ct)
    {
        var silent = new List<Guid>();
        await using (var command = await session.CommandAsync(
            "update core.collectors set status = 'offline', updated_at = $2 where status = 'online' and last_heartbeat_at < $1 returning id", ct, now - OfflineAfter, now))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                silent.Add(reader.GetGuid(0));
            }
        }

        foreach (var id in silent)
        {
            session.Publish("core.collector.status_changed.v1", new { collectorId = id, status = "offline", previous = "online" }, "collector", id.ToString());
        }

        return silent.Count;
    }

    private async Task<List<Source>> LoadAsync(CancellationToken ct)
    {
        var sources = new List<Source>();
        await using var command = await session.CommandAsync(
            """
            select s.id, s.name, s.status, s.status_detail, c.id, c.name, c.status, c.last_heartbeat_at, c.buffer_bytes, c.buffer_limit_bytes, c.tamper_suspected,
                   s.collector_state, s.collector_state_detail, s.unreachable_beats, coalesce(d.account_upn, f.account_upn, ''),
                   exists (select 1 from core.scan_runs r where r.data_source_id = s.id and r.trigger = 'baseline' and r.status in ('queued', 'running')),
                   c.version
            from core.data_sources s
            join core.collectors c on c.id = s.collector_id
            left join core.directory_domains d on d.data_source_id = s.id
            left join core.file_servers f on f.data_source_id = s.id
            where s.removed_at is null and s.status <> 'stopped' and c.status <> 'revoked'
            order by s.created_at
            """, ct);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            sources.Add(new Source(reader.GetGuid(0), reader.GetString(1), reader.GetString(2), reader.IsDBNull(3) ? null : reader.GetString(3), reader.GetGuid(4),
                reader.GetString(5), reader.GetString(6), reader.IsDBNull(7) ? null : reader.GetFieldValue<DateTimeOffset>(7), reader.IsDBNull(8) ? null : reader.GetInt64(8),
                reader.IsDBNull(9) ? null : reader.GetInt64(9), reader.GetBoolean(10), reader.IsDBNull(11) ? null : reader.GetString(11),
                reader.IsDBNull(12) ? null : reader.GetString(12), reader.GetInt32(13), reader.GetString(14), reader.GetBoolean(15),
                reader.IsDBNull(16) ? null : reader.GetString(16)));
        }

        return sources;
    }

    private async Task<bool> EvaluateAsync(Source s, DateTimeOffset now, CancellationToken ct)
    {
        // collection_stopped: the collector is offline, the source was unreachable for 5 heartbeats, or the buffer is full.
        var stopped = s.CollectorStatus == "offline"
            ? $"The collector {s.CollectorName} has not reported since {s.LastHeartbeat?.UtcDateTime:yyyy-MM-dd HH:mm} UTC."
            : s.UnreachableBeats >= 5
                ? $"{s.StateDetail ?? "The domain controller"} cannot be reached from {s.CollectorName}."
                : s.State == "paused_buffer_full" ? "The collector's buffer is full." : null;
        await SetAsync(s.Id, "collection_stopped", "error", stopped, ct);

        var online = s.CollectorStatus != "offline";
        if (online)
        {
            // The state is the collector's latest word; while it is silent the old state is kept, so a fault is not forgotten.
            var credential = s.State switch
            {
                "credential_rejected" => $"{s.Name} rejected the account {s.Account}.",
                "access_denied" => $"The account {s.Account} no longer has the rights it needs: {s.StateDetail ?? "read access"}.",
                _ => null,
            };
            if (credential is not null)
            {
                await SetAsync(s.Id, "credential_failed", "error", credential, ct);
            }
            else if (s.State == "collecting")
            {
                await SetAsync(s.Id, "credential_failed", "error", null, ct);
            }
        }

        await SetAsync(s.Id, "collector_tamper_suspected", "error", s.Tamper ? $"The collector {s.CollectorName} failed its integrity check." : null, ct);

        await SetAsync(s.Id, "collector_update_required", "warning", ProductVersions.IsAccepted(s.CollectorVersion, ProductVersion.Current)
            ? null : $"The collector {s.CollectorName} must be updated to {ProductVersion.Current}.", ct);

        // buffer_high: raised above 80%, cleared below 70%; in between it keeps whatever it was.
        if (s.BufferBytes is { } bytes && s.BufferLimit is > 0 and var limit)
        {
            var percent = (int)(bytes * 100 / limit);
            if (percent >= 80)
            {
                await SetAsync(s.Id, "buffer_high", "warning", $"The collector's buffer is {percent}% full.", ct);
            }
            else if (percent < 70)
            {
                await SetAsync(s.Id, "buffer_high", "warning", null, ct);
            }
        }

        string? worst = null, detail = null;
        await using (var command = await session.CommandAsync(
            """
            select severity, detail from core.source_health_events where data_source_id = $1 and cleared_at is null and severity in ('error', 'warning')
            order by (severity = 'error') desc, raised_at desc limit 1
            """, ct, s.Id))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            if (await reader.ReadAsync(ct))
            {
                (worst, detail) = (reader.GetString(0), reader.IsDBNull(1) ? null : reader.GetString(1));
            }
        }

        var status = worst == "error" ? "failed"
            : s.State is null or "starting" or "configuring" || s.BaselineRunning ? "configuring"
            : worst == "warning" ? "degraded" : "healthy";
        if (status == s.Status && detail == s.Detail)
        {
            return false;
        }

        await session.ExecuteAsync("update core.data_sources set status = $2, status_detail = $3, updated_at = $4, version = version + 1 where id = $1", ct, s.Id, status, detail, now);
        session.Publish("core.data_source.health_changed.v1", new { dataSourceId = s.Id, status, previous = s.Status, detail }, "data_source", s.Id.ToString());
        return true;
    }

    /// <summary>Raises the event with this detail, or clears it when there is none.</summary>
    private Task SetAsync(Guid id, string kind, string severity, string? detail, CancellationToken ct) =>
        detail is null ? health.ClearAsync(id, kind, "", "condition_ended", ct) : health.RaiseAsync(id, kind, severity, detail, "server", ct: ct);
}

using System.Text.Json.Nodes;
using Lepide.Contracts;
using Lepide.Contracts.Platform;
using Lepide.Core.Collection.Commands;
using Lepide.Core.Settings;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Hosting;
using Lepide.Packaging;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Core.Collection;

/// <summary>Why an update was not asked for: an error code and a sentence. Null code: it was.</summary>
public sealed record UpdateRefusal(string Code, string Detail);

/// <summary>
/// The server's side of a collector's self-update (core-collection.md §9.5). An update goes from <c>requested</c> to <c>installing</c>, and ends when a
/// heartbeat carries the new version, when the collector says it failed, or after <see cref="TimeLimit"/> without either. Every method works in the
/// caller's transaction. The scheduler is taken when it is used: it knows every job, and two jobs use this class.
/// </summary>
public sealed class CollectorUpdates(TenantSession session, CollectorPackages packages, IServiceProvider services, ISettings settings, TimeProvider time)
{
    public static readonly TimeSpan TimeLimit = TimeSpan.FromMinutes(15);

    private const string Offline = "The collector is offline.";
    private const string UpToDate = "The collector is already up to date.";

    /// <summary>Asks a collector to update itself: records it and queues the job that sends the command. Returns the job, or why not.</summary>
    public async Task<(Guid? JobId, UpdateRefusal? Refusal)> RequestAsync(Guid collectorId, string askedBy, CancellationToken ct)
    {
        var row = await session.ScalarAsync<string>(
            "select status || '|' || is_central::text || '|' || update_status || '|' || coalesce(version, '') || '|' || name from core.collectors where id = $1 for update", ct, collectorId);
        if (row is null)
        {
            return (null, new UpdateRefusal("not_found.collector", "This collector no longer exists."));
        }

        var parts = row.Split('|', 5);
        var (status, central, updating, version, name) = (parts[0], parts[1] == "true", parts[2], parts[3], parts[4]);
        var refusal = central ? "The server's own collector is updated with the server."
            : status != "online" ? Offline
            : !ProductVersions.IsOlder(version, ProductVersion.Current) ? UpToDate
            : updating is "requested" or "installing" ? "The collector is already being updated." : null;
        if (refusal is not null)
        {
            return (null, new UpdateRefusal("conflict.state", refusal));
        }

        if (await packages.CurrentAsync(ct) is null)
        {
            return (null, new UpdateRefusal("not_found.collector_installer",
                "The collector installer is not on this server, or is damaged. Repair the Lepide server installation to put it back."));
        }

        await session.ExecuteAsync(
            """
            update core.collectors set desired_version = $2, update_status = 'requested', update_error = null, update_requested_at = $3, updated_at = $3,
                row_version = row_version + 1
            where id = $1
            """, ct, collectorId, ProductVersion.Current, time.GetUtcNow());
        await SetAgentAsync(collectorId, "updating", null, ct);
        session.Append(new AuditEntry("core.collector.update_requested", $"{askedBy} asked the collector {name} to update to {ProductVersion.Current}",
            TargetKind: "collector", TargetId: collectorId.ToString(), TargetName: name, Details: new JsonObject { ["fromVersion"] = version, ["toVersion"] = ProductVersion.Current }));
        return (await services.GetRequiredService<IJobScheduler>().EnqueueAsync(CollectorUpdateJob.JobType, new JsonObject { ["collectorId"] = collectorId.ToString() }, $"update:{collectorId}", ct), null);
    }

    /// <summary>What a heartbeat says about an update. <paramref name="previous"/> is the version the collector reported before this one.</summary>
    public async Task OnHeartbeatAsync(Guid collectorId, string? previous, string? version, HeartbeatUpdate? report, CancellationToken ct)
    {
        var row = await session.ScalarAsync<string>("select update_status || '|' || desired_version from core.collectors where id = $1 and update_status <> 'none'", ct, collectorId);
        if (row is null)
        {
            return;
        }

        var (status, desired) = (row.Split('|')[0], row.Split('|')[1]);
        if (ProductVersions.Parse(version) is not null && !ProductVersions.IsOlder(version, desired))
        {
            // Also after a failure was recorded: a late or a manual installation counts.
            await session.ExecuteAsync(
                "update core.collectors set update_status = 'none', update_error = null, desired_version = null, update_requested_at = null, row_version = row_version + 1 where id = $1", ct, collectorId);
            await SetAgentAsync(collectorId, "installed", null, ct);
            await FinishedAsync(collectorId, previous, version!, null, null, ct);
        }
        else if (report?.Status == "failed")
        {
            await FailAsync(collectorId, report.Error, ct);
        }
        else if (report?.Status == "installing" && status == "requested")
        {
            await session.ExecuteAsync("update core.collectors set update_status = 'installing', row_version = row_version + 1 where id = $1", ct, collectorId);
        }
    }

    /// <summary>Ends an update that is under way as failed. Does nothing when none is.</summary>
    public async Task<bool> FailAsync(Guid collectorId, string? reported, CancellationToken ct)
    {
        var (code, detail) = Reason(reported);
        var row = await session.ScalarAsync<string>(
            """
            update core.collectors set update_status = 'failed', update_error = $2, update_requested_at = null, row_version = row_version + 1
            where id = $1 and update_status in ('requested', 'installing')
            returning coalesce(version, '') || '|' || desired_version
            """, ct, collectorId, code);
        if (row is null)
        {
            return false;
        }

        await SetAgentAsync(collectorId, "update_failed", detail, ct);
        await FinishedAsync(collectorId, row.Split('|')[0], row.Split('|')[1], code, detail, ct);
        return true;
    }

    /// <summary>
    /// Every minute with the health check: ends updates that had no answer in time, and, when the tenant chose it, asks every online collector that is
    /// behind. A collector whose update to this version failed is not asked again by itself.
    /// </summary>
    public async Task<(int TimedOut, int Requested)> SweepAsync(CancellationToken ct)
    {
        var (late, asked) = (0, 0);
        foreach (var id in await IdsAsync("select id from core.collectors where update_status in ('requested', 'installing') and update_requested_at <= $1", ct, time.GetUtcNow() - TimeLimit))
        {
            late += await FailAsync(id, "update.timed_out", ct) ? 1 : 0;
        }

        var chosen = await settings.GetAsync<JsonObject>(CoreSettings.CollectorsSettings, ct);
        if (chosen?["autoUpdate"]?.GetValue<bool>() != true)
        {
            return (late, asked);
        }

        foreach (var id in await IdsAsync(
            "select id from core.collectors where status = 'online' and not is_central and (update_status = 'none' or (update_status = 'failed' and desired_version <> $1))", ct, ProductVersion.Current))
        {
            asked += (await RequestAsync(id, "The server", ct)).JobId is null ? 0 : 1;
        }

        return (late, asked);
    }

    /// <summary>The stored code and the sentence people read. What a collector sends is only ever matched, never repeated.</summary>
    public static (string Code, string Detail) Reason(string? reported)
    {
        var parts = (reported ?? "").Split(':', 2);
        return parts[0] switch
        {
            "update.package_rejected" => (parts[0], "The collector refused the update package: its size, hash or signature is wrong. Repair the Lepide server installation and try again."),
            "update.installer_failed" when parts.Length == 2 && int.TryParse(parts[1], out var exit) =>
                ($"{parts[0]}:{exit}", $"Windows Installer could not install the update (error {exit}). The previous version is still running."),
            "update.timed_out" => (parts[0], "The collector did not report the new version within 15 minutes. Check the Lepide Collector service on its computer."),
            "update.updater_failed" => (parts[0], "The update could not be started on the collector's computer. Install the new version there by hand."),
            "update.download_failed" => (parts[0], "The collector could not download the update package. Try again."),
            _ => ("update.failed", "The collector could not install the update."),
        };
    }

    /// <summary>The file servers this collector reads show the update as their agent's status (screen §2.2).</summary>
    private Task SetAgentAsync(Guid collectorId, string status, string? detail, CancellationToken ct) => session.ExecuteAsync(
        """
        update core.file_servers f set agent_status = $2, agent_status_detail = $3 from core.data_sources s
        where s.id = f.data_source_id and s.collector_id = $1 and f.agent_status in ('installed', 'updating', 'update_failed')
        """, ct, collectorId, status, detail);

    private async Task FinishedAsync(Guid collectorId, string? from, string to, string? error, string? detail, CancellationToken ct)
    {
        var name = await session.ScalarAsync<string>("select name from core.collectors where id = $1", ct, collectorId);
        var succeeded = error is null;
        session.Append(new AuditEntry(succeeded ? "core.collector.updated" : "core.collector.update_failed",
            succeeded ? $"Collector {name} was updated to {to}" : $"Collector {name} could not be updated to {to}", TargetKind: "collector", TargetId: collectorId.ToString(),
            TargetName: name, Actor: AuditActor.Service("Collector"), Details: new JsonObject { ["fromVersion"] = from, ["toVersion"] = to, ["error"] = error }));
        session.Publish("core.collector.update_finished.v1",
            new { collectorId, collectorName = name, fromVersion = from, toVersion = to, outcome = succeeded ? "succeeded" : "failed", error, detail }, "collector", collectorId.ToString());
    }

    private async Task<List<Guid>> IdsAsync(string sql, CancellationToken ct, params object[] values)
    {
        var ids = new List<Guid>();
        await using var command = await session.CommandAsync(sql, ct, values);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            ids.Add(reader.GetGuid(0));
        }

        return ids;
    }
}

/// <summary>Sends the <c>update</c> command (§9.3: version, sha256, sizeBytes). What becomes of it is in the collector's <c>updateStatus</c>.</summary>
public sealed class CollectorUpdateJob(TenantSession session, CollectorCommandQueue queue, CollectorPackages packages, CollectorUpdates updates) : IJobHandler
{
    public const string JobType = "core.collector.update";

    public string Type => JobType;

    public string Module => ModuleNames.Core;

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
    {
        var id = Guid.Parse(context.Payload!["collectorId"]!.GetValue<string>());
        await session.BeginAsync(ct);
        var desired = await session.ScalarAsync<string>("select desired_version from core.collectors where id = $1 and update_status = 'requested' for update", ct, id);
        if (desired is null)
        {
            await session.RollbackAsync(ct);
            return new JsonObject { ["sent"] = false };
        }

        if (await packages.CurrentAsync(ct) is not { } package || package.Manifest.Version != desired)
        {
            await updates.FailAsync(id, "update.package_rejected", ct);
            await session.CommitAsync(ct);
            return new JsonObject { ["sent"] = false };
        }

        await queue.EnqueueAsync(id, null, "update", new JsonObject
        {
            ["version"] = desired, ["sha256"] = package.Manifest.Sha256, ["sizeBytes"] = package.Manifest.SizeBytes,
        }, null, ct);
        await session.CommitAsync(ct);
        return new JsonObject { ["sent"] = true };
    }
}

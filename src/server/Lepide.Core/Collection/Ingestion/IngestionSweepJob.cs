using System.Text.Json.Nodes;
using Lepide.Contracts;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Data;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Core.Collection.Ingestion;

/// <summary>
/// <c>core.ingestion.sweep</c>, every minute (core-collection.md §7: both normalisation jobs also run "every minute as a sweep"). Queues the
/// lane job of every source with a staged batch that is due. This also covers a batch staged while its lane's job was already running, and a
/// batch waiting for its retry time.
/// </summary>
public sealed class IngestionSweepJob(TenantSession session, IServiceProvider services, TimeProvider time) : IJobHandler
{
    public const string JobType = "core.ingestion.sweep";

    public string Type => JobType;

    public string Module => ModuleNames.Core;

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
    {
        var due = new List<(Guid Source, string Job)>();
        await using (var command = await session.CommandAsync(
            """
            select distinct data_source_id, case when stream in ('events', 'health') then 'events' else 'state' end
            from core.ingestion_batches
            where status = 'staged' and stuck_reason is null and (next_attempt_at is null or next_attempt_at <= $1)
            """, ct, time.GetUtcNow()))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                due.Add((reader.GetGuid(0),
                    reader.GetString(1) == "events" ? CollectorProtocolEndpoints.NormaliseEventsJob : CollectorProtocolEndpoints.NormaliseStateJob));
            }
        }

        // Resolved here: the scheduler itself resolves every job handler, so a constructor dependency would be circular.
        var jobs = services.GetRequiredService<IJobScheduler>();
        await session.BeginAsync(ct);
        foreach (var (source, job) in due)
        {
            await jobs.EnqueueAsync(job, new JsonObject { ["dataSourceId"] = source.ToString() }, source.ToString(), ct);
        }

        await session.CommitAsync(ct);
        return new JsonObject { ["queued"] = due.Count };
    }
}

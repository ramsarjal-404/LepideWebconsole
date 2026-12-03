using System.Text.Json.Nodes;
using Lepide.Contracts;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Data;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace Lepide.Core.Collection.Ingestion;

/// <summary>A staged batch chosen for processing.</summary>
public sealed record StagedBatch(Guid BatchId, string Stream, long Sequence, int Attempts, Guid? ScanRunId, DateTimeOffset ReceivedAt);

/// <summary>
/// One normalisation lane of one data source (core-collection.md §9.7.3): takes the source's staged batches of the lane's streams, one
/// transaction per batch, under the lane's advisory lock (source ID, lane). A second worker that finds the lock held stops, so a lane never
/// runs twice at once. The job itself does not fail for a batch: a batch's failure is recorded on the batch and retried by the sweep.
/// </summary>
public abstract class IngestionLane(TenantSession session, SourceHealth health, TimeProvider time, ILogger logger) : IJobHandler
{
    /// <summary>At most this many batches per run; the sweep starts the next run.</summary>
    public const int BatchesPerRun = 200;

    public abstract string Type { get; }

    public string Module => ModuleNames.Core;

    public int MaxAttempts => 1;

    public TimeSpan TimeLimit => TimeSpan.FromMinutes(30);

    protected abstract string Lane { get; }

    protected TenantSession Session => session;

    protected SourceHealth Health => health;

    protected TimeProvider Time => time;

    /// <summary>The next batch this lane may take, or null when there is none ready.</summary>
    protected abstract Task<StagedBatch?> NextAsync(Guid sourceId, DateTimeOffset now, CancellationToken ct);

    /// <summary>Processes one batch in the open transaction. Throws only for a failure that is not the data's fault.</summary>
    protected abstract Task<JsonObject> ProcessAsync(Guid sourceId, StagedBatch batch, BatchPayload payload, CancellationToken ct);

    /// <summary>A batch that failed for a reason that is not the data's (the transaction was rolled back): delay it and say so.</summary>
    protected abstract Task FailedAsync(Guid sourceId, StagedBatch batch, Exception error, DateTimeOffset now, CancellationToken ct);

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
    {
        var sourceId = Guid.Parse(context.Payload!["dataSourceId"]!.GetValue<string>());
        var processed = new JsonArray();
        var stopped = "none_ready";
        for (var i = 0; i < BatchesPerRun; i++)
        {
            var now = time.GetUtcNow();
            var batch = await NextAsync(sourceId, now, ct);
            if (batch is null)
            {
                break;
            }

            await session.BeginAsync(ct);
            try
            {
                if (!await session.ScalarAsync<bool>("select pg_try_advisory_xact_lock(hashtextextended($1, 0))", ct, $"{sourceId}:{Lane}"))
                {
                    await session.RollbackAsync(ct);
                    stopped = "lane_busy";
                    break;
                }

                // Taken again under the lock: another worker may have processed it in the meantime.
                var bytes = await session.ScalarAsync<byte[]>(
                    """
                    select p.payload from core.ingestion_batches b join core.ingestion_batch_payloads p on p.batch_id = b.batch_id
                    where b.batch_id = $1 and b.status = 'staged' and b.stuck_reason is null
                    for update of b
                    """, ct, batch.BatchId);
                if (bytes is null)
                {
                    await session.RollbackAsync(ct);
                    continue;
                }

                var payload = BatchPayload.Open(bytes);
                if (payload is null)
                {
                    await StuckAsync(sourceId, batch, ct);
                    await session.CommitAsync(ct);
                    processed.Add(new JsonObject { ["batchId"] = batch.BatchId.ToString(), ["status"] = "stuck" });
                    continue;
                }

                var result = await ProcessAsync(sourceId, batch, payload, ct);
                await health.ClearAsync(sourceId, "ingestion_failed", batch.BatchId.ToString(), ct: ct);
                await session.CommitAsync(ct);
                result["batchId"] = batch.BatchId.ToString();
                processed.Add(result);
            }
            catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                await session.RollbackAsync(ct);
                logger.LogWarning(e, "Ingestion of batch {BatchId} ({Stream} {Sequence}) failed on attempt {Attempt}", batch.BatchId, batch.Stream,
                    batch.Sequence, batch.Attempts + 1);
                await session.BeginAsync(ct);
                await FailedAsync(sourceId, batch, e, time.GetUtcNow(), ct);
                await session.CommitAsync(ct);
                stopped = "batch_failed";
                break;
            }
        }

        return new JsonObject { ["dataSourceId"] = sourceId.ToString(), ["batches"] = processed, ["stopped"] = stopped };
    }

    /// <summary>
    /// The gzip or the header cannot be read: the batch stays staged with its payload, marked stuck, and <c>ingestion_failed</c> is raised. It
    /// is never deleted (§9.7.3).
    /// </summary>
    private async Task StuckAsync(Guid sourceId, StagedBatch batch, CancellationToken ct)
    {
        await session.ExecuteAsync("update core.ingestion_batches set stuck_reason = 'undecodable' where batch_id = $1", ct, batch.BatchId);
        await health.RaiseAsync(sourceId, "ingestion_failed", "error",
            $"Batch {batch.Sequence} of stream {batch.Stream} could not be read. It is kept for reprocessing.", "server",
            new JsonObject { ["batchId"] = batch.BatchId.ToString(), ["reason"] = "undecodable" }, batch.BatchId.ToString(), ct: ct);
    }

    protected static string Describe(Exception e) => e is PostgresException p ? $"{p.SqlState}: {p.MessageText}" : e.GetType().Name;
}

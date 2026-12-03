using System.Collections.Frozen;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Core.Settings;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Collection;
using Lepide.Infrastructure.Data;
using Microsoft.AspNetCore.Http;
using Npgsql;

namespace Lepide.Core.Collection;

public sealed record BatchHeader(Guid BatchId, Guid DataSourceId, string Stream, long Sequence, int SchemaVersion, int RecordCount, string? CollectorVersion,
    DateTimeOffset? CreatedAt, Guid? ScanRunId);

public sealed record BatchAnswer(string Status);

public sealed record CheckpointRequest(Guid DataSourceId, string? Stream, long ThroughSequence, JsonObject? Position);

/// <summary>Receiving batches and checkpoints (core-collection.md §9.7.2, §4.6, §9.4 item 4).</summary>
public static partial class CollectorProtocolEndpoints
{
    public const int MaxBatchBytes = 5 * 1024 * 1024;
    public const int MaxBatchRecords = 5_000;
    public const long MaxStagedPayloadBytes = 2L * 1024 * 1024 * 1024;
    public static readonly IReadOnlySet<int> SupportedSchemaVersions = new HashSet<int> { 1 }.ToFrozenSet();
    public static readonly IReadOnlySet<string> StateStreams = new HashSet<string>(StringComparer.Ordinal) { "identities", "memberships", "resources", "permissions" }.ToFrozenSet();
    public static readonly IReadOnlySet<string> EventStreams = new HashSet<string>(StringComparer.Ordinal) { "events", "health" }.ToFrozenSet();

    public const string NormaliseEventsJob = "core.ingestion.normalise_events";
    public const string NormaliseStateJob = "core.ingestion.normalise_state";

    private static IResult NotAssigned() => ApiProblem.Create(StatusCodes.Status403Forbidden, "forbidden.source_not_assigned", "Source not assigned",
        "This data source is not assigned to this collector. Fetch the configuration again.");

    private static IResult BadBatch(string detail) => ApiProblem.Create(StatusCodes.Status400BadRequest, "validation.batch", "Batch not readable", detail);

    /// <summary>The header line of a gzip NDJSON batch, read without decompressing the rest.</summary>
    public static BatchHeader? ReadHeader(byte[] payload)
    {
        try
        {
            using var gzip = new GZipStream(new MemoryStream(payload), CompressionMode.Decompress);
            using var reader = new StreamReader(gzip, new UTF8Encoding(false, true));
            var line = reader.ReadLine();
            return line is null ? null : JsonSerializer.Deserialize<BatchHeader>(line, JsonSerializerOptions.Web);
        }
        catch (Exception e) when (e is InvalidDataException or JsonException or DecoderFallbackException or IOException)
        {
            return null;
        }
    }

    /// <summary>
    /// §9.7.2, in order: collector and tenant from the certificate; the header; the source assigned to this collector; the schema version;
    /// the limits; back-pressure; a repeated batch ID; then the batch and its payload are staged in one transaction, and only after the
    /// commit is <c>200</c> sent. From then on the batch is acknowledged data.
    /// </summary>
    private static async Task<IResult> BatchesAsync(HttpRequest request, TenantSession session, CollectorCaller caller, ISettings settings, IJobScheduler jobs,
        TimeProvider time, CancellationToken ct)
    {
        var collectorId = caller.CollectorId!.Value;
        if (request.ContentLength > MaxBatchBytes)
        {
            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
        }

        using var buffer = new MemoryStream();
        var read = new byte[81920];
        int n;
        while ((n = await request.Body.ReadAsync(read, ct)) > 0)
        {
            buffer.Write(read, 0, n);
            if (buffer.Length > MaxBatchBytes)
            {
                return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
            }
        }

        var payload = buffer.ToArray();
        var header = ReadHeader(payload);
        if (header is null || header.BatchId == Guid.Empty || header.Sequence < 1 || header.RecordCount < 0 ||
            !(StateStreams.Contains(header.Stream) || EventStreams.Contains(header.Stream)))
        {
            return BadBatch("The batch's header line is missing or not readable.");
        }

        // Same answer whether the source is another collector's, another tenant's or does not exist (TC-COLL-03).
        var assigned = await session.ScalarAsync<string>("select kind from core.data_sources where id = $1 and collector_id = $2", ct, header.DataSourceId, collectorId);
        if (assigned is null)
        {
            return NotAssigned();
        }

        if (!SupportedSchemaVersions.Contains(header.SchemaVersion))
        {
            return ApiProblem.Create(StatusCodes.Status409Conflict, "conflict.schema_version", "Schema version not supported",
                $"This server does not read schema version {header.SchemaVersion} of stream {header.Stream}.");
        }

        if (header.RecordCount > MaxBatchRecords)
        {
            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
        }

        if (await session.ScalarAsync<bool>("select exists (select 1 from core.ingestion_batches where batch_id = $1)", ct, header.BatchId))
        {
            return Results.Ok(new BatchAnswer("duplicate"));
        }

        // Back-pressure (§9.7.6): health batches are exempt, so a collector in trouble can always say so; stuck batches do not count.
        if (header.Stream != "health")
        {
            var limit = await settings.GetAsync<int>(CoreSettings.MaxStagedBatches, ct);
            await using var load = await session.CommandAsync(
                """
                select count(*), coalesce(sum(b.size_bytes), 0) from core.ingestion_batches b
                where b.status = 'staged' and b.stuck_reason is null
                """, ct);
            await using var reader = await load.ExecuteReaderAsync(ct);
            await reader.ReadAsync(ct);
            // "More than" the limits (§9.7.6).
            if (reader.GetInt64(0) > limit || reader.GetInt64(1) > MaxStagedPayloadBytes)
            {
                request.HttpContext.Response.Headers.RetryAfter = "30";
                return ApiProblem.Create(StatusCodes.Status429TooManyRequests, "rate_limited.ingestion", "Too many batches waiting",
                    "The server is behind with ingestion. Keep buffering and try again.");
            }
        }

        var now = time.GetUtcNow();
        await session.BeginAsync(ct);
        try
        {
            var inserted = await session.ExecuteAsync(
                """
                insert into core.ingestion_batches (batch_id, collector_id, data_source_id, stream, sequence, schema_version, scan_run_id, received_at,
                                                    record_count, size_bytes, status)
                values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'staged')
                on conflict (batch_id) do nothing
                """, ct, header.BatchId, collectorId, header.DataSourceId, header.Stream, header.Sequence, header.SchemaVersion, header.ScanRunId, now,
                header.RecordCount, payload.Length);
            if (inserted == 0)
            {
                // Another request staged the same batch first.
                await session.RollbackAsync(ct);
                return Results.Ok(new BatchAnswer("duplicate"));
            }

            await session.ExecuteAsync("insert into core.ingestion_batch_payloads (batch_id, payload, stored_at) values ($1, $2, $3)", ct, header.BatchId, payload, now);
            await session.ExecuteAsync("update core.data_sources set last_batch_at = $2 where id = $1", ct, header.DataSourceId, now);
            var lane = EventStreams.Contains(header.Stream) ? NormaliseEventsJob : NormaliseStateJob;
            await jobs.EnqueueAsync(lane, new JsonObject { ["dataSourceId"] = header.DataSourceId.ToString() }, header.DataSourceId.ToString(), ct);
            await session.CommitAsync(ct);
        }
        catch (PostgresException e) when (e.SqlState == PostgresErrorCodes.UniqueViolation && e.ConstraintName == "ingestion_batches_data_source_id_stream_sequence_key")
        {
            await session.RollbackAsync(ct);
            return ApiProblem.Create(StatusCodes.Status409Conflict, "conflict.sequence", "Sequence already used",
                $"Sequence {header.Sequence} of stream {header.Stream} was already used by another batch. Fetch the configuration again.");
        }

        return Results.Ok(new BatchAnswer("staged"));
    }

    /// <summary>
    /// §4.6: the position of acknowledged data only. Kept only when <c>throughSequence</c> is higher than the one held, and only when a
    /// batch with that sequence has been staged, so the server's checkpoint never runs ahead of what it acknowledged.
    /// </summary>
    private static async Task<IResult> CheckpointsAsync(CheckpointRequest body, TenantSession session, CollectorCaller caller, TimeProvider time, CancellationToken ct)
    {
        var collectorId = caller.CollectorId!.Value;
        if (await session.ScalarAsync<string>("select kind from core.data_sources where id = $1 and collector_id = $2", ct, body.DataSourceId, collectorId) is null)
        {
            return NotAssigned();
        }

        if (body.Stream is null || !(StateStreams.Contains(body.Stream) || EventStreams.Contains(body.Stream)) || body.Position is null)
        {
            return Lepide.Core.Access.AccessData.Validation("stream", "Send the stream, throughSequence and position.");
        }

        var position = (JsonObject)body.Position.DeepClone();
        position["throughSequence"] = body.ThroughSequence;
        await session.ExecuteAsync(
            """
            insert into core.collection_checkpoints (data_source_id, stream, position, updated_at)
            select $1, $2, $3::jsonb, $4
            where exists (select 1 from core.ingestion_batches where data_source_id = $1 and stream = $2 and sequence = $5)
            on conflict (data_source_id, stream) do update set position = excluded.position, updated_at = excluded.updated_at
            where (core.collection_checkpoints.position ->> 'throughSequence')::bigint < $5
            """, ct, body.DataSourceId, body.Stream, position.ToJsonString(), time.GetUtcNow(), body.ThroughSequence);
        return Results.NoContent();
    }
}

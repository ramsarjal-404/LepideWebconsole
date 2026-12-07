using System.Text.Json.Nodes;
using Cronos;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Tenancy;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace Lepide.Infrastructure.Jobs;

public sealed record JobRow(Guid Id, string Type, JsonNode? Payload, Guid? RequestedBy, int Attempts, int MaxAttempts);

public sealed record JobOutcome(Guid Id, string Type, string Status, JsonNode? Result, JsonNode? Error);

/// <summary>
/// Takes and runs jobs and evaluates schedules for one tenant at a time (core.md §7, BD-27). Workers take a job with
/// <c>FOR UPDATE SKIP LOCKED</c> and a 5-minute lease renewed every minute; a job whose lease runs out is taken again. Failures are retried
/// after 1, 5 and 15 minutes up to the handler's maximum attempts. Every job runs in its own scope inside its tenant.
/// </summary>
public sealed class JobEngine(IServiceScopeFactory scopes, TenantDataSources sources, TimeProvider time, ILogger<JobEngine> logger)
{
    public static readonly TimeSpan Lease = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan[] Backoff = [TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(15)];

    public string WorkerId { get; } = $"{Environment.MachineName}:{Environment.ProcessId}:{Guid.NewGuid():N}";

    /// <summary>Opens a scope set to <paramref name="tenant"/>.</summary>
    public AsyncServiceScope ScopeFor(TenantInfo tenant)
    {
        var scope = scopes.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantContext>().Set(tenant);
        return scope;
    }

    /// <summary>The job types this tenant may run: every registered handler of an allowed module (core.md §7: unlicensed modules are skipped).</summary>
    public IReadOnlyList<string> RunnableTypes(IServiceProvider services, Func<string, bool> moduleAllowed) =>
        services.GetServices<IJobHandler>().Where(h => moduleAllowed(h.Module)).Select(h => h.Type).ToList();

    /// <summary>Takes one due job (queued and due, or running with an expired lease) of the given types. Null when there is none.</summary>
    public async Task<JobRow?> TakeAsync(TenantInfo tenant, IReadOnlyCollection<string> types, Guid? onlyId, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        await using var connection = await sources.For(tenant).OpenConnectionAsync(ct);
        await using var command = new NpgsqlCommand("""
            update core.jobs j set status = 'running', locked_by = $1, locked_until = $2, attempts = j.attempts + 1,
                   started_at = coalesce(j.started_at, $3), updated_at = $3
            where j.id = (
                select id from core.jobs
                where type = any($4) and ($5::uuid is null or id = $5)
                  and ((status = 'queued' and run_after <= $3) or (status = 'running' and locked_until < $3))
                order by run_after, created_at
                for update skip locked
                limit 1)
            returning j.id, j.type, j.payload::text, j.requested_by, j.attempts, j.max_attempts
            """, connection);
        command.Parameters.AddWithValue(WorkerId);
        command.Parameters.AddWithValue(now + Lease);
        command.Parameters.AddWithValue(now);
        command.Parameters.AddWithValue(types.ToArray());
        command.Parameters.AddWithValue((object?)onlyId ?? DBNull.Value);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct)
            ? new JobRow(reader.GetGuid(0), reader.GetString(1), JsonNode.Parse(reader.GetString(2)), reader.IsDBNull(3) ? null : reader.GetGuid(3),
                reader.GetInt32(4), reader.GetInt32(5))
            : null;
    }

    /// <summary>Runs a job taken by <see cref="TakeAsync"/> and records how it ended.</summary>
    public async Task<JobOutcome> RunAsync(TenantInfo tenant, JobRow job, CancellationToken ct)
    {
        await using var scope = ScopeFor(tenant);
        var handler = scope.ServiceProvider.GetServices<IJobHandler>().Single(h => h.Type == job.Type);
        var context = new JobContext(job, handler.Cancellable, sources.For(tenant), time);
        using var limit = new CancellationTokenSource(handler.TimeLimit, time);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, limit.Token);
        await using var renewal = time.CreateTimer(_ => _ = RenewLeaseAsync(tenant, job.Id), null, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1));

        try
        {
            var result = await handler.RunAsync(context, linked.Token);
            return await FinishAsync(tenant, job, "succeeded", result, null, retryAt: null, ct);
        }
        catch (JobCancelledException)
        {
            return await FinishAsync(tenant, job, "cancelled", null, null, retryAt: null, ct);
        }
        catch (JobFailedException failed)
        {
            return await FinishAsync(tenant, job, "failed", null, failed.Problem, retryAt: null, ct);
        }
        catch (Exception e) when (e is not OperationCanceledException || limit.IsCancellationRequested)
        {
            var category = limit.IsCancellationRequested ? "time_limit" : e.GetType().Name;
            logger.LogWarning(e, "Job {JobId} ({Type}) failed on attempt {Attempt} of {Max}", job.Id, job.Type, job.Attempts, job.MaxAttempts);
            var error = new JsonObject { ["category"] = category, ["message"] = "The job failed. See the server's diagnostic log." };
            var retryAt = job.Attempts < job.MaxAttempts ? time.GetUtcNow() + Backoff[Math.Min(job.Attempts, Backoff.Length) - 1] : (DateTimeOffset?)null;
            return await FinishAsync(tenant, job, retryAt is null ? "failed" : "queued", null, error, retryAt, ct);
        }
    }

    private async Task RenewLeaseAsync(TenantInfo tenant, Guid jobId)
    {
        try
        {
            await using var connection = await sources.For(tenant).OpenConnectionAsync();
            await using var command = new NpgsqlCommand(
                "update core.jobs set locked_until = $3 where id = $1 and locked_by = $2 and status = 'running'", connection);
            command.Parameters.AddWithValue(jobId);
            command.Parameters.AddWithValue(WorkerId);
            command.Parameters.AddWithValue(time.GetUtcNow() + Lease);
            await command.ExecuteNonQueryAsync();
        }
        catch (NpgsqlException e)
        {
            logger.LogWarning(e, "Lease renewal of job {JobId} failed", jobId);
        }
    }

    private async Task<JobOutcome> FinishAsync(TenantInfo tenant, JobRow job, string status, JsonNode? result, JsonNode? error, DateTimeOffset? retryAt,
        CancellationToken ct)
    {
        var now = time.GetUtcNow();
        await using var connection = await sources.For(tenant).OpenConnectionAsync(ct);
        await using var command = new NpgsqlCommand("""
            update core.jobs set status = $2, result = $3::jsonb, error = $4::jsonb, locked_by = null, locked_until = null, updated_at = $5,
                   progress = case when $2 = 'succeeded' then 100 else progress end,
                   run_after = coalesce($6, run_after),
                   finished_at = case when $2 in ('succeeded', 'failed', 'cancelled') then $5 end
            where id = $1 and locked_by = $7
            """, connection);
        command.Parameters.AddWithValue(job.Id);
        command.Parameters.AddWithValue(status);
        command.Parameters.AddWithValue((object?)result?.ToJsonString() ?? DBNull.Value);
        command.Parameters.AddWithValue((object?)error?.ToJsonString() ?? DBNull.Value);
        command.Parameters.AddWithValue(now);
        command.Parameters.AddWithValue((object?)retryAt ?? DBNull.Value);
        command.Parameters.AddWithValue(WorkerId);
        await command.ExecuteNonQueryAsync(ct);
        return new JobOutcome(job.Id, job.Type, status, result, error);
    }

    /// <summary>Runs every due job of the allowed types, one after another (used by tests and by the run-job hook).</summary>
    public async Task<IReadOnlyList<JobOutcome>> RunDueAsync(TenantInfo tenant, Func<string, bool> moduleAllowed, string? onlyType, CancellationToken ct)
    {
        IReadOnlyList<string> types;
        await using (var scope = ScopeFor(tenant))
        {
            types = RunnableTypes(scope.ServiceProvider, moduleAllowed).Where(t => onlyType is null || t == onlyType).ToList();
        }

        var outcomes = new List<JobOutcome>();
        while (await TakeAsync(tenant, types, null, ct) is { } job)
        {
            outcomes.Add(await RunAsync(tenant, job, ct));
        }

        return outcomes;
    }

    /// <summary>
    /// Queues a job for every enabled schedule that is due, then works out its next time with Cronos in the schedule's time zone. A run missed
    /// by more than one period runs once; the rest are skipped. A new schedule only gets its first time.
    /// </summary>
    public async Task<int> EvaluateSchedulesAsync(TenantInfo tenant, Func<string, bool> moduleAllowed, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var queued = 0;
        await using var scope = ScopeFor(tenant);
        var handlers = scope.ServiceProvider.GetServices<IJobHandler>().ToDictionary(h => h.Type);
        await using var connection = await sources.For(tenant).OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        var due = new List<(Guid Id, string Key, string Type, string Cron, string Zone, string Payload, bool Run)>();
        await using (var select = new NpgsqlCommand("""
            select id, key, type, cron, time_zone, payload::text, next_run_at is not null from core.job_schedules
            where enabled and (next_run_at is null or next_run_at <= $1) for update skip locked
            """, connection, tx))
        {
            select.Parameters.AddWithValue(now);
            await using var reader = await select.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                due.Add((reader.GetGuid(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), reader.GetString(4), reader.GetString(5),
                    reader.GetBoolean(6)));
            }
        }

        foreach (var schedule in due)
        {
            if (!handlers.TryGetValue(schedule.Type, out var handler) || !moduleAllowed(handler.Module))
            {
                continue; // an unlicensed module's schedules are not evaluated
            }

            if (schedule.Run)
            {
                await using var insert = new NpgsqlCommand("""
                    insert into core.jobs (id, type, status, payload, run_after, max_attempts, idempotency_key, created_at, updated_at)
                    values ($1, $2, 'queued', $3::jsonb, $4, $5, $6, $4, $4)
                    on conflict (type, idempotency_key) where status in ('queued', 'running') and idempotency_key is not null do nothing
                    """, connection, tx);
                insert.Parameters.AddWithValue(Guid.CreateVersion7());
                insert.Parameters.AddWithValue(schedule.Type);
                insert.Parameters.AddWithValue(schedule.Payload);
                insert.Parameters.AddWithValue(now);
                insert.Parameters.AddWithValue(handler.MaxAttempts);
                insert.Parameters.AddWithValue("schedule:" + schedule.Key);
                queued += await insert.ExecuteNonQueryAsync(ct);
            }

            var zone = TimeZoneInfo.FindSystemTimeZoneById(schedule.Zone);
            var next = CronExpression.Parse(schedule.Cron).GetNextOccurrence(now, zone);
            await using var update = new NpgsqlCommand("update core.job_schedules set next_run_at = $2, updated_at = $3 where id = $1", connection, tx);
            update.Parameters.AddWithValue(schedule.Id);
            update.Parameters.AddWithValue((object?)next ?? DBNull.Value);
            update.Parameters.AddWithValue(now);
            await update.ExecuteNonQueryAsync(ct);
        }

        await tx.CommitAsync(ct);
        return queued;
    }

    /// <summary>Creates the schedules modules keep in every tenant (and, for installation-wide ones, in the primary tenant only).</summary>
    public async Task EnsureSchedulesAsync(TenantInfo tenant, IEnumerable<ScheduleDefinition> definitions, bool primaryTenant, CancellationToken ct)
    {
        await using var scope = ScopeFor(tenant);
        var settings = scope.ServiceProvider.GetRequiredService<ISettings>();
        var scheduler = scope.ServiceProvider.GetRequiredService<IJobScheduler>();
        var tenantZone = await settings.GetAsync<string?>("core.display.time_zone", ct) ?? "Etc/UTC";
        foreach (var definition in definitions.Where(d => primaryTenant || !d.PrimaryTenantOnly))
        {
            await scheduler.SetScheduleAsync(definition.Key, definition.JobType, definition.Cron, definition.TimeZone ?? tenantZone, null, true, ct);
        }
    }

    private sealed class JobContext(JobRow job, bool cancellable, NpgsqlDataSource database, TimeProvider time) : IJobContext
    {
        private DateTimeOffset _lastWrite = DateTimeOffset.MinValue;

        public Guid JobId => job.Id;

        public JsonNode? Payload => job.Payload;

        public Guid? RequestedBy => job.RequestedBy;

        public int Attempt => job.Attempts;

        public async Task ReportProgressAsync(int percent, CancellationToken ct)
        {
            var now = time.GetUtcNow();
            await using var connection = await database.OpenConnectionAsync(ct);
            // Progress is written at most once a second; the cancel request is read at every call.
            await using var command = new NpgsqlCommand("""
                update core.jobs set progress = case when $3 then $2 else progress end, updated_at = $4 where id = $1 returning cancel_requested_at is not null
                """, connection);
            command.Parameters.AddWithValue(job.Id);
            command.Parameters.AddWithValue(Math.Clamp(percent, 0, 99));
            command.Parameters.AddWithValue(now - _lastWrite >= TimeSpan.FromSeconds(1));
            command.Parameters.AddWithValue(now);
            var cancelRequested = await command.ExecuteScalarAsync(ct) is true;
            if (now - _lastWrite >= TimeSpan.FromSeconds(1))
            {
                _lastWrite = now;
            }

            if (cancellable && cancelRequested)
            {
                throw new JobCancelledException();
            }
        }
    }
}

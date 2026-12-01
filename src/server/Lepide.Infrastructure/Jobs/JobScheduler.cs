using System.Text.Json.Nodes;
using Cronos;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Security;

namespace Lepide.Infrastructure.Jobs;

/// <summary>
/// <see cref="IJobScheduler"/> for the current tenant. Writes go through the request's tenant session, so a job queued with a change is
/// queued only if the change commits.
/// </summary>
public sealed class JobScheduler(TenantSession session, IEnumerable<IJobHandler> handlers, Caller caller, TimeProvider time) : IJobScheduler
{
    public Task<Guid> EnqueueAsync(string jobType, JsonNode? payload, string? idempotencyKey, CancellationToken ct) =>
        EnqueueAtAsync(jobType, payload, time.GetUtcNow(), idempotencyKey, ct);

    public async Task<Guid> EnqueueAtAsync(string jobType, JsonNode? payload, DateTimeOffset runAfter, string? idempotencyKey, CancellationToken ct)
    {
        var handler = handlers.FirstOrDefault(h => h.Type == jobType) ?? throw new ArgumentException($"No handler for job type {jobType}.", nameof(jobType));
        var now = time.GetUtcNow();
        var id = await session.ScalarAsync<Guid?>("""
            insert into core.jobs (id, type, status, payload, requested_by, run_after, max_attempts, idempotency_key, created_at, updated_at)
            values ($1, $2, 'queued', $3::jsonb, $4, $5, $6, $7, $8, $8)
            on conflict (type, idempotency_key) where status in ('queued', 'running') and idempotency_key is not null do nothing
            returning id
            """, ct, Guid.CreateVersion7(), jobType, payload?.ToJsonString() ?? "{}", caller.UserId, runAfter, handler.MaxAttempts, idempotencyKey, now);
        if (id is { } created)
        {
            return created;
        }

        // The same key is queued or running: that job is the answer (core.md §3.4).
        return (await session.ScalarAsync<Guid?>(
            "select id from core.jobs where type = $1 and idempotency_key = $2 and status in ('queued', 'running')", ct, jobType, idempotencyKey))!.Value;
    }

    public async Task<Guid> SetScheduleAsync(string key, string jobType, string cron, string timeZone, JsonNode? payload, bool enabled, CancellationToken ct)
    {
        CronExpression.Parse(cron);
        TimeZoneInfo.FindSystemTimeZoneById(timeZone);
        var now = time.GetUtcNow();
        return (await session.ScalarAsync<Guid?>("""
            insert into core.job_schedules (id, key, type, cron, time_zone, payload, enabled, next_run_at, created_at, updated_at)
            values ($1, $2, $3, $4, $5, $6::jsonb, $7, null, $8, $8)
            on conflict (key) do update set type = excluded.type, cron = excluded.cron, time_zone = excluded.time_zone, payload = excluded.payload,
                enabled = excluded.enabled, updated_at = excluded.updated_at,
                next_run_at = case when core.job_schedules.cron = excluded.cron and core.job_schedules.time_zone = excluded.time_zone
                                   then core.job_schedules.next_run_at end
            returning id
            """, ct, Guid.CreateVersion7(), key, jobType, cron, timeZone, payload?.ToJsonString() ?? "{}", enabled, now))!.Value;
    }

    public async Task RemoveScheduleAsync(string key, CancellationToken ct) =>
        await session.ExecuteAsync("delete from core.job_schedules where key = $1", ct, key);
}

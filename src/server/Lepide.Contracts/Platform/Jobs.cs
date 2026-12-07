using System.Text.Json.Nodes;

namespace Lepide.Contracts.Platform;

/// <summary>Queues jobs and keeps schedules in the current tenant (core.md §3.4, §7). Writes join the request's open transaction.</summary>
public interface IJobScheduler
{
    /// <summary>
    /// Queues a job to run now. With an <paramref name="idempotencyKey"/>, a second call for the same type and key while the first job is
    /// queued or running returns the first job's ID and queues nothing.
    /// </summary>
    Task<Guid> EnqueueAsync(string jobType, JsonNode? payload, string? idempotencyKey, CancellationToken ct);

    /// <summary>As <see cref="EnqueueAsync"/>, with a start time.</summary>
    Task<Guid> EnqueueAtAsync(string jobType, JsonNode? payload, DateTimeOffset runAfter, string? idempotencyKey, CancellationToken ct);

    /// <summary>Creates or changes the schedule with this unique key and returns its row ID.</summary>
    Task<Guid> SetScheduleAsync(string key, string jobType, string cron, string timeZone, JsonNode? payload, bool enabled, CancellationToken ct);

    Task RemoveScheduleAsync(string key, CancellationToken ct);
}

/// <summary>What a running job can see and do.</summary>
public interface IJobContext
{
    Guid JobId { get; }

    JsonNode? Payload { get; }

    Guid? RequestedBy { get; }

    int Attempt { get; }

    /// <summary>
    /// Writes progress (0 to 100; at most once a second). A cancellable job that has been asked to stop gets
    /// <see cref="JobCancelledException"/> here.
    /// </summary>
    Task ReportProgressAsync(int percent, CancellationToken ct);
}

/// <summary>Thrown at a progress write when the job has been cancelled.</summary>
public sealed class JobCancelledException() : Exception("The job was cancelled.");

/// <summary>
/// Ends a job as <c>failed</c> at once, without retries, with <paramref name="problem"/> as its error: a problem document the console shows
/// as it would a request's (for example <c>422 validation.failed</c> with an <c>errors</c> map). It must hold no secret.
/// </summary>
public sealed class JobFailedException(JsonObject problem) : Exception((string?)problem["detail"] ?? "The job failed.")
{
    public JsonObject Problem { get; } = problem;
}

/// <summary>A kind of job (BD-27). Resolved in the job's own scope, inside the job's tenant.</summary>
public interface IJobHandler
{
    string Type { get; }

    /// <summary>The module the job belongs to; a job of a module the tenant is not licensed for is not run (core.md §7).</summary>
    string Module { get; }

    int MaxAttempts => 3;

    bool Cancellable => false;

    TimeSpan TimeLimit => TimeSpan.FromHours(1);

    /// <summary>Runs the job; the returned value is stored as its result.</summary>
    Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct);
}

/// <summary>A published event as delivered to a handler (API §2.1).</summary>
public sealed record EventEnvelope(Guid EventId, string Type, Guid TenantId, DateTimeOffset OccurredAt, string? SubjectKind, string? SubjectId, JsonNode Payload);

/// <summary>Receives events through the outbox: at least once, so a handler must tolerate a repeat (API §2.1).</summary>
public interface IEventHandler
{
    /// <summary>The subscriber's unique name, recorded per delivery.</summary>
    string Name { get; }

    string Module { get; }

    IReadOnlyCollection<string> EventTypes { get; }

    Task HandleAsync(EventEnvelope envelope, CancellationToken ct);
}

/// <summary>A schedule a module keeps in every tenant (core.md §7). <c>null</c> time zone means the tenant's display time zone.</summary>
public sealed record ScheduleDefinition(string Key, string JobType, string Cron, string? TimeZone = null, bool PrimaryTenantOnly = false);

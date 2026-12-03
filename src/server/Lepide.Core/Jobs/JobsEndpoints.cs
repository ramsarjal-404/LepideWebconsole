using System.Text;
using System.Text.Json;
using Lepide.Contracts.Platform;
using Lepide.Core.Access;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Audit;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Security;
using Lepide.Infrastructure.Tenancy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Npgsql;
using static Lepide.Core.Access.AccessData;

namespace Lepide.Core.Jobs;

public sealed record AuditIntegrity(DateTimeOffset? CheckedAt, string Result, long? FirstBadSeq, string? Reason);

/// <summary>Jobs (core.md §4.5) and the audit log's integrity result (§4.5, §9.4).</summary>
public static class JobsEndpoints
{
    public static void Map(IEndpointRouteBuilder api)
    {
        var jobs = api.MapGroup("/jobs").WithTags("Jobs");
        // Per item: core.jobs.view sees and cancels the caller's own jobs; core.jobs.manage every job.
        jobs.MapGet("", ListAsync).RequirePermission(CorePermissions.JobsView, CorePermissions.JobsManage);
        jobs.MapGet("/{id:guid}", GetAsync).RequirePermission(CorePermissions.JobsView, CorePermissions.JobsManage);
        jobs.MapPost("/{id:guid}/cancel", CancelAsync).RequirePermission(CorePermissions.JobsView, CorePermissions.JobsManage).AllowedWhenReadOnly();

        api.MapGet("/audit-log/integrity", IntegrityAsync).RequirePermission(CorePermissions.AuditLogView).WithTags("Audit log").Produces<AuditIntegrity>();
    }

    private const string JobSelect = """
        select id, type, status, progress, result::text, error::text, requested_by, attempts, max_attempts, created_at, started_at, finished_at,
               cancel_requested_at
        from core.jobs
        """;

    private static object ReadJob(NpgsqlDataReader r) => new
    {
        id = r.GetGuid(0),
        type = r.GetString(1),
        status = r.GetString(2),
        progress = r.GetInt32(3),
        result = r.IsDBNull(4) ? (JsonElement?)null : JsonDocument.Parse(r.GetString(4)).RootElement.Clone(),
        error = r.IsDBNull(5) ? (JsonElement?)null : JsonDocument.Parse(r.GetString(5)).RootElement.Clone(),
        requestedBy = r.IsDBNull(6) ? (Guid?)null : r.GetGuid(6),
        attempts = r.GetInt32(7),
        maxAttempts = r.GetInt32(8),
        createdAt = r.GetFieldValue<DateTimeOffset>(9),
        startedAt = r.IsDBNull(10) ? (DateTimeOffset?)null : r.GetFieldValue<DateTimeOffset>(10),
        finishedAt = r.IsDBNull(11) ? (DateTimeOffset?)null : r.GetFieldValue<DateTimeOffset>(11),
        cancelRequestedAt = r.IsDBNull(12) ? (DateTimeOffset?)null : r.GetFieldValue<DateTimeOffset>(12),
    };

    private static async Task<IResult> ListAsync(HttpContext http, TenantSession session, Caller caller, CancellationToken ct)
    {
        var query = http.Request.Query;
        var where = new StringBuilder(" where true");
        var values = new List<object?>();
        if (!caller.Has(CorePermissions.JobsManage))
        {
            // core.jobs.view alone: the caller's own jobs only.
            values.Add(caller.UserId ?? Guid.Empty);
            where.Append($" and requested_by = ${values.Count}");
        }

        foreach (var key in query.Keys.Where(k => k.StartsWith("filter[", StringComparison.Ordinal)))
        {
            var column = key switch { "filter[type]" => "type", "filter[status]" => "status", _ => null };
            if (column is null)
            {
                return ApiProblem.Create(StatusCodes.Status400BadRequest, "request.filter_unknown_field", "Bad request", $"The list can't be filtered by {key}.");
            }

            values.Add(query[key].ToString());
            where.Append($" and {column} = ${values.Count}");
        }

        var limit = int.TryParse(query["limit"], out var l) && l is >= 1 and <= 200 ? l : 50;
        var items = new List<object>();
        await using var command = await session.CommandAsync($"{JobSelect}{where} order by created_at desc limit {limit}", ct, [.. values]);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            items.Add(ReadJob(reader));
        }

        return Results.Ok(new { items, nextCursor = (string?)null, total = (int?)null });
    }

    private static IResult JobNotFound() => NotFound("not_found.job", "There is no such job.");

    private static async Task<IResult> GetAsync(Guid id, TenantSession session, Caller caller, CancellationToken ct)
    {
        await using var command = await session.CommandAsync(JobSelect + " where id = $1", ct, id);
        await using var reader = await command.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            return JobNotFound();
        }

        var requestedBy = reader.IsDBNull(6) ? (Guid?)null : reader.GetGuid(6);
        return caller.Has(CorePermissions.JobsManage) || (requestedBy is not null && requestedBy == caller.UserId) ? Results.Ok(ReadJob(reader)) : JobNotFound();
    }

    private static async Task<IResult> CancelAsync(Guid id, TenantSession session, Caller caller, IEnumerable<IJobHandler> handlers, TimeProvider time,
        CancellationToken ct)
    {
        string type, status;
        Guid? requestedBy;
        await using (var command = await session.CommandAsync("select type, status, requested_by from core.jobs where id = $1", ct, id))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            if (!await reader.ReadAsync(ct))
            {
                return JobNotFound();
            }

            (type, status, requestedBy) = (reader.GetString(0), reader.GetString(1), reader.IsDBNull(2) ? null : reader.GetGuid(2));
        }

        if (!caller.Has(CorePermissions.JobsManage) && (requestedBy is null || requestedBy != caller.UserId))
        {
            return JobNotFound();
        }

        if (status is not ("queued" or "running") || handlers.FirstOrDefault(h => h.Type == type) is not { Cancellable: true })
        {
            return Conflict("conflict.not_cancellable", "This job can't be cancelled.");
        }

        var now = time.GetUtcNow();
        await session.BeginAsync(ct);
        // A queued job ends at once; a running one stops at its next progress write.
        await session.ExecuteAsync("""
            update core.jobs set cancel_requested_at = $2, updated_at = $2,
                   status = case when status = 'queued' then 'cancelled' else status end,
                   finished_at = case when status = 'queued' then $2 end
            where id = $1
            """, ct, id, now);
        session.Append(new AuditEntry("core.job.cancelled", $"{caller.DisplayName} cancelled the job {type}", TargetKind: "job", TargetId: id.ToString(),
            TargetName: type));
        await session.CommitAsync(ct);
        return Results.Accepted();
    }

    private static async Task<IResult> IntegrityAsync(ITenantDatabase database, CancellationToken ct)
    {
        await using var connection = await database.OpenAsync(ct);
        var last = await AuditVerifier.LastResultAsync(connection, ct);
        return Results.Ok(last is null
            ? new AuditIntegrity(null, "never_run", null, null)
            : new AuditIntegrity(last.CheckedAt, last.Result, last.FirstBadSeq, last.Reason));
    }
}

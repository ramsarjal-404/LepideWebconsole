using System.Text.Json.Nodes;
using Lepide.Contracts;
using Lepide.Contracts.Platform;
using Lepide.Core.Settings;
using Lepide.Infrastructure.Audit;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Tenancy;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace Lepide.Core.Jobs;

/// <summary>Core's jobs and their schedules (core.md §7).</summary>
public static class CoreJobTypes
{
    public const string AuditLogVerify = "core.audit_log.verify";
    public const string AuditLogAnchor = "core.audit_log.anchor";
    public const string AuditLogPrune = "core.audit_log.prune";
    public const string SessionsCleanup = "core.sessions.cleanup";
    public const string JobsCleanup = "core.jobs.cleanup";
    public const string SecretsSweep = "core.secrets.sweep";

    public static IReadOnlyList<ScheduleDefinition> Schedules { get; } =
    [
        new("core.audit_log.verify", AuditLogVerify, "0 2 * * *"),
        new("core.audit_log.anchor", AuditLogAnchor, "0 * * * *", "Etc/UTC", PrimaryTenantOnly: true),
        new("core.audit_log.prune", AuditLogPrune, "0 3 * * *"),
        new("core.sessions.cleanup", SessionsCleanup, "0 * * * *", "Etc/UTC"),
        new("core.jobs.cleanup", JobsCleanup, "30 3 * * *"),
        new("core.secrets.sweep", SecretsSweep, "*/10 * * * *", "Etc/UTC"),
        new("core.licence.check", "core.licence.check", "10 0 * * *"),
        new("core.licence.meter", "core.licence.meter", "30 1 * * *"),
        new("core.ingestion.sweep", "core.ingestion.sweep", "* * * * *", "Etc/UTC"),
        new("core.source.evaluate_health", "core.source.evaluate_health", "* * * * *", "Etc/UTC"),
        new("core.notification.deliver", "core.notification.deliver", "* * * * *", "Etc/UTC"),
        new("core.notification.digest", "core.notification.digest", "0 * * * *", "Etc/UTC"),
        new("core.notification.repeat", "core.notification.repeat", "0 * * * *", "Etc/UTC"),
        new("core.graph.refresh_effective_access", "core.graph.refresh_effective_access", "* * * * *", "Etc/UTC"),
    ];
}

/// <summary>Daily verification of the platform audit log (§9.4). A break publishes the event and appends a failure entry.</summary>
public sealed class AuditLogVerifyJob(TenantContext tenant, ITenantDatabase database, AuditVerifier verifier, TenantSession session) : IJobHandler
{
    public string Type => CoreJobTypes.AuditLogVerify;

    public string Module => ModuleNames.Core;

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
    {
        AuditVerification result;
        await using (var connection = await database.OpenAsync(ct))
        {
            result = await verifier.VerifyAsync(tenant, connection, ct);
        }

        if (!result.Ok)
        {
            session.Publish("core.audit_log.chain_broken.v1", new { firstBadSeq = result.FirstBadSeq, reason = result.Reason, checkedAt = result.CheckedAt },
                "audit_log", tenant.TenantId.ToString());
            session.Append(new AuditEntry("core.audit_log.verification_failed",
                $"Audit log verification failed at entry {result.FirstBadSeq} ({result.Reason})", "failure", "audit_log", null, "Platform audit log",
                new JsonObject { ["firstBadSeq"] = result.FirstBadSeq, ["reason"] = result.Reason }, AuditActor.Service()));
            await session.CommitAsync(ct);
        }

        return new JsonObject { ["result"] = result.Result, ["firstBadSeq"] = result.FirstBadSeq, ["reason"] = result.Reason, ["headSeq"] = result.HeadSeq };
    }
}

/// <summary>Hourly, in the primary tenant: copies every active tenant's newest unanchored ok checkpoint out of the tenant database (§7).</summary>
public sealed class AuditLogAnchorJob(ControlPlane controlPlane, IServiceScopeFactory scopes, AuditVerifier verifier) : IJobHandler
{
    public string Type => CoreJobTypes.AuditLogAnchor;

    public string Module => ModuleNames.Core;

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
    {
        var anchored = 0;
        foreach (var info in (await controlPlane.GetTenantsAsync(ct)).Where(t => t.IsActive))
        {
            // Each tenant's database is reached through its own TenantContext, as a request or job of that tenant would reach it.
            await using var scope = scopes.CreateAsyncScope();
            var tenant = scope.ServiceProvider.GetRequiredService<TenantContext>();
            tenant.Set(info);
            await using var connection = await scope.ServiceProvider.GetRequiredService<ITenantDatabase>().OpenAsync(ct);
            anchored += await verifier.AnchorAsync(tenant, connection, ct) ? 1 : 0;
        }

        return new JsonObject { ["anchored"] = anchored };
    }
}

/// <summary>Removes audit entries past retention through <c>core.audit_log_prune()</c>, 10,000 rows a call, until none are left (§9.4).</summary>
public sealed class AuditLogPruneJob(ITenantDatabase database) : IJobHandler
{
    public string Type => CoreJobTypes.AuditLogPrune;

    public string Module => ModuleNames.Core;

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
    {
        long removed = 0;
        await using var connection = await database.OpenAsync(ct);
        while (true)
        {
            await using var command = new NpgsqlCommand("select core.audit_log_prune()", connection);
            var count = Convert.ToInt64(await command.ExecuteScalarAsync(ct), System.Globalization.CultureInfo.InvariantCulture);
            removed += count;
            if (count == 0)
            {
                return new JsonObject { ["removed"] = removed };
            }

            await context.ReportProgressAsync(50, ct);
        }
    }
}

/// <summary>Hourly clean-up of ended sessions, used tickets, idle throttles and old idempotency keys (§7).</summary>
public sealed class SessionsCleanupJob(TenantSession session, ISettings settings, TimeProvider time) : IJobHandler
{
    public string Type => CoreJobTypes.SessionsCleanup;

    public string Module => ModuleNames.Core;

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var days = await settings.GetAsync<int>(CoreSettings.ExpiredSessionsDays, ct);
        var sessionCutOff = now.AddDays(-days);
        var dayAgo = now.AddDays(-1);
        var sessions = await session.ExecuteAsync(
            "delete from core.sessions where coalesce(revoked_at, expires_at) < $1", ct, sessionCutOff);
        var tickets = await session.ExecuteAsync(
            "delete from core.pre_auth_tickets where coalesce(consumed_at, expires_at) < $1", ct, dayAgo);
        await session.ExecuteAsync("delete from core.sign_in_throttle where updated_at < $1 and (refused_until is null or refused_until < $2)", ct, dayAgo, now);
        await session.ExecuteAsync("delete from core.address_throttle where updated_at < $1 and (refused_until is null or refused_until < $2)", ct, dayAgo, now);
        await session.ExecuteAsync("delete from core.idempotency_keys where created_at < $1", ct, dayAgo);
        // Directory users with no assignment of their own are marked removed after 90 days without sign-in once directory sign-in exists (M2).
        return new JsonObject { ["sessionsDeleted"] = sessions, ["ticketsDeleted"] = tickets };
    }
}

/// <summary>Daily deletion of finished jobs and dispatched outbox events past <c>core.retention.operational_days</c> (§7).</summary>
public sealed class JobsCleanupJob(TenantSession session, ISettings settings, TimeProvider time) : IJobHandler
{
    public string Type => CoreJobTypes.JobsCleanup;

    public string Module => ModuleNames.Core;

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
    {
        var cutOff = time.GetUtcNow().AddDays(-await settings.GetAsync<int>(CoreSettings.OperationalDays, ct));
        var jobs = await session.ExecuteAsync("delete from core.jobs where finished_at < $1 and id <> $2", ct, cutOff, context.JobId);
        // Deliveries go with their event (on delete cascade); an event with a delivery still pending is kept.
        var events = await session.ExecuteAsync("""
            delete from core.outbox_events e where e.dispatched_at < $1
              and not exists (select 1 from core.outbox_deliveries d where d.event_id = e.event_id and d.delivered_at is null and d.dead_at is null)
            """, ct, cutOff);
        return new JsonObject { ["jobsDeleted"] = jobs, ["eventsDeleted"] = events };
    }
}

/// <summary>Every 10 minutes: deletes secrets stored under a pending reference that was never promoted (§9.12).</summary>
public sealed class SecretsSweepJob(TenantSession session, TimeProvider time) : IJobHandler
{
    public string Type => CoreJobTypes.SecretsSweep;

    public string Module => ModuleNames.Core;

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct) =>
        new JsonObject { ["deleted"] = await session.ExecuteAsync("delete from core.secrets where pending_until < $1", ct, time.GetUtcNow()) };
}

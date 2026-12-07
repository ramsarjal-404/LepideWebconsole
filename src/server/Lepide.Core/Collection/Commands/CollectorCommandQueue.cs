using System.Text.Json.Nodes;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Tenancy;

namespace Lepide.Core.Collection.Commands;

/// <summary>Where a command stands: <c>queued</c>, <c>delivered</c>, <c>completed</c>, <c>failed</c> or <c>expired</c>, and its result.</summary>
public sealed record CommandState(Guid Id, string Status, JsonNode? Result);

/// <summary>What <see cref="CollectorCommandQueue.SendAsync"/> ends with: the command's state, or <c>collector_offline</c> / <c>timed_out</c>.</summary>
public sealed record CommandOutcome(string Status, JsonNode? Result, Guid? CommandId)
{
    public bool Completed => Status == "completed";
}

/// <summary>
/// The internal queue behind <c>GET /collector/v1/commands</c> (core-actions.md §3 <c>collector_commands</c>, core-collection.md §9.3). Every
/// command is signed over its whole envelope before it is stored, and re-sent unchanged. <c>credentialRef</c> names the one secret the
/// command may read once with <c>GET /collector/v1/credentials/{reference}</c>; the payload carries the reference, never the value.
/// </summary>
public sealed class CollectorCommandQueue(TenantSession session, TenantContext tenant, CommandSigner signer, TimeProvider time)
{
    public static readonly string[] CoreKinds = ["connection_test", "scan_now", "action_step", "action_account_test", "detect_domain",
        "discover_controllers", "check_native_auditing", "list_shares", "update"];

    /// <summary>§9.3: <c>action_step</c> 10 minutes, <c>scan_now</c> and <c>update</c> 15, everything else 2.</summary>
    public static TimeSpan Lifetime(string kind) => kind switch
    {
        "action_step" => TimeSpan.FromMinutes(10),
        "scan_now" or "update" => TimeSpan.FromMinutes(15),
        _ => TimeSpan.FromMinutes(2),
    };

    public async Task<Guid> EnqueueAsync(Guid collectorId, Guid? dataSourceId, string kind, JsonObject payload, Guid? credentialRef, CancellationToken ct,
        Guid? stepId = null, string? phase = null)
    {
        var id = Guid.CreateVersion7();
        var issued = CommandSigner.Truncate(time.GetUtcNow());
        var notAfter = issued + Lifetime(kind);
        var envelope = new JsonObject
        {
            ["id"] = id.ToString(),
            ["kind"] = kind,
            ["tenantId"] = tenant.TenantId.ToString(),
            ["dataSourceId"] = dataSourceId?.ToString(),
            ["collectorId"] = collectorId.ToString(),
            ["issuedAt"] = CommandSigner.FormatTime(issued),
            ["notAfter"] = CommandSigner.FormatTime(notAfter),
            ["payload"] = payload.DeepClone(),
        };
        await signer.SignAsync(envelope, ct);

        await session.ExecuteAsync(
            """
            insert into core.collector_commands (id, collector_id, data_source_id, kind, step_id, phase, payload, key_id, signature, status, issued_at, not_after,
                credential_ref)
            values ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, 'queued', $10, $11, $12)
            """, ct, id, collectorId, dataSourceId, kind, stepId, phase, payload.ToJsonString(), envelope["keyId"]!.GetValue<string>(),
            envelope["signature"]!.GetValue<string>(), issued, notAfter, credentialRef);
        return id;
    }

    public async Task<CommandState?> GetAsync(Guid commandId, CancellationToken ct)
    {
        await using var command = await session.CommandAsync("select status, result::text, not_after from core.collector_commands where id = $1", ct, commandId);
        await using var reader = await command.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            return null;
        }

        var status = reader.GetString(0);
        var result = reader.IsDBNull(1) ? null : JsonNode.Parse(reader.GetString(1));
        var notAfter = reader.GetFieldValue<DateTimeOffset>(2);
        await reader.DisposeAsync();
        if (status is "queued" or "delivered" && notAfter <= time.GetUtcNow())
        {
            // Past notAfter without a result: the collector refuses it from now on, so it can no longer complete (§9.3 check 3).
            await session.ExecuteAsync("update core.collector_commands set status = 'expired' where id = $1 and status in ('queued', 'delivered')", ct, commandId);
            status = "expired";
        }

        return new CommandState(commandId, status, result);
    }

    /// <summary>
    /// Enqueues and waits for the result: <c>collector_offline</c> at once when the collector is not online, <c>timed_out</c> when no result
    /// comes within <paramref name="timeout"/>, otherwise the command's final state.
    /// </summary>
    public async Task<CommandOutcome> SendAsync(Guid collectorId, Guid? dataSourceId, string kind, JsonObject payload, Guid? credentialRef, TimeSpan timeout,
        CancellationToken ct)
    {
        var status = await session.ScalarAsync<string>("select status from core.collectors where id = $1", ct, collectorId);
        if (status != "online")
        {
            return new CommandOutcome("collector_offline", null, null);
        }

        var id = await EnqueueAsync(collectorId, dataSourceId, kind, payload, credentialRef, ct);
        // Waiting is in real time: the clock the commands are stamped with may be a test's fake one.
        var waited = System.Diagnostics.Stopwatch.StartNew();
        while (true)
        {
            var state = (await GetAsync(id, ct))!;
            if (state.Status is "completed" or "failed" or "expired")
            {
                return new CommandOutcome(state.Status, state.Result, id);
            }

            if (waited.Elapsed >= timeout)
            {
                await session.ExecuteAsync("update core.collector_commands set status = 'expired' where id = $1 and status in ('queued', 'delivered')", ct, id);
                return new CommandOutcome("timed_out", null, id);
            }

            await Task.Delay(TimeSpan.FromMilliseconds(250), ct);
        }
    }
}

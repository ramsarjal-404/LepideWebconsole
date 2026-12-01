using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Tenancy;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace Lepide.Infrastructure.Jobs;

/// <summary>
/// Delivers outbox events to every subscribed handler through <c>core.outbox_deliveries</c> (API §2.1): fan-out first, then each delivery
/// with its own attempts. A failing handler is retried with back-off for up to 10 attempts over about 24 hours; then the delivery is dead
/// and <c>core.event.dead_lettered.v1</c> is published, without the event's payload. A successful delivery is recorded in
/// <c>core.event_inbox</c>.
/// </summary>
public sealed class OutboxDispatcher(JobEngine engine, TenantDataSources sources, TimeProvider time, ILogger<OutboxDispatcher> logger)
{
    public const int MaxAttempts = 10;
    public const string DeadLetteredType = "core.event.dead_lettered.v1";

    // Waits after attempts 1 to 9: about 24 hours in all.
    private static readonly TimeSpan[] Backoff =
    [
        TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(15), TimeSpan.FromMinutes(30), TimeSpan.FromHours(1),
        TimeSpan.FromHours(2), TimeSpan.FromHours(4), TimeSpan.FromHours(6), TimeSpan.FromHours(10),
    ];

    private static readonly TimeSpan DeliveryLease = TimeSpan.FromMinutes(5);

    /// <summary>Fans out new events and runs every due delivery for the tenant. Returns the number of deliveries attempted.</summary>
    public async Task<int> DispatchAsync(TenantInfo tenant, Func<string, bool> moduleAllowed, CancellationToken ct)
    {
        List<IEventHandler> handlers;
        await using (var scope = engine.ScopeFor(tenant))
        {
            handlers = scope.ServiceProvider.GetServices<IEventHandler>().Where(h => moduleAllowed(h.Module)).ToList();
        }

        await FanOutAsync(tenant, handlers, ct);
        var attempted = 0;
        while (await TakeAsync(tenant, handlers.Select(h => h.Name).ToArray(), ct) is { } delivery)
        {
            attempted++;
            await DeliverAsync(tenant, delivery, ct);
        }

        return attempted;
    }

    private async Task FanOutAsync(TenantInfo tenant, IReadOnlyList<IEventHandler> handlers, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        await using var connection = await sources.For(tenant).OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        var events = new List<(Guid Id, string Type)>();
        await using (var select = new NpgsqlCommand(
            "select event_id, type from core.outbox_events where dispatched_at is null order by created_at limit 500 for update skip locked", connection, tx))
        await using (var reader = await select.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                events.Add((reader.GetGuid(0), reader.GetString(1)));
            }
        }

        foreach (var (id, type) in events)
        {
            foreach (var handler in handlers.Where(h => h.EventTypes.Contains(type)))
            {
                await using var insert = new NpgsqlCommand("""
                    insert into core.outbox_deliveries (event_id, handler, next_attempt_at, created_at) values ($1, $2, $3, $3) on conflict do nothing
                    """, connection, tx);
                insert.Parameters.AddWithValue(id);
                insert.Parameters.AddWithValue(handler.Name);
                insert.Parameters.AddWithValue(now);
                await insert.ExecuteNonQueryAsync(ct);
            }

            await using var mark = new NpgsqlCommand("update core.outbox_events set dispatched_at = $2 where event_id = $1", connection, tx);
            mark.Parameters.AddWithValue(id);
            mark.Parameters.AddWithValue(now);
            await mark.ExecuteNonQueryAsync(ct);
        }

        await tx.CommitAsync(ct);
    }

    private sealed record Delivery(Guid EventId, string Handler, int Attempts, EventEnvelope Envelope);

    private async Task<Delivery?> TakeAsync(TenantInfo tenant, string[] handlerNames, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        await using var connection = await sources.For(tenant).OpenConnectionAsync(ct);
        await using var command = new NpgsqlCommand("""
            with taken as (
                update core.outbox_deliveries d set locked_until = $2
                where (d.event_id, d.handler) = (
                    select event_id, handler from core.outbox_deliveries
                    where delivered_at is null and dead_at is null and next_attempt_at <= $1 and (locked_until is null or locked_until < $1)
                      and handler = any($3)
                    order by next_attempt_at for update skip locked limit 1)
                returning d.event_id, d.handler, d.attempts)
            select t.event_id, t.handler, t.attempts, e.type, e.occurred_at, e.subject_kind, e.subject_id, e.payload::text
            from taken t join core.outbox_events e on e.event_id = t.event_id
            """, connection);
        command.Parameters.AddWithValue(now);
        command.Parameters.AddWithValue(now + DeliveryLease);
        command.Parameters.AddWithValue(handlerNames);
        await using var reader = await command.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            return null;
        }

        var stored = JsonNode.Parse(reader.GetString(7))!;
        var envelope = new EventEnvelope(reader.GetGuid(0), reader.GetString(3), tenant.Id, reader.GetFieldValue<DateTimeOffset>(4),
            reader.IsDBNull(5) ? null : reader.GetString(5), reader.IsDBNull(6) ? null : reader.GetString(6), stored["data"]?.DeepClone() ?? new JsonObject());
        return new Delivery(reader.GetGuid(0), reader.GetString(1), reader.GetInt32(2), envelope);
    }

    private async Task DeliverAsync(TenantInfo tenant, Delivery delivery, CancellationToken ct)
    {
        string? errorCategory = null;
        await using (var scope = engine.ScopeFor(tenant))
        {
            var handler = scope.ServiceProvider.GetServices<IEventHandler>().Single(h => h.Name == delivery.Handler);
            try
            {
                await handler.HandleAsync(delivery.Envelope, ct);
            }
            catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                errorCategory = e is TimeoutException or OperationCanceledException ? "timeout" : e is NpgsqlException ? "database" : "handler_error";
                logger.LogWarning(e, "Handler {Handler} failed on event {EventId} ({Type}), attempt {Attempt}", delivery.Handler, delivery.EventId,
                    delivery.Envelope.Type, delivery.Attempts + 1);
            }
        }

        var now = time.GetUtcNow();
        var attempts = delivery.Attempts + 1;
        await using var connection = await sources.For(tenant).OpenConnectionAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        if (errorCategory is null)
        {
            await ExecAsync(connection, tx, """
                update core.outbox_deliveries set delivered_at = $3, attempts = $4, first_attempt_at = coalesce(first_attempt_at, $3), locked_until = null
                where event_id = $1 and handler = $2
                """, ct, delivery.EventId, delivery.Handler, now, attempts);
            await ExecAsync(connection, tx, "insert into core.event_inbox (consumer, event_id, processed_at) values ($1, $2, $3) on conflict do nothing", ct,
                delivery.Handler, delivery.EventId, now);
        }
        else if (attempts >= MaxAttempts)
        {
            await ExecAsync(connection, tx, """
                update core.outbox_deliveries set dead_at = $3, attempts = $4, first_attempt_at = coalesce(first_attempt_at, $3), last_error_category = $5,
                       locked_until = null
                where event_id = $1 and handler = $2
                """, ct, delivery.EventId, delivery.Handler, now, attempts, errorCategory);
            var data = new JsonObject
            {
                ["eventId"] = delivery.EventId.ToString(),
                ["eventType"] = delivery.Envelope.Type,
                ["subscriber"] = delivery.Handler,
                ["attempts"] = attempts,
                ["errorCategory"] = errorCategory,
            };
            var id = Guid.CreateVersion7();
            var envelope = new JsonObject
            {
                ["eventId"] = id.ToString(),
                ["type"] = DeadLetteredType,
                ["tenantId"] = tenant.Id.ToString(),
                ["occurredAt"] = now,
                ["recordedAt"] = now,
                ["producer"] = "core",
                ["correlationId"] = null,
                ["subject"] = new JsonObject { ["kind"] = "event", ["id"] = delivery.EventId.ToString() },
                ["data"] = data,
            };
            await ExecAsync(connection, tx, """
                insert into core.outbox_events (event_id, type, occurred_at, subject_kind, subject_id, payload) values ($1, $2, $3, 'event', $4, $5::jsonb)
                """, ct, id, DeadLetteredType, now, delivery.EventId.ToString(), envelope.ToJsonString());
        }
        else
        {
            await ExecAsync(connection, tx, """
                update core.outbox_deliveries set attempts = $4, next_attempt_at = $3, first_attempt_at = coalesce(first_attempt_at, $5),
                       last_error_category = $6, locked_until = null
                where event_id = $1 and handler = $2
                """, ct, delivery.EventId, delivery.Handler, now + Backoff[attempts - 1], attempts, now, errorCategory);
        }

        await tx.CommitAsync(ct);
    }

    private static async Task ExecAsync(NpgsqlConnection connection, NpgsqlTransaction tx, string sql, CancellationToken ct, params object[] values)
    {
        await using var command = new NpgsqlCommand(sql, connection, tx);
        foreach (var value in values)
        {
            command.Parameters.AddWithValue(value);
        }

        await command.ExecuteNonQueryAsync(ct);
    }
}

using System.Text.Json;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Audit;
using Lepide.Infrastructure.Tenancy;
using Npgsql;

namespace Lepide.Infrastructure.Data;

/// <summary>
/// One request's work in its tenant database: one connection, at most one transaction at a time (API §1.5 "one request is one
/// transaction in each database it writes"). At commit, queued events go to the outbox and audit entries onto the chain, as the
/// transaction's last statements. It is also the request's <see cref="IAuditLog"/> and <see cref="IEventPublisher"/>.
/// </summary>
public sealed class TenantSession(TenantContext tenant, ITenantDatabase database, AuditChain chain, ICurrentActor actor, TimeProvider time)
    : IAuditLog, IEventPublisher, IAsyncDisposable
{
    private static readonly JsonSerializerOptions EventJson = new(JsonSerializerDefaults.Web);
    private readonly List<(AuditEntry, AuditActor, string?, string?)> _pending = [];
    private readonly List<(Guid Id, string Type, string? SubjectKind, string? SubjectId, object Data)> _events = [];
    private NpgsqlConnection? _connection;
    private NpgsqlTransaction? _transaction;

    public int CommittedCount { get; private set; }

    public NpgsqlTransaction? Transaction => _transaction;

    public TenantContext Tenant => tenant;

    public async ValueTask<NpgsqlConnection> ConnectionAsync(CancellationToken ct)
    {
        _connection ??= await database.OpenAsync(ct);
        return _connection;
    }

    public async Task<NpgsqlTransaction> BeginAsync(CancellationToken ct, System.Data.IsolationLevel isolation = System.Data.IsolationLevel.ReadCommitted)
    {
        if (_transaction is not null)
        {
            throw new InvalidOperationException("A transaction is already open in this session.");
        }

        var connection = await ConnectionAsync(ct);
        _transaction = await connection.BeginTransactionAsync(isolation, ct);
        return _transaction;
    }

    public void Append(AuditEntry entry) =>
        _pending.Add((entry, entry.Actor ?? actor.Actor, actor.Ip, actor.CorrelationId));

    /// <summary>Queues an event for the outbox; written in the same transaction as the change, at commit (API §2.1).</summary>
    public void Publish(string type, object data, string? subjectKind = null, string? subjectId = null) =>
        _events.Add((Guid.CreateVersion7(), type, subjectKind, subjectId, data));

    /// <summary>Writes queued events and audit entries and commits. With no open transaction, opens one for them alone.</summary>
    public async Task CommitAsync(CancellationToken ct)
    {
        _transaction ??= await (await ConnectionAsync(ct)).BeginTransactionAsync(ct);
        await WriteEventsAsync(ct);
        await chain.AppendAsync(tenant, _connection!, _transaction, _pending, ct);
        await _transaction.CommitAsync(ct);
        CommittedCount += _pending.Count;
        _pending.Clear();
        await _transaction.DisposeAsync();
        _transaction = null;
    }

    public async Task RollbackAsync(CancellationToken ct)
    {
        _pending.Clear();
        _events.Clear();
        if (_transaction is not null)
        {
            await _transaction.RollbackAsync(ct);
            await _transaction.DisposeAsync();
            _transaction = null;
        }
    }

    private async Task WriteEventsAsync(CancellationToken ct)
    {
        var now = time.GetUtcNow();
        foreach (var (id, type, subjectKind, subjectId, data) in _events)
        {
            var envelope = new
            {
                eventId = id,
                type,
                tenantId = tenant.TenantId,
                occurredAt = now,
                recordedAt = now,
                producer = type.Split('.')[0],
                correlationId = actor.CorrelationId,
                subject = subjectKind is null ? null : new { kind = subjectKind, id = subjectId },
                data,
            };
            await using var insert = new NpgsqlCommand(
                "insert into core.outbox_events (event_id, type, occurred_at, subject_kind, subject_id, payload) values ($1, $2, $3, $4, $5, $6::jsonb)",
                _connection, _transaction);
            insert.Parameters.AddWithValue(id);
            insert.Parameters.AddWithValue(type);
            insert.Parameters.AddWithValue(now);
            insert.Parameters.AddWithValue((object?)subjectKind ?? DBNull.Value);
            insert.Parameters.AddWithValue((object?)subjectId ?? DBNull.Value);
            insert.Parameters.AddWithValue(JsonSerializer.Serialize(envelope, EventJson));
            await insert.ExecuteNonQueryAsync(ct);
        }

        _events.Clear();
    }

    public async ValueTask DisposeAsync()
    {
        if (_transaction is not null)
        {
            await _transaction.DisposeAsync();
        }

        if (_connection is not null)
        {
            await _connection.DisposeAsync();
        }
    }

    /// <summary>A command bound to this session's connection and open transaction. Null values become SQL null.</summary>
    public async Task<NpgsqlCommand> CommandAsync(string sql, CancellationToken ct, params object?[] values)
    {
        var command = new NpgsqlCommand(sql, await ConnectionAsync(ct), _transaction);
        foreach (var value in values)
        {
            command.Parameters.AddWithValue(value ?? DBNull.Value);
        }

        return command;
    }

    public async Task<int> ExecuteAsync(string sql, CancellationToken ct, params object?[] values)
    {
        await using var command = await CommandAsync(sql, ct, values);
        return await command.ExecuteNonQueryAsync(ct);
    }

    public async Task<T?> ScalarAsync<T>(string sql, CancellationToken ct, params object?[] values)
    {
        await using var command = await CommandAsync(sql, ct, values);
        var result = await command.ExecuteScalarAsync(ct);
        return result switch
        {
            null or DBNull => default,
            // timestamptz arrives as a UTC DateTime from ExecuteScalar.
            DateTime dt when typeof(T) == typeof(DateTimeOffset) || typeof(T) == typeof(DateTimeOffset?) =>
                (T)(object)new DateTimeOffset(DateTime.SpecifyKind(dt, DateTimeKind.Utc)),
            _ => (T)result,
        };
    }
}

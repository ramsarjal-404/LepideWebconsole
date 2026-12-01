using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Audit;
using Lepide.Infrastructure.Tenancy;
using Npgsql;

namespace Lepide.Infrastructure.Data;

/// <summary>
/// One request's work in its tenant database: one connection, at most one transaction at a time (API §1.5 "one request is one
/// transaction in each database it writes"). Audit entries appended during the transaction are written onto the chain as its last
/// statements, then the transaction commits. Also the request's <see cref="IAuditLog"/>.
/// </summary>
public sealed class TenantSession(TenantContext tenant, ITenantDatabase database, AuditChain chain, ICurrentActor actor) : IAuditLog, IAsyncDisposable
{
    private readonly List<(AuditEntry, AuditActor, string?, string?)> _pending = [];
    private NpgsqlConnection? _connection;
    private NpgsqlTransaction? _transaction;

    public int CommittedCount { get; private set; }

    public NpgsqlTransaction? Transaction => _transaction;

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

    /// <summary>Writes the pending audit entries and commits. With no open transaction, opens one for the entries alone.</summary>
    public async Task CommitAsync(CancellationToken ct)
    {
        _transaction ??= await (await ConnectionAsync(ct)).BeginTransactionAsync(ct);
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
        if (_transaction is not null)
        {
            await _transaction.RollbackAsync(ct);
            await _transaction.DisposeAsync();
            _transaction = null;
        }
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

    /// <summary>A command bound to this session's connection and open transaction.</summary>
    public async Task<NpgsqlCommand> CommandAsync(string sql, CancellationToken ct, params object?[] values)
    {
        var command = new NpgsqlCommand(sql, await ConnectionAsync(ct), _transaction);
        foreach (var value in values)
        {
            command.Parameters.AddWithValue(value ?? DBNull.Value);
        }

        return command;
    }
}

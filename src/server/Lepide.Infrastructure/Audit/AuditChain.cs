using System.Security.Cryptography;
using System.Text;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Security;
using Lepide.Infrastructure.Tenancy;
using Npgsql;
using NpgsqlTypes;

namespace Lepide.Infrastructure.Audit;

/// <summary>
/// The keyed hash chain of core.md §9.4. To append: lock <c>audit_log_head</c> FOR UPDATE as the last statement before commit;
/// seq = last_seq + 1; prev_hash = last_hash; hash = HMAC-SHA-256(audit key, prev_hash ‖ canonical). The first entry's prev_hash is
/// HMAC-SHA-256 of the tenant ID's 16 bytes under the same key.
/// </summary>
public sealed class AuditChain(TenantKeyRing keys, TenantCacheFactory caches, TimeProvider time)
{
    private readonly TenantCache<string, byte[]> _auditKeys = caches.Create<string, byte[]>(TimeSpan.FromMinutes(30));

    public static byte[] Genesis(byte[] auditKey, Guid tenantId) => HMACSHA256.HashData(auditKey, tenantId.ToByteArray());

    public static byte[] Link(byte[] auditKey, byte[] prevHash, string canonical) =>
        HMACSHA256.HashData(auditKey, (byte[])[.. prevHash, .. Encoding.UTF8.GetBytes(canonical)]);

    /// <summary>The tenant's audit key, read from the vault (purpose <c>audit_chain_key</c>).</summary>
    public ValueTask<byte[]> GetKeyAsync(TenantContext tenant, NpgsqlConnection connection, NpgsqlTransaction? transaction, CancellationToken ct) =>
        _auditKeys.GetOrAddAsync(tenant, "audit_chain_key", async c =>
        {
            await using var command = new NpgsqlCommand(
                "select id, ciphertext from core.secrets where purpose = 'audit_chain_key' order by created_at limit 1", connection, transaction);
            await using var reader = await command.ExecuteReaderAsync(c);
            if (!await reader.ReadAsync(c))
            {
                throw new InvalidOperationException("The tenant has no audit key.");
            }

            var id = reader.GetGuid(0);
            var ciphertext = (byte[])reader[1];
            await reader.CloseAsync();
            var tenantKey = await keys.GetKeyAsync(tenant, c);
            return Aead.Open(tenantKey, ciphertext, [.. tenant.TenantId.ToByteArray(), .. id.ToByteArray()]);
        }, ct);

    /// <summary>Appends entries in order. Must run inside the caller's transaction, as its last statements.</summary>
    public async Task AppendAsync(TenantContext tenant, NpgsqlConnection connection, NpgsqlTransaction transaction,
        IReadOnlyList<(AuditEntry Entry, AuditActor Actor, string? Ip, string? CorrelationId)> entries, CancellationToken ct)
    {
        if (entries.Count == 0)
        {
            return;
        }

        var key = await GetKeyAsync(tenant, connection, transaction, ct);
        long lastSeq;
        byte[] lastHash;
        await using (var head = new NpgsqlCommand("select last_seq, last_hash from core.audit_log_head for update", connection, transaction))
        await using (var reader = await head.ExecuteReaderAsync(ct))
        {
            await reader.ReadAsync(ct);
            lastSeq = reader.GetInt64(0);
            lastHash = reader.IsDBNull(1) ? Genesis(key, tenant.TenantId) : (byte[])reader[1];
        }

        var occurredAt = AuditCanonicalWriter.TruncateToMicroseconds(time.GetUtcNow());
        foreach (var (entry, actor, ip, correlationId) in entries)
        {
            var seq = ++lastSeq;
            var record = new AuditRecord(seq, occurredAt, actor.Kind, actor.Id, actor.Name, entry.Action, entry.TargetKind, entry.TargetId,
                entry.TargetName, entry.Outcome, entry.Summary, entry.Details, ip, correlationId);
            var canonical = AuditCanonicalWriter.Write(record);
            var hash = Link(key, lastHash, canonical);

            await using var insert = new NpgsqlCommand("""
                insert into core.audit_log (seq, occurred_at, actor_kind, actor_id, actor_name, action, target_kind, target_id, target_name,
                    outcome, summary, details, ip, correlation_id, prev_hash, hash, canonical)
                values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
                """, connection, transaction);
            insert.Parameters.AddWithValue(seq);
            insert.Parameters.AddWithValue(occurredAt);
            insert.Parameters.AddWithValue(actor.Kind);
            insert.Parameters.AddWithValue((object?)actor.Id ?? DBNull.Value);
            insert.Parameters.AddWithValue(actor.Name);
            insert.Parameters.AddWithValue(entry.Action);
            insert.Parameters.AddWithValue((object?)entry.TargetKind ?? DBNull.Value);
            insert.Parameters.AddWithValue((object?)entry.TargetId ?? DBNull.Value);
            insert.Parameters.AddWithValue((object?)entry.TargetName ?? DBNull.Value);
            insert.Parameters.AddWithValue(entry.Outcome);
            insert.Parameters.AddWithValue(entry.Summary);
            insert.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Jsonb, Value = (object?)entry.Details?.ToJsonString() ?? DBNull.Value });
            insert.Parameters.AddWithValue((object?)ip ?? DBNull.Value);
            insert.Parameters.AddWithValue((object?)correlationId ?? DBNull.Value);
            insert.Parameters.AddWithValue(lastHash);
            insert.Parameters.AddWithValue(hash);
            insert.Parameters.AddWithValue(canonical);
            await insert.ExecuteNonQueryAsync(ct);
            lastHash = hash;
        }

        await using var update = new NpgsqlCommand("update core.audit_log_head set last_seq = $1, last_hash = $2", connection, transaction);
        update.Parameters.AddWithValue(lastSeq);
        update.Parameters.AddWithValue(lastHash);
        await update.ExecuteNonQueryAsync(ct);
    }
}

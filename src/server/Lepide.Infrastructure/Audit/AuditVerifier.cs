using System.Data;
using System.Diagnostics;
using System.Text.Json.Nodes;
using Lepide.Infrastructure.Tenancy;
using Npgsql;

namespace Lepide.Infrastructure.Audit;

public sealed record AuditVerification(string Result, long? FirstBadSeq, string? Reason, long HeadSeq, DateTimeOffset CheckedAt)
{
    public bool Ok => Result == "ok";
}

/// <summary>Writes an anchor to the Windows event log (source "Lepide Server", event 4100). Best effort; the control-plane anchor is the one verification reads.</summary>
public interface IAnchorEventLog
{
    void Write(Guid tenantId, long seq, byte[] hash);
}

public sealed class WindowsAnchorEventLog : IAnchorEventLog
{
    public void Write(Guid tenantId, long seq, byte[] hash)
    {
        try
        {
            EventLog.WriteEntry("Lepide Server", $"Audit anchor: tenant {tenantId}, sequence {seq}, hash {Convert.ToHexString(hash)}.", EventLogEntryType.Information, 4100);
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or InvalidOperationException or ArgumentException or System.ComponentModel.Win32Exception)
        {
            // The source is registered by the installer (M11). Until then the control-plane anchor stands alone.
        }
    }
}

/// <summary>
/// <c>core.audit_log.verify</c> and <c>core.audit_log.anchor</c> (core.md §9.4, §7). Verification runs in one REPEATABLE READ
/// transaction: anchor check, a walk of every remaining entry from the retention checkpoint (or the genesis value) recomputing each HMAC
/// and comparing the stored canonical text with the row's columns, no gap in seq, and the walk ending at the head.
/// </summary>
public sealed class AuditVerifier(AuditChain chain, ControlPlane controlPlane, IAnchorEventLog eventLog, TimeProvider time)
{
    public async Task<AuditVerification> VerifyAsync(TenantContext tenant, NpgsqlConnection connection, CancellationToken ct)
    {
        var checkedAt = time.GetUtcNow();
        AuditVerification result;
        await using var tx = await connection.BeginTransactionAsync(IsolationLevel.RepeatableRead, ct);
        result = await VerifyInSnapshot(tenant, connection, tx, checkedAt, ct);

        // Written in the same snapshot, so the checkpoint names the head this run walked to, never one appended after it (§9.4, M1-R3).
        await using var insert = new NpgsqlCommand("""
            insert into core.audit_log_checkpoints (id, kind, seq, hash, result, first_bad_seq, reason, created_at)
            select $1, 'verification', h.last_seq, h.last_hash, $2, $3, $4, $5 from core.audit_log_head h
            """, connection, tx);
        insert.Parameters.AddWithValue(Guid.CreateVersion7());
        insert.Parameters.AddWithValue(result.Result);
        insert.Parameters.AddWithValue((object?)result.FirstBadSeq ?? DBNull.Value);
        insert.Parameters.AddWithValue((object?)result.Reason ?? DBNull.Value);
        insert.Parameters.AddWithValue(checkedAt);
        await insert.ExecuteNonQueryAsync(ct);
        await tx.CommitAsync(ct);
        return result;
    }

    private async Task<AuditVerification> VerifyInSnapshot(TenantContext tenant, NpgsqlConnection connection, NpgsqlTransaction tx, DateTimeOffset checkedAt, CancellationToken ct)
    {
        var key = await chain.GetKeyAsync(tenant, connection, tx, ct);

        long headSeq;
        byte[]? headHash;
        await using (var head = new NpgsqlCommand("select last_seq, last_hash from core.audit_log_head", connection, tx))
        await using (var reader = await head.ExecuteReaderAsync(ct))
        {
            if (!await reader.ReadAsync(ct))
            {
                return new AuditVerification("broken", 0, "truncated_or_rewritten", 0, checkedAt);
            }

            headSeq = reader.GetInt64(0);
            headHash = reader.IsDBNull(1) ? null : (byte[])reader[1];
        }

        AuditVerification Broken(long firstBad, string reason) => new("broken", firstBad, reason, headSeq, checkedAt);

        (long Seq, byte[] Hash)? retention = null;
        await using (var command = new NpgsqlCommand(
            "select seq, hash from core.audit_log_checkpoints where kind = 'retention' order by seq desc limit 1", connection, tx))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            if (await reader.ReadAsync(ct))
            {
                retention = (reader.GetInt64(0), (byte[])reader[1]);
            }
        }

        // Step 2: the latest anchor, kept outside the tenant database.
        var anchor = await LatestAnchorAsync(tenant.TenantId, ct);
        if (anchor is { } a)
        {
            if (headSeq < a.Seq)
            {
                return Broken(a.Seq, "truncated_or_rewritten");
            }

            await using var command = new NpgsqlCommand("select hash from core.audit_log where seq = $1", connection, tx);
            command.Parameters.AddWithValue(a.Seq);
            var anchoredHash = await command.ExecuteScalarAsync(ct) as byte[];
            if (anchoredHash is not null)
            {
                if (!anchoredHash.AsSpan().SequenceEqual(a.Hash))
                {
                    return Broken(a.Seq, "truncated_or_rewritten");
                }
            }
            else if (retention is null || retention.Value.Seq < a.Seq)
            {
                return Broken(a.Seq, "truncated_or_rewritten");
            }
        }

        // Step 3: walk the chain.
        var expectedSeq = (retention?.Seq ?? 0) + 1;
        var prevHash = retention?.Hash ?? AuditChain.Genesis(key, tenant.TenantId);
        await using (var walk = new NpgsqlCommand("""
            select seq, occurred_at, actor_kind, actor_id, actor_name, action, target_kind, target_id, target_name, outcome, summary,
                   details::text, ip, correlation_id, prev_hash, hash, canonical
            from core.audit_log where seq >= $1 order by seq
            """, connection, tx))
        {
            walk.Parameters.AddWithValue(expectedSeq);
            await using var reader = await walk.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                var seq = reader.GetInt64(0);
                if (seq != expectedSeq)
                {
                    return Broken(expectedSeq, "gap");
                }

                var record = new AuditRecord(
                    seq,
                    reader.GetFieldValue<DateTimeOffset>(1),
                    reader.GetString(2),
                    reader.IsDBNull(3) ? null : reader.GetGuid(3),
                    reader.GetString(4),
                    reader.GetString(5),
                    reader.IsDBNull(6) ? null : reader.GetString(6),
                    reader.IsDBNull(7) ? null : reader.GetString(7),
                    reader.IsDBNull(8) ? null : reader.GetString(8),
                    reader.GetString(9),
                    reader.GetString(10),
                    reader.IsDBNull(11) ? null : JsonNode.Parse(reader.GetString(11)),
                    reader.IsDBNull(12) ? null : reader.GetString(12),
                    reader.IsDBNull(13) ? null : reader.GetString(13));
                var storedPrev = (byte[])reader[14];
                var storedHash = (byte[])reader[15];
                var canonical = reader.GetString(16);

                if (!ColumnsMatchCanonical(record, canonical) || !storedPrev.AsSpan().SequenceEqual(prevHash))
                {
                    return Broken(seq, "entry_changed");
                }

                var hash = AuditChain.Link(key, prevHash, canonical);
                if (!hash.AsSpan().SequenceEqual(storedHash))
                {
                    return Broken(seq, "entry_changed");
                }

                prevHash = hash;
                expectedSeq++;
            }
        }

        // Step 4: the walk must end at the head.
        if (expectedSeq - 1 != headSeq || (headSeq > 0 && (headHash is null || !headHash.AsSpan().SequenceEqual(prevHash))))
        {
            return Broken(Math.Min(expectedSeq, headSeq), expectedSeq - 1 < headSeq ? "gap" : "truncated_or_rewritten");
        }

        return new AuditVerification("ok", null, null, headSeq, checkedAt);
    }

    /// <summary>
    /// Compares each column with the stored canonical text. The text is compared through the canonical writer, so jsonb's normalisation
    /// of <c>details</c> can never cause a false alarm.
    /// </summary>
    private static bool ColumnsMatchCanonical(AuditRecord fromColumns, string canonical)
    {
        JsonArray stored;
        try
        {
            stored = JsonNode.Parse(canonical)!.AsArray();
        }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or InvalidOperationException)
        {
            return false;
        }

        if (stored.Count != 14)
        {
            return false;
        }

        var expected = JsonNode.Parse(AuditCanonicalWriter.Write(fromColumns))!.AsArray();
        for (var i = 0; i < 14; i++)
        {
            if (AuditCanonicalWriter.Canonicalize(stored[i]) != AuditCanonicalWriter.Canonicalize(expected[i]))
            {
                return false;
            }
        }

        return true;
    }

    private async Task<(long Seq, byte[] Hash)?> LatestAnchorAsync(Guid tenantId, CancellationToken ct)
    {
        await using var control = await controlPlane.OpenAsync(ct);
        await using var command = new NpgsqlCommand("select seq, hash from audit_anchors where tenant_id = $1 order by seq desc limit 1", control);
        command.Parameters.AddWithValue(tenantId);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? (reader.GetInt64(0), (byte[])reader[1]) : null;
    }

    /// <summary>Copies the newest unanchored <c>ok</c> verification checkpoint to the control plane and the Windows event log.</summary>
    public async Task<bool> AnchorAsync(TenantContext tenant, NpgsqlConnection connection, CancellationToken ct)
    {
        Guid id;
        long seq;
        byte[] hash;
        await using (var command = new NpgsqlCommand("""
            select id, seq, hash from core.audit_log_checkpoints
            where kind = 'verification' and result = 'ok' and anchored_at is null and hash is not null
            order by ordinal desc limit 1
            """, connection))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            if (!await reader.ReadAsync(ct))
            {
                return false;
            }

            (id, seq, hash) = (reader.GetGuid(0), reader.GetInt64(1), (byte[])reader[2]);
        }

        await using (var control = await controlPlane.OpenAsync(ct))
        await using (var insert = new NpgsqlCommand(
            "insert into audit_anchors (tenant_id, seq, hash, verified_at) values ($1, $2, $3, $4) on conflict do nothing", control))
        {
            insert.Parameters.AddWithValue(tenant.TenantId);
            insert.Parameters.AddWithValue(seq);
            insert.Parameters.AddWithValue(hash);
            insert.Parameters.AddWithValue(time.GetUtcNow());
            await insert.ExecuteNonQueryAsync(ct);
        }

        eventLog.Write(tenant.TenantId, seq, hash);
        await using var mark = new NpgsqlCommand("update core.audit_log_checkpoints set anchored_at = $2 where id = $1", connection);
        mark.Parameters.AddWithValue(id);
        mark.Parameters.AddWithValue(time.GetUtcNow());
        await mark.ExecuteNonQueryAsync(ct);
        return true;
    }

    /// <summary>The result of the last verification run, for <c>GET /audit-log/integrity</c>.</summary>
    public static async Task<AuditVerification?> LastResultAsync(NpgsqlConnection connection, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select result, first_bad_seq, reason, seq, created_at from core.audit_log_checkpoints
            where kind = 'verification' order by ordinal desc limit 1
            """, connection);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct)
            ? new AuditVerification(reader.GetString(0), reader.IsDBNull(1) ? null : reader.GetInt64(1), reader.IsDBNull(2) ? null : reader.GetString(2),
                reader.GetInt64(3), reader.GetFieldValue<DateTimeOffset>(4))
            : null;
    }
}

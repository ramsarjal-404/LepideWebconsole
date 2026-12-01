using System.Security.Cryptography;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Security;
using Npgsql;

namespace Lepide.Infrastructure.Tenancy;

/// <summary>Unwraps and caches each tenant's data-encryption key (keyed by tenant, through the factory).</summary>
public sealed class TenantKeyRing(ControlPlane controlPlane, MasterKey masterKey, TenantCacheFactory caches)
{
    private readonly TenantCache<int, byte[]> _keys = caches.Create<int, byte[]>(TimeSpan.FromMinutes(30));

    public const int CurrentKeyVersion = 1;

    public ValueTask<byte[]> GetKeyAsync(TenantContext tenant, CancellationToken ct) =>
        _keys.GetOrAddAsync(tenant, CurrentKeyVersion, async c =>
        {
            var wrapped = await controlPlane.GetWrappedTenantKeyAsync(tenant.TenantId, c)
                ?? throw new InvalidOperationException("The tenant has no data-encryption key.");
            return masterKey.UnwrapTenantKey(tenant.TenantId, wrapped);
        }, ct);
}

public sealed class SecretVault(TenantContext tenant, ITenantDatabase database, TenantKeyRing keys, TimeProvider time) : ISecretVault
{
    public Task<Guid> StoreAsync(string purpose, byte[] value, CancellationToken ct) => Insert(purpose, value, null, ct);

    public Task<Guid> StorePendingAsync(string purpose, byte[] value, TimeSpan timeToLive, CancellationToken ct)
        => Insert(purpose, value, time.GetUtcNow() + timeToLive, ct);

    public async Task PromoteAsync(Guid reference, CancellationToken ct)
    {
        await using var connection = await database.OpenAsync(ct);
        await using var command = new NpgsqlCommand("update core.secrets set pending_until = null where id = $1", connection);
        command.Parameters.AddWithValue(reference);
        await command.ExecuteNonQueryAsync(ct);
    }

    public async Task DeleteAsync(Guid reference, CancellationToken ct)
    {
        await using var connection = await database.OpenAsync(ct);
        await using var command = new NpgsqlCommand("delete from core.secrets where id = $1", connection);
        command.Parameters.AddWithValue(reference);
        await command.ExecuteNonQueryAsync(ct);
    }

    public async Task<byte[]?> RevealAsync(Guid reference, CancellationToken ct)
    {
        await using var connection = await database.OpenAsync(ct);
        await using var command = new NpgsqlCommand("select ciphertext, pending_until from core.secrets where id = $1", connection);
        command.Parameters.AddWithValue(reference);
        await using var reader = await command.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            return null;
        }

        var ciphertext = (byte[])reader[0];
        if (!reader.IsDBNull(1) && reader.GetFieldValue<DateTimeOffset>(1) <= time.GetUtcNow())
        {
            return null;
        }

        var key = await keys.GetKeyAsync(tenant, ct);
        return Aead.Open(key, ciphertext, AssociatedData(reference));
    }

    private async Task<Guid> Insert(string purpose, byte[] value, DateTimeOffset? pendingUntil, CancellationToken ct)
    {
        var id = Guid.CreateVersion7();
        var key = await keys.GetKeyAsync(tenant, ct);
        var ciphertext = Aead.Seal(key, value, AssociatedData(id));
        await using var connection = await database.OpenAsync(ct);
        await using var command = new NpgsqlCommand(
            "insert into core.secrets (id, purpose, ciphertext, key_version, pending_until, created_at) values ($1, $2, $3, $4, $5, $6)", connection);
        command.Parameters.AddWithValue(id);
        command.Parameters.AddWithValue(purpose);
        command.Parameters.AddWithValue(ciphertext);
        command.Parameters.AddWithValue(TenantKeyRing.CurrentKeyVersion);
        command.Parameters.AddWithValue((object?)pendingUntil ?? DBNull.Value);
        command.Parameters.AddWithValue(time.GetUtcNow());
        await command.ExecuteNonQueryAsync(ct);
        return id;
    }

    private byte[] AssociatedData(Guid secretId) => [.. tenant.TenantId.ToByteArray(), .. secretId.ToByteArray()];

    /// <summary>Generates key material for a new tenant.</summary>
    public static byte[] NewKey() => RandomNumberGenerator.GetBytes(32);
}

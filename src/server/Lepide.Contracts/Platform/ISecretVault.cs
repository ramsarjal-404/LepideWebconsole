namespace Lepide.Contracts.Platform;

/// <summary>
/// Tenant secrets (core.md §9.12, BD-39). Values are encrypted in the tenant's own database under the tenant's key; callers keep only the
/// reference. No API ever returns a value.
/// </summary>
public interface ISecretVault
{
    Task<Guid> StoreAsync(string purpose, byte[] value, CancellationToken ct);

    /// <summary>Stores a secret that has not yet been proved to work; it is deleted by <c>core.secrets.sweep</c> unless promoted in time.</summary>
    Task<Guid> StorePendingAsync(string purpose, byte[] value, TimeSpan timeToLive, CancellationToken ct);

    Task PromoteAsync(Guid reference, CancellationToken ct);

    Task DeleteAsync(Guid reference, CancellationToken ct);

    /// <summary>The value, or null when the reference does not exist in this tenant (or has expired while pending).</summary>
    Task<byte[]?> RevealAsync(Guid reference, CancellationToken ct);
}

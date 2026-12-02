namespace Lepide.Contracts.Platform;

/// <summary>The answer to "may one more counted item be added?" (core.md §9.5).</summary>
public sealed record LimitCheck(bool Allowed, string? Detail);

/// <summary>
/// The two questions every module asks about the licence, defined once (core.md §9.5), plus <see cref="CheckCanAddAsync"/> for Core's own
/// services that add a counted item.
/// </summary>
public interface IEntitlements
{
    /// <summary>
    /// True whenever the module is in the tenant's licence, whatever its expiry state. False for a module that is not in the licence and for
    /// a module that is not built yet. Core is always licensed.
    /// </summary>
    ValueTask<bool> IsLicensedAsync(string module, CancellationToken ct);

    /// <summary><c>active</c>, <c>grace</c> or <c>expired</c> for the licence as a whole; no licence, active and expiring all answer active.</summary>
    ValueTask<string> GetStateAsync(CancellationToken ct);

    ValueTask<LimitCheck> CheckCanAddAsync(string metric, CancellationToken ct);
}

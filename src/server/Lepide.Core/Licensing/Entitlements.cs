using System.Collections.Concurrent;
using System.Globalization;
using System.Text.Json.Nodes;
using Lepide.Contracts;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Jobs;
using Lepide.Infrastructure.Licensing;
using Lepide.Infrastructure.Modules;
using Lepide.Infrastructure.Security;
using Lepide.Infrastructure.Testing;
using Lepide.Infrastructure.Tenancy;
using Npgsql;

namespace Lepide.Core.Licensing;

/// <summary>The modules built at this milestone (core.md §9.5): a module that is not built is never licensed.</summary>
public sealed class BuiltModules(IEnumerable<string> names)
{
    public BuiltModules(IEnumerable<IModule> modules)
        : this(modules.Where(m => m.Built).Select(m => m.Name))
    {
    }

    public IReadOnlySet<string> Names { get; } = names.ToHashSet(StringComparer.Ordinal);
}

/// <summary>The tenant's stored licence as the entitlements read it.</summary>
public sealed record StoredLicence(LicenceDocument Document, string Provider, string KeyId, string StoredStatus, DateTimeOffset ActivatedAt, string ActivatedBy,
    DateTimeOffset? LastCheckedAt);

/// <summary>
/// Entitlements cached in memory per tenant for 5 minutes and dropped on activation (core.md §9.5), and the Testing override (§9.14), which
/// is honoured only when the Testing switches are on.
/// </summary>
public sealed class EntitlementsStore(TenantCacheFactory caches, ControlPlane controlPlane, TestingSwitches testing) : IEntitlementOverrides
{
    private readonly TenantCache<string, StoredLicence?> _cache = caches.Create<string, StoredLicence?>(TimeSpan.FromMinutes(5));
    private readonly ConcurrentDictionary<Guid, EntitlementOverride> _overrides = new();

    public ValueTask<StoredLicence?> GetAsync(TenantContext tenant, CancellationToken ct) =>
        _cache.GetOrAddAsync(tenant, "licence", c => ReadAsync(controlPlane, tenant.TenantId, c), ct);

    public void Forget(TenantContext tenant) => _cache.Remove(tenant, "licence");

    public EntitlementOverride? OverrideFor(Guid tenantId) => testing.Enabled ? _overrides.GetValueOrDefault(tenantId) : null;

    public void Set(Guid tenantId, EntitlementOverride value) => _overrides[tenantId] = value;

    public void Clear(Guid tenantId) => _overrides.TryRemove(tenantId, out _);

    public static async Task<StoredLicence?> ReadAsync(ControlPlane controlPlane, Guid tenantId, CancellationToken ct)
    {
        await using var connection = await controlPlane.OpenAsync(ct);
        await using var command = new NpgsqlCommand(
            "select document::text, provider, key_id, status, activated_at, activated_by, last_checked_at from licences where tenant_id = $1", connection);
        command.Parameters.AddWithValue(tenantId);
        await using var reader = await command.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            return null;
        }

        return new StoredLicence(LicenceCodec.Read(JsonNode.Parse(reader.GetString(0))!.AsObject()), reader.GetString(1), reader.GetString(2), reader.GetString(3),
            reader.GetFieldValue<DateTimeOffset>(4), reader.GetString(5), reader.IsDBNull(6) ? null : reader.GetFieldValue<DateTimeOffset>(6));
    }
}

/// <summary><see cref="IEntitlements"/> for the current tenant (core.md §9.5).</summary>
public sealed class Entitlements(TenantContext tenant, EntitlementsStore store, BuiltModules built, Lepide.Infrastructure.Data.TenantSession session,
    TimeProvider time) : IEntitlements
{
    public async ValueTask<bool> IsLicensedAsync(string module, CancellationToken ct)
    {
        if (module == ModuleNames.Core)
        {
            return true;
        }

        if (!built.Names.Contains(module))
        {
            return false;
        }

        if (store.OverrideFor(tenant.TenantId)?.Modules is { } overridden)
        {
            return overridden.Contains(module);
        }

        return (await store.GetAsync(tenant, ct))?.Document.Modules.Contains(module) ?? false;
    }

    public async ValueTask<string> GetStateAsync(CancellationToken ct) =>
        store.OverrideFor(tenant.TenantId)?.State ?? LicenceStatus.Of((await store.GetAsync(tenant, ct))?.Document, time.GetUtcNow()).State;

    /// <summary>
    /// A counted item may be added while its metric is under the limit (null limit: unlimited; a missing metric: 0). No licence: nothing that
    /// is counted may be added. Usage comes from the latest metering.
    /// </summary>
    public async ValueTask<LimitCheck> CheckCanAddAsync(string metric, CancellationToken ct)
    {
        var licence = await store.GetAsync(tenant, ct);
        var overridden = store.OverrideFor(tenant.TenantId)?.Limits;
        if (licence is null && overridden is null)
        {
            return new LimitCheck(false, "No licence is active. Activate a licence first.");
        }

        long? limit = overridden is not null && overridden.TryGetValue(metric, out var o) ? o
            : licence is not null && licence.Document.Limits.TryGetValue(metric, out var l) ? l : 0;
        if (limit is null)
        {
            return new LimitCheck(true, null);
        }

        var used = await session.ScalarAsync<long?>("select used from core.licence_usage where metric = $1", ct, metric) ?? 0;
        return used < limit
            ? new LimitCheck(true, null)
            : new LimitCheck(false, string.Create(CultureInfo.InvariantCulture,
                $"Your licence covers {limit:N0} {Metrics.Label(metric)} and all {used:N0} are in use."));
    }
}

/// <summary>The metered metrics of core.md §9.5 and their labels.</summary>
public static class Metrics
{
    public static readonly IReadOnlyList<(string Key, string Label)> All =
    [
        ("active_directory_domains", "Active Directory domains"),
        ("windows_file_servers", "Windows file servers"),
        ("entra_id_tenants", "Entra ID tenants"),
        ("microsoft_365_tenants", "Microsoft 365 tenants"),
        ("enabled_users", "enabled users"),
    ];

    public static string Label(string metric) => All.FirstOrDefault(m => m.Key == metric).Label ?? metric;
}

/// <summary>Jobs, schedules and handlers of an unlicensed module are not run (core.md §7); Core's always are.</summary>
public sealed class EntitlementModuleGate(EntitlementsStore store, BuiltModules built) : IModuleGate
{
    public async Task<Func<string, bool>> ForTenantAsync(TenantInfo tenant, CancellationToken ct)
    {
        var context = new TenantContext();
        context.Set(tenant);
        var modules = store.OverrideFor(tenant.Id)?.Modules?.ToHashSet(StringComparer.Ordinal)
            ?? (await store.GetAsync(context, ct))?.Document.Modules.ToHashSet(StringComparer.Ordinal)
            ?? [];
        return module => module == ModuleNames.Core || (built.Names.Contains(module) && modules.Contains(module));
    }
}

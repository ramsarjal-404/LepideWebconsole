using System.Collections.Concurrent;
using Lepide.Infrastructure.Configuration;
using Npgsql;

namespace Lepide.Infrastructure.Tenancy;

/// <summary>A tenant as the control plane records it.</summary>
public sealed record TenantInfo(Guid Id, string ShortId, string Name, string Status, string DatabaseName)
{
    public bool IsActive => Status == "active";

    /// <summary>The short ID is the last 12 hexadecimal digits of the tenant's ID (core.md §9.1).</summary>
    public static string ShortIdOf(Guid id) => id.ToString("N")[^12..];
}

/// <summary>
/// The tenant of the current request or job. Set once, by tenant resolution or by the job worker; nothing in a request can change it.
/// </summary>
public sealed class TenantContext
{
    private TenantInfo? _tenant;

    public bool IsSet => _tenant is not null;

    public TenantInfo Tenant => _tenant ?? throw new InvalidOperationException("No tenant has been resolved for this request.");

    public Guid TenantId => Tenant.Id;

    public void Set(TenantInfo tenant)
    {
        if (_tenant is not null && _tenant.Id != tenant.Id)
        {
            throw new InvalidOperationException("The tenant of a request cannot be changed once set.");
        }

        _tenant = tenant;
    }
}

/// <summary>Read access to the control plane (<c>&lt;prefix&gt;control</c>) as the run-time role.</summary>
public sealed class ControlPlane(ServerConfiguration configuration) : IAsyncDisposable
{
    private readonly NpgsqlDataSource _dataSource = NpgsqlDataSource.Create(configuration.AppConnectionString(configuration.ControlDatabase));

    public ValueTask<NpgsqlConnection> OpenAsync(CancellationToken ct) => _dataSource.OpenConnectionAsync(ct);

    public async Task<IReadOnlyList<TenantInfo>> GetTenantsAsync(CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct);
        await using var command = new NpgsqlCommand("select id, short_id, name, status, database_name from tenants order by created_at", connection);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var list = new List<TenantInfo>();
        while (await reader.ReadAsync(ct))
        {
            list.Add(new TenantInfo(reader.GetGuid(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), reader.GetString(4)));
        }

        return list;
    }

    /// <summary>The tenant that owns <paramref name="host"/>, or null.</summary>
    public async Task<Guid?> GetTenantIdByHostAsync(string host, CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct);
        await using var command = new NpgsqlCommand("select tenant_id from tenant_hosts where host = $1", connection);
        command.Parameters.AddWithValue(host);
        var result = await command.ExecuteScalarAsync(ct);
        return result as Guid?;
    }

    public async Task<IReadOnlyList<string>> GetHostsAsync(Guid tenantId, CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct);
        await using var command = new NpgsqlCommand("select host from tenant_hosts where tenant_id = $1 order by is_primary desc, host", connection);
        command.Parameters.AddWithValue(tenantId);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var hosts = new List<string>();
        while (await reader.ReadAsync(ct))
        {
            hosts.Add(reader.GetString(0));
        }

        return hosts;
    }

    public async Task<byte[]?> GetWrappedTenantKeyAsync(Guid tenantId, CancellationToken ct)
    {
        await using var connection = await OpenAsync(ct);
        await using var command = new NpgsqlCommand(
            "select wrapped_key from tenant_keys where tenant_id = $1 order by key_version desc limit 1", connection);
        command.Parameters.AddWithValue(tenantId);
        return await command.ExecuteScalarAsync(ct) as byte[];
    }

    public ValueTask DisposeAsync() => _dataSource.DisposeAsync();
}

/// <summary>
/// Finds the tenant for a host name (core.md §9.2). The tenant list is re-read every 30 seconds; a host lookup is cached for
/// 30 seconds keyed by the host name (the one cache whose key is not a tenant: its key is the host and its value the tenant).
/// </summary>
public sealed class TenantRegistry(ControlPlane controlPlane, TimeProvider time)
{
    private static readonly TimeSpan CacheLife = TimeSpan.FromSeconds(30);

    /// <summary>The most host names the lookup cache keeps.</summary>
    public const int MaxCachedHosts = 1_000;
    private readonly ConcurrentDictionary<string, (Guid? TenantId, DateTimeOffset At)> _hosts = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _refresh = new(1, 1);
    private (IReadOnlyList<TenantInfo> Tenants, DateTimeOffset At) _tenants = ([], DateTimeOffset.MinValue);

    public async Task<IReadOnlyList<TenantInfo>> GetTenantsAsync(CancellationToken ct)
    {
        var now = time.GetUtcNow();
        if (now - _tenants.At < CacheLife)
        {
            return _tenants.Tenants;
        }

        await _refresh.WaitAsync(ct);
        try
        {
            if (now - _tenants.At >= CacheLife)
            {
                _tenants = (await controlPlane.GetTenantsAsync(ct), now);
            }

            return _tenants.Tenants;
        }
        finally
        {
            _refresh.Release();
        }
    }

    /// <summary>
    /// Keeps a lookup. Known hosts are few (one row each in tenant_hosts) and always kept; names that match no tenant are kept only while the
    /// cache is under <see cref="MaxCachedHosts"/>, so a stream of made-up Host headers cannot grow it (M1-R5).
    /// </summary>
    private void Remember(string host, (Guid? TenantId, DateTimeOffset At) entry, DateTimeOffset now)
    {
        if (entry.TenantId is null && _hosts.Count >= MaxCachedHosts)
        {
            foreach (var stale in _hosts.Where(h => now - h.Value.At >= CacheLife).Select(h => h.Key).ToList())
            {
                _hosts.TryRemove(stale, out _);
            }

            if (_hosts.Count >= MaxCachedHosts)
            {
                _hosts.TryRemove(host, out _);
                return;
            }
        }

        _hosts[host] = entry;
    }

    /// <summary>Drops cached state, so a change made by Lepide.Admin or a test is seen at once.</summary>
    public void Invalidate()
    {
        _tenants = ([], DateTimeOffset.MinValue);
        _hosts.Clear();
    }

    public async Task<TenantInfo?> FindByIdAsync(Guid tenantId, CancellationToken ct)
        => (await GetTenantsAsync(ct)).FirstOrDefault(t => t.Id == tenantId);

    /// <summary>
    /// The tenant for <paramref name="host"/> (lower case, without port). With exactly one tenant, that tenant answers any host.
    /// Tenants still being provisioned or deleted are never returned.
    /// </summary>
    public async Task<TenantInfo?> ResolveHostAsync(string host, CancellationToken ct)
    {
        var tenants = (await GetTenantsAsync(ct)).Where(t => t.Status is "active" or "suspended").ToList();
        if (tenants.Count == 1)
        {
            return tenants[0];
        }

        host = host.ToLowerInvariant();
        var now = time.GetUtcNow();
        if (!_hosts.TryGetValue(host, out var cached) || now - cached.At >= CacheLife)
        {
            cached = (await controlPlane.GetTenantIdByHostAsync(host, ct), now);
            Remember(host, cached, now);
        }

        return cached.TenantId is { } id ? tenants.FirstOrDefault(t => t.Id == id) : null;
    }
}

/// <summary>
/// The only way to open a tenant database (stack §7): a connection bound to the current <see cref="TenantContext"/>.
/// </summary>
public interface ITenantDatabase
{
    ValueTask<NpgsqlConnection> OpenAsync(CancellationToken ct);
}

/// <summary>One pooled data source per tenant database, keyed by tenant ID.</summary>
public sealed class TenantDataSources(ServerConfiguration configuration) : IAsyncDisposable
{
    private readonly ConcurrentDictionary<Guid, NpgsqlDataSource> _sources = new();

    public NpgsqlDataSource For(TenantInfo tenant)
        => _sources.GetOrAdd(tenant.Id, _ => NpgsqlDataSource.Create(configuration.AppConnectionString(tenant.DatabaseName)));

    public async ValueTask DisposeAsync()
    {
        foreach (var source in _sources.Values)
        {
            await source.DisposeAsync();
        }
    }
}

public sealed class TenantDatabase(TenantContext context, TenantDataSources sources) : ITenantDatabase
{
    public ValueTask<NpgsqlConnection> OpenAsync(CancellationToken ct) => sources.For(context.Tenant).OpenConnectionAsync(ct);
}

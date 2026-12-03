using System.Collections.Concurrent;

namespace Lepide.Infrastructure.Tenancy;

/// <summary>
/// The one way to hold server-side state that outlives a request (GT-10 check 3, core.md §9.13): every entry is keyed by tenant, so an
/// entry made for one tenant can never be read or reset by another. An architecture test rejects caches made any other way.
/// </summary>
public sealed class TenantCache<TKey, TValue>
    where TKey : notnull
{
    private readonly ConcurrentDictionary<(Guid Tenant, TKey Key), Entry> _entries = new();
    private readonly TimeProvider _time;
    private readonly TimeSpan _life;

    internal TenantCache(TimeProvider time, TimeSpan life)
    {
        _time = time;
        _life = life;
    }

    /// <summary>
    /// The live entry for the key, or a new one made by <paramref name="factory"/>. Concurrent callers that find no live entry share one
    /// factory call and one value (M1-R2: two callers must never each get a fresh rate-limit window).
    /// </summary>
    public async ValueTask<TValue> GetOrAddAsync(TenantContext tenant, TKey key, Func<CancellationToken, Task<TValue>> factory, CancellationToken ct)
    {
        var slot = (tenant.TenantId, key);
        var now = _time.GetUtcNow();
        if (_entries.TryGetValue(slot, out var live) && live.Expires > now)
        {
            return await live.Value.Task;
        }

        var mine = new Entry(new TaskCompletionSource<TValue>(TaskCreationOptions.RunContinuationsAsynchronously), now + _life);
        var entry = _entries.AddOrUpdate(slot, mine, (_, old) => old.Expires > now ? old : mine);
        if (ReferenceEquals(entry, mine))
        {
            try
            {
                mine.Value.SetResult(await factory(ct));
            }
            catch (Exception e)
            {
                // A failure is not kept: the next caller tries again.
                _entries.TryRemove(new KeyValuePair<(Guid, TKey), Entry>(slot, mine));
                mine.Value.SetException(e);
            }
        }

        return await entry.Value.Task;
    }

    private sealed record Entry(TaskCompletionSource<TValue> Value, DateTimeOffset Expires);

    public void Remove(TenantContext tenant, TKey key) => _entries.TryRemove((tenant.TenantId, key), out _);

    /// <summary>Drops every entry of one tenant (for example after a licence activation).</summary>
    public void Clear(Guid tenantId)
    {
        foreach (var slot in _entries.Keys.Where(k => k.Tenant == tenantId))
        {
            _entries.TryRemove(slot, out _);
        }
    }
}

/// <summary>Creates every tenant-keyed cache, limiter and breaker in the server.</summary>
public sealed class TenantCacheFactory(TimeProvider time)
{
    public TenantCache<TKey, TValue> Create<TKey, TValue>(TimeSpan life)
        where TKey : notnull => new(time, life);
}

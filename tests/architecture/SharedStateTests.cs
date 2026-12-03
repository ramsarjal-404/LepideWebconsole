using System.Collections.Concurrent;
using System.Reflection;

namespace Lepide.Tests.Architecture;

/// <summary>
/// GT-10 check 3 (core.md §9.13): server-side state that outlives a request (caches, rate limiters, breakers, worker bookkeeping) is keyed
/// by tenant and made through <c>TenantCacheFactory</c>. Any other field that can hold such state fails the build unless it is listed
/// below with its reason. A field "can hold such state" when it is a concurrent or mutable dictionary, a memory cache, or a static
/// mutable collection.
/// </summary>
public sealed class SharedStateTests
{
    /// <summary>The installation-wide items of core.md §7 and the host lookup of §9.2, and lookups that never change after start-up.</summary>
    private static readonly Dictionary<string, string> Allowed = new(StringComparer.Ordinal)
    {
        ["Lepide.Infrastructure.Tenancy.TenantCache`2._entries"] = "the factory's own store, keyed by (tenant, key)",
        ["Lepide.Infrastructure.Tenancy.TenantRegistry._hosts"] = "host lookup of §9.2: the key is the host name and the value is the tenant",
        ["Lepide.Infrastructure.Tenancy.TenantDataSources._sources"] = "one connection pool per tenant database, keyed by tenant ID (installation-wide, §7)",
        ["Lepide.Infrastructure.Jobs.JobHost._running"] = "running-job count per tenant, keyed by tenant ID",
        ["Lepide.Core.Licensing.EntitlementsStore._overrides"] = "Testing-only entitlement overrides (§9.14), keyed by tenant ID",
        ["Lepide.Core.Audit.AuditLogEndpoints.Filters"] = "fixed table of filterable columns, never written after start-up",
    };

    private static IEnumerable<Assembly> ServerAssemblies()
    {
        var server = typeof(Program).Assembly;
        return server.GetReferencedAssemblies()
            .Where(a => a.Name!.StartsWith("Lepide.", StringComparison.Ordinal))
            .Select(Assembly.Load)
            .Append(server);
    }

    private static bool HoldsState(FieldInfo field)
    {
        var type = field.FieldType;
        var generic = type.IsGenericType ? type.GetGenericTypeDefinition() : null;
        if (generic == typeof(ConcurrentDictionary<,>) || generic == typeof(ConcurrentBag<>) || generic == typeof(ConcurrentQueue<>))
        {
            return true;
        }

        if (type.FullName is "Microsoft.Extensions.Caching.Memory.IMemoryCache" or "Microsoft.Extensions.Caching.Memory.MemoryCache")
        {
            return true;
        }

        // A static mutable collection is shared by every tenant.
        return field.IsStatic && !field.IsLiteral && generic is not null &&
               (generic == typeof(Dictionary<,>) || generic == typeof(List<>) || generic == typeof(HashSet<>));
    }

    [Fact]
    public void Server_side_state_is_keyed_by_tenant_or_listed_with_its_reason()
    {
        var found = ServerAssemblies()
            .SelectMany(a => a.GetTypes())
            .Where(t => t.FullName is not null && !t.FullName.Contains("<", StringComparison.Ordinal))
            .SelectMany(t => t.GetFields(BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly)
                .Where(f => !f.Name.Contains('<') && HoldsState(f))
                .Select(f => $"{t.FullName}.{f.Name}"))
            .ToList();

        var unlisted = found.Where(f => !Allowed.ContainsKey(f)).ToList();
        Assert.True(unlisted.Count == 0, "Not made through TenantCacheFactory and not listed: " + string.Join(", ", unlisted));
    }

    [Fact]
    public void The_list_names_only_fields_that_exist()
    {
        // A listed exception that no longer exists would silently widen the rule for whatever takes its name later.
        var fields = ServerAssemblies().SelectMany(a => a.GetTypes())
            .SelectMany(t => t.GetFields(BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly)
                .Select(f => $"{t.FullName}.{f.Name}"))
            .ToHashSet(StringComparer.Ordinal);
        Assert.All(Allowed.Keys, k => Assert.Contains(k, fields));
    }
}

using System.Text.Json;
using Lepide.Contracts;
using Lepide.Core.Access;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Tenancy;

namespace Lepide.Core.Auth;

/// <summary>
/// Effective permissions (core.md §5, §9.6): the union of a user's own assignment and those of the directory groups captured at sign-in,
/// worked out from the assignments as they are now and cached per session for at most 60 seconds. Permission keys of a module count only
/// for the modules in an assignment's scope; core keys always count.
/// </summary>
public sealed class AccessEvaluator(TenantCacheFactory caches)
{
    private readonly TenantCache<Guid, IReadOnlyDictionary<string, IReadOnlySet<string>?>> _bySession =
        caches.Create<Guid, IReadOnlyDictionary<string, IReadOnlySet<string>?>>(TimeSpan.FromSeconds(60));

    public ValueTask<IReadOnlyDictionary<string, IReadOnlySet<string>?>> ForSessionAsync(TenantSession session, Guid sessionId, Guid userId,
        Guid[] directoryGroupIds, CancellationToken ct) =>
        _bySession.GetOrAddAsync(session.Tenant, sessionId, c => ForPrincipalsAsync(session, userId, directoryGroupIds, c), ct);

    public void Forget(TenantContext tenant, Guid sessionId) => _bySession.Remove(tenant, sessionId);

    public static async Task<IReadOnlyDictionary<string, IReadOnlySet<string>?>> ForPrincipalsAsync(TenantSession session, Guid userId,
        Guid[] directoryGroupIds, CancellationToken ct)
    {
        await using var command = await session.CommandAsync("""
            select rp.permission_key, a.scope::text
            from core.role_assignments a
            join core.role_permissions rp on rp.role_id = a.role_id
            where (a.principal_kind = 'user' and a.principal_id = $1)
               or (a.principal_kind = 'directory_group' and a.principal_id = any($2))
            """, ct, userId, directoryGroupIds);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var result = new Dictionary<string, IReadOnlySet<string>?>(StringComparer.Ordinal);
        while (await reader.ReadAsync(ct))
        {
            var key = reader.GetString(0);
            var scope = reader.IsDBNull(1) ? null : ScopeModules(reader.GetString(1));
            if (Counts(key, scope))
            {
                result[key] = null;
            }
        }

        return result;
    }

    /// <summary>An API key's permissions: its role's, without scope, never the ones a key may not hold (core.md §5).</summary>
    public static async Task<IReadOnlyDictionary<string, IReadOnlySet<string>?>> ForApiKeyRoleAsync(TenantSession session, Guid roleId, CancellationToken ct)
    {
        await using var command = await session.CommandAsync("select permission_key from core.role_permissions where role_id = $1", ct, roleId);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var forbidden = CorePermissions.All.Where(p => p.ApiKeyForbidden).Select(p => p.Key).ToHashSet();
        var result = new Dictionary<string, IReadOnlySet<string>?>(StringComparer.Ordinal);
        while (await reader.ReadAsync(ct))
        {
            var key = reader.GetString(0);
            if (!forbidden.Contains(key))
            {
                result[key] = null;
            }
        }

        return result;
    }

    private static HashSet<string>? ScopeModules(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.TryGetProperty("modules", out var modules) && modules.ValueKind == JsonValueKind.Array
            ? modules.EnumerateArray().Select(m => m.GetString()!).ToHashSet(StringComparer.Ordinal)
            : null;
    }

    private static bool Counts(string key, HashSet<string>? scope)
    {
        var module = key.Split('.')[0];
        return scope is null || module == ModuleNames.Core || scope.Contains(module);
    }
}

using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Contracts;
using Lepide.Contracts.Platform;
using Lepide.Core.Auth;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Modules;
using Lepide.Infrastructure.Security;
using Microsoft.AspNetCore.Http;

namespace Lepide.Core.Access;

public sealed record RoleRow(Guid Id, string Name, string Description, string? BuiltInKey, int Version, IReadOnlySet<string> PermissionKeys)
{
    public bool BuiltIn => BuiltInKey is not null;
}

/// <summary>A module scope as sent and stored: <c>{ "modules": [...] }</c>.</summary>
public sealed record ScopeBody(string[]? Modules);

/// <summary>Reads and rules shared by the members, roles and API key endpoints (core.md §4.2, §9.6).</summary>
public static class AccessData
{
    public static IResult Validation(IDictionary<string, string[]> errors) => ApiProblem.Create(StatusCodes.Status422UnprocessableEntity,
        "validation.failed", "Validation failed", "One or more fields are invalid.", errors);

    public static IResult Validation(string field, string message) => Validation(new Dictionary<string, string[]> { [field] = [message] });

    public static IResult NotFound(string code, string detail) => ApiProblem.Create(StatusCodes.Status404NotFound, code, "Not found", detail);

    public static IResult Conflict(string code, string detail) => ApiProblem.Create(StatusCodes.Status409Conflict, code, "Conflict", detail);

    public static IResult VersionConflict() => Conflict("conflict.version", "Someone else changed this. Reload to see the latest version.");

    public static IResult BuiltInAdministratorConflict() =>
        Conflict("conflict.built_in_administrator", "The built-in administrator can't be changed or removed.");

    public static IResult SelfConflict() => Conflict("conflict.self", "You can't change your own access.");

    public static IResult BuiltInAdministratorReset() =>
        AuthProblems.Forbidden("forbidden.built_in_administrator", "The built-in administrator is reset on the server with Lepide.Admin.");

    public const string ExceedsCode = "forbidden.role_exceeds_caller";
    public const string ExceedsMessage = "You can't give or change access that is greater than your own.";

    public static IResult Exceeds() => AuthProblems.Forbidden(ExceedsCode, ExceedsMessage);

    public static async Task<RoleRow?> RoleAsync(TenantSession session, Guid roleId, CancellationToken ct)
    {
        await using var command = await session.CommandAsync("""
            select r.id, r.name, r.description, r.built_in_key, r.version,
                   coalesce(array_agg(rp.permission_key) filter (where rp.permission_key is not null), '{}')
            from core.roles r left join core.role_permissions rp on rp.role_id = r.id
            where r.id = $1 group by r.id
            """, ct, roleId);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct)
            ? new RoleRow(reader.GetGuid(0), reader.GetString(1), reader.GetString(2), reader.IsDBNull(3) ? null : reader.GetString(3), reader.GetInt32(4),
                reader.GetFieldValue<string[]>(5).ToHashSet(StringComparer.Ordinal))
            : null;
    }

    /// <summary>
    /// The no-escalation rule (§9.6): the keys that count under <paramref name="scopeModules"/> (null: every module) must all be held by the
    /// caller. Returns true when they are not.
    /// </summary>
    public static bool ExceedsCaller(Caller caller, IEnumerable<string> keys, IReadOnlySet<string>? scopeModules = null) =>
        keys.Where(k => Counts(k, scopeModules)).Any(k => !caller.Has(k));

    private static bool Counts(string key, IReadOnlySet<string>? scope)
    {
        var module = key.Split('.')[0];
        return scope is null || module == ModuleNames.Core || scope.Contains(module);
    }

    /// <summary>A member's effective permissions as they are now (their own assignment; group rows arrive with directory sign-in, M2).</summary>
    public static async Task<IReadOnlyCollection<string>> EffectiveOfUserAsync(TenantSession session, Guid userId, CancellationToken ct) =>
        (await AccessEvaluator.ForPrincipalsAsync(session, userId, [], ct)).Keys.ToList();

    /// <summary>Checks a scope sent for <paramref name="role"/>. Returns the modules (null for none) or the message for the scope field.</summary>
    public static (IReadOnlySet<string>? Modules, string? Message) CheckScope(ScopeBody? scope, RoleRow role, IEnumerable<IModule> modules)
    {
        var known = modules.Select(m => m.Name).Where(n => n != ModuleNames.Core).ToHashSet(StringComparer.Ordinal);
        if (scope?.Modules is null)
        {
            return role.BuiltInKey == BuiltInRoles.ProductAdmin ? (null, "Select at least one module.") : (null, null);
        }

        if (scope.Modules.Length == 0)
        {
            return (null, "Select at least one module.");
        }

        return scope.Modules.All(known.Contains) ? (scope.Modules.ToHashSet(StringComparer.Ordinal), null) : (null, "Select modules from the list.");
    }

    public static string? ScopeJson(IReadOnlySet<string>? modules) =>
        modules is null ? null : JsonSerializer.Serialize(new { modules = modules.Order(StringComparer.Ordinal).ToArray() });

    /// <summary>Appends a refused attempt to the audit log as a failure and commits it alone (TC-CORE-15).</summary>
    public static async Task<IResult> RefuseAsync(TenantSession session, string action, string summary, string targetKind, string? targetId, string? targetName,
        CancellationToken ct)
    {
        await session.RollbackAsync(ct);
        session.Append(new AuditEntry(action, summary, "failure", targetKind, targetId, targetName, new JsonObject { ["reason"] = "role_exceeds_caller" }));
        await session.CommitAsync(ct);
        return Exceeds();
    }

    public static async Task RevokeSessionsAsync(TenantSession session, Guid userId, DateTimeOffset now, CancellationToken ct) =>
        await session.ExecuteAsync("update core.sessions set revoked_at = $2 where user_id = $1 and revoked_at is null", ct, userId, now);
}

using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Npgsql;
using static Lepide.Core.Access.AccessData;

namespace Lepide.Core.Access;

public sealed record RoleRequest(string? Name, string? Description, string[]? PermissionKeys, int? Version);

/// <summary>Roles and the permission catalogue (core.md §4.2, §9.6).</summary>
public static class RolesEndpoints
{
    public static void Map(IEndpointRouteBuilder api)
    {
        var group = api.MapGroup("").WithTags("Roles");
        group.MapGet("/roles", ListAsync).RequirePermission(CorePermissions.RolesView);
        group.MapPost("/roles", AddAsync).RequirePermission(CorePermissions.RolesManage).InteractiveOnly();
        group.MapPut("/roles/{id:guid}", ChangeAsync).RequirePermission(CorePermissions.RolesManage).InteractiveOnly();
        group.MapDelete("/roles/{id:guid}", RemoveAsync).RequirePermission(CorePermissions.RolesManage).InteractiveOnly();
        group.MapGet("/permissions", PermissionsAsync).RequirePermission(CorePermissions.RolesView);
    }

    private const string RoleSelect = """
        select r.id, r.name, r.description, r.built_in_key is not null, r.version,
               coalesce(array_agg(distinct rp.permission_key) filter (where rp.permission_key is not null), '{}'),
               (select count(*) from core.role_assignments a left join core.users u on a.principal_kind = 'user' and u.id = a.principal_id
                where a.role_id = r.id and (a.principal_kind <> 'user' or u.removed_at is null))
        from core.roles r left join core.role_permissions rp on rp.role_id = r.id
        """;

    private static object ReadRole(NpgsqlDataReader r) => new
    {
        id = r.GetGuid(0),
        name = r.GetString(1),
        description = r.GetString(2),
        builtIn = r.GetBoolean(3),
        memberCount = r.GetInt64(6),
        permissionKeys = r.GetFieldValue<string[]>(5).Order(StringComparer.Ordinal).ToArray(),
        version = r.GetInt32(4),
    };

    private static async Task<object?> RoleViewAsync(TenantSession session, Guid id, CancellationToken ct)
    {
        await using var command = await session.CommandAsync(RoleSelect + " where r.id = $1 group by r.id", ct, id);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? ReadRole(reader) : null;
    }

    /// <summary>GET /roles: a configuration list (limit=1000), built-in roles first.</summary>
    private static async Task<IResult> ListAsync(TenantSession session, CancellationToken ct)
    {
        var items = new List<object>();
        await using var command = await session.CommandAsync(RoleSelect + " group by r.id order by r.built_in_key is null, lower(r.name) limit 1000", ct);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            items.Add(ReadRole(reader));
        }

        return Results.Ok(new { items, nextCursor = (string?)null, total = items.Count });
    }

    private static async Task<IResult> PermissionsAsync(TenantSession session, CancellationToken ct)
    {
        var items = new List<object>();
        await using var command = await session.CommandAsync("select key, module, description, high_impact from core.permissions order by module, key", ct);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            items.Add(new { key = reader.GetString(0), module = reader.GetString(1), description = reader.GetString(2), highImpact = reader.GetBoolean(3) });
        }

        return Results.Ok(new { items, nextCursor = (string?)null, total = items.Count });
    }

    /// <summary>Checks the fields; returns the trimmed name, description and keys (with core.home.view, which every role has), or errors.</summary>
    private static async Task<(string Name, string Description, HashSet<string> Keys, IResult? Error)> CheckAsync(TenantSession session, RoleRequest body,
        Guid? self, CancellationToken ct)
    {
        var errors = new Dictionary<string, string[]>();
        var name = body.Name?.Trim() ?? "";
        var description = body.Description?.Trim() ?? "";
        if (name.Length is 0 or > 100)
        {
            errors["name"] = ["Enter a name of 1 to 100 characters."];
        }
        else if (await session.ScalarAsync<long>("select count(*) from core.roles where lower(name) = lower($1) and id <> $2", ct, name, self ?? Guid.Empty) > 0)
        {
            errors["name"] = ["A role with this name already exists."];
        }

        if (description.Length > 500)
        {
            errors["description"] = ["Use at most 500 characters."];
        }

        var keys = (body.PermissionKeys ?? []).ToHashSet(StringComparer.Ordinal);
        if (keys.Count == 0)
        {
            errors["permissionKeys"] = ["Select at least one permission."];
        }
        else
        {
            var known = await session.ScalarAsync<long>("select count(*) from core.permissions where key = any($1)", ct, (object)keys.ToArray());
            if (known != keys.Count)
            {
                errors["permissionKeys"] = ["Select permissions from the list."];
            }
        }

        keys.Add(CorePermissions.HomeView);
        return (name, description, keys, errors.Count == 0 ? null : Validation(errors));
    }

    private static async Task<IResult> AddAsync(RoleRequest body, TenantSession session, Caller caller, TimeProvider time, CancellationToken ct)
    {
        var (name, description, keys, error) = await CheckAsync(session, body, null, ct);
        if (error is not null)
        {
            return error;
        }

        // Creating a role may add only permissions the caller holds (§9.6).
        if (ExceedsCaller(caller, keys))
        {
            return await RefuseAsync(session, "core.role.created", $"{caller.DisplayName} was refused adding the role {name}", "role", null, name, ct);
        }

        var id = Guid.CreateVersion7();
        var now = time.GetUtcNow();
        await session.BeginAsync(ct);
        await session.ExecuteAsync("insert into core.roles (id, name, description, created_at, updated_at) values ($1, $2, $3, $4, $4)", ct, id, name, description, now);
        await session.ExecuteAsync("insert into core.role_permissions (role_id, permission_key, created_at) select $1, unnest($2::text[]), $3", ct, id, keys.ToArray(), now);
        session.Append(new AuditEntry("core.role.created", $"{caller.DisplayName} added the role {name}", TargetKind: "role", TargetId: id.ToString(), TargetName: name,
            Details: new JsonObject { ["permissionKeys"] = KeysNode(keys) }));
        var view = await RoleViewAsync(session, id, ct);
        await session.CommitAsync(ct);
        return Results.Json(view, statusCode: StatusCodes.Status201Created);
    }

    private static JsonArray KeysNode(IEnumerable<string> keys) => new(keys.Order(StringComparer.Ordinal).Select(k => (JsonNode)k!).ToArray());

    private static async Task<IResult> ChangeAsync(Guid id, RoleRequest body, TenantSession session, Caller caller, TimeProvider time, CancellationToken ct)
    {
        var role = await RoleAsync(session, id, ct);
        if (role is null)
        {
            return NotFound("not_found.role", "This role no longer exists.");
        }

        if (role.BuiltIn)
        {
            return Conflict("conflict.built_in_role", "A built-in role can't be changed.");
        }

        var (name, description, keys, error) = await CheckAsync(session, body, id, ct);
        if (error is not null)
        {
            return error;
        }

        // Editing may add only permissions the caller holds; removing is not limited (§9.6).
        var added = keys.Except(role.PermissionKeys).ToList();
        if (ExceedsCaller(caller, added))
        {
            return await RefuseAsync(session, "core.role.updated", $"{caller.DisplayName} was refused changing the role {role.Name}", "role", id.ToString(), role.Name, ct);
        }

        if (body.Version != role.Version)
        {
            return VersionConflict();
        }

        var removed = role.PermissionKeys.Except(keys).ToList();
        var now = time.GetUtcNow();
        await session.BeginAsync(ct);
        await session.ExecuteAsync("update core.roles set name = $2, description = $3, updated_at = $4, version = version + 1 where id = $1", ct, id, name, description, now);
        await session.ExecuteAsync("delete from core.role_permissions where role_id = $1 and not (permission_key = any($2))", ct, id, keys.ToArray());
        await session.ExecuteAsync("""
            insert into core.role_permissions (role_id, permission_key, created_at) select $1, unnest($2::text[]), $3 on conflict do nothing
            """, ct, id, keys.ToArray(), now);
        session.Append(new AuditEntry("core.role.updated", $"{caller.DisplayName} changed the role {name}", TargetKind: "role", TargetId: id.ToString(), TargetName: name,
            Details: new JsonObject
            {
                ["nameBefore"] = role.Name,
                ["added"] = KeysNode(added),
                ["removed"] = KeysNode(removed),
            }));
        var view = await RoleViewAsync(session, id, ct);
        await session.CommitAsync(ct);
        return Results.Ok(view);
    }

    private static async Task<IResult> RemoveAsync(Guid id, TenantSession session, Caller caller, TimeProvider time, CancellationToken ct)
    {
        var role = await RoleAsync(session, id, ct);
        if (role is null)
        {
            return NotFound("not_found.role", "This role no longer exists.");
        }

        if (role.BuiltIn)
        {
            return Conflict("conflict.built_in_role", "A built-in role can't be removed.");
        }

        var members = await session.ScalarAsync<long>("""
            select count(*) from core.role_assignments a left join core.users u on a.principal_kind = 'user' and u.id = a.principal_id
            where a.role_id = $1 and (a.principal_kind <> 'user' or u.removed_at is null)
            """, ct, id);
        var keys = await session.ScalarAsync<long>(
            "select count(*) from core.api_keys where role_id = $1 and revoked_at is null and (expires_at is null or expires_at > $2)", ct, id, time.GetUtcNow());
        if (members > 0 || keys > 0)
        {
            return Conflict("conflict.role_in_use", members > 0
                ? $"Remove its {members} member{(members == 1 ? "" : "s")} first."
                : $"Revoke its {keys} API key{(keys == 1 ? "" : "s")} first.");
        }

        await session.BeginAsync(ct);
        await session.ExecuteAsync("delete from core.roles where id = $1", ct, id);
        session.Append(new AuditEntry("core.role.removed", $"{caller.DisplayName} removed the role {role.Name}", TargetKind: "role", TargetId: id.ToString(),
            TargetName: role.Name));
        await session.CommitAsync(ct);
        return Results.NoContent();
    }
}

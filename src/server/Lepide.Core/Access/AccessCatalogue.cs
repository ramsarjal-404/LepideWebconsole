using Lepide.Infrastructure.Modules;
using Npgsql;

namespace Lepide.Core.Access;

/// <summary>
/// Keeps a tenant's permission catalogue and built-in roles in step with the modules of the running build (core.md §9.6):
/// run at tenant creation and at every server start, so a new permission reaches the right built-in roles.
/// Built-in roles cannot be edited, so their permission lists are replaced; custom roles keep theirs, and always hold core.home.view.
/// </summary>
public static class AccessCatalogue
{
    public static async Task SyncAsync(NpgsqlConnection connection, NpgsqlTransaction transaction, IEnumerable<PermissionDefinition> permissions,
        DateTimeOffset now, CancellationToken ct)
    {
        var all = permissions.ToList();
        var duplicate = all.GroupBy(p => p.Key).FirstOrDefault(g => g.Count() > 1);
        if (duplicate is not null)
        {
            throw new InvalidOperationException($"Permission {duplicate.Key} is registered twice.");
        }

        foreach (var p in all)
        {
            await Execute(connection, transaction, """
                insert into core.permissions (key, module, description, high_impact, created_at) values ($1, $2, $3, $4, $5)
                on conflict (key) do update set module = excluded.module, description = excluded.description, high_impact = excluded.high_impact
                """, ct, p.Key, p.Module, p.Description, p.HighImpact, now);
        }

        // Permissions no longer registered are removed (their role grants go with them).
        await Execute(connection, transaction, "delete from core.permissions where not (key = any($1))", ct, (object)all.Select(p => p.Key).ToArray());

        foreach (var (key, name, description) in BuiltInRoles.All)
        {
            await Execute(connection, transaction, """
                insert into core.roles (id, name, description, built_in, built_in_key, created_at, updated_at)
                values ($1, $2, $3, true, $4, $5, $5)
                on conflict (built_in_key) do update set name = excluded.name, description = excluded.description
                """, ct, Guid.CreateVersion7(), name, description, key, now);

            var granted = all.Where(p => p.BuiltInRoles.Contains(key)).Select(p => p.Key).ToArray();
            await Execute(connection, transaction, """
                delete from core.role_permissions rp using core.roles r
                where rp.role_id = r.id and r.built_in_key = $1 and not (rp.permission_key = any($2))
                """, ct, key, (object)granted);
            await Execute(connection, transaction, """
                insert into core.role_permissions (role_id, permission_key, created_at)
                select r.id, k, $3 from core.roles r, unnest($2::text[]) k where r.built_in_key = $1
                on conflict do nothing
                """, ct, key, (object)granted, now);
        }

        await Execute(connection, transaction, """
            insert into core.role_permissions (role_id, permission_key, created_at)
            select id, $1, $2 from core.roles where not built_in
            on conflict do nothing
            """, ct, CorePermissions.HomeView, now);
    }

    private static async Task Execute(NpgsqlConnection connection, NpgsqlTransaction transaction, string sql, CancellationToken ct, params object[] values)
    {
        await using var command = new NpgsqlCommand(sql, connection, transaction);
        foreach (var value in values)
        {
            command.Parameters.AddWithValue(value);
        }

        await command.ExecuteNonQueryAsync(ct);
    }
}

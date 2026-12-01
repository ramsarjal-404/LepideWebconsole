using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Core.Auth;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Security;
using Lepide.Infrastructure.Tenancy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Npgsql;
using static Lepide.Core.Access.AccessData;

namespace Lepide.Core.Access;

public sealed record CreateApiKeyRequest(string? Name, Guid? RoleId, int? ExpiresInDays);

/// <summary>
/// API keys (core.md §4.2, §5): <c>lpk_&lt;tenant short id&gt;_&lt;40 characters&gt;</c>. Only a hash is stored; the key is shown once. A key has its
/// role's permissions without scope, never the ones a key may not hold (applied when the key authenticates).
/// </summary>
public static class ApiKeysEndpoints
{
    private static readonly int?[] Lifetimes = [30, 90, 365, null];

    public static void Map(IEndpointRouteBuilder api)
    {
        var group = api.MapGroup("/api-keys").WithTags("API keys");
        group.MapGet("", ListAsync).RequirePermission(CorePermissions.ApiKeysView);
        group.MapPost("", CreateAsync).RequirePermission(CorePermissions.ApiKeysManage).InteractiveOnly();
        group.MapPost("/{id:guid}/rotate", RotateAsync).RequirePermission(CorePermissions.ApiKeysManage).InteractiveOnly();
        group.MapPost("/{id:guid}/revoke", RevokeAsync).RequirePermission(CorePermissions.ApiKeysManage).InteractiveOnly();
    }

    private const string KeySelect = """
        select k.id, k.name, k.prefix, r.id, r.name, k.created_by, cu.display_name, k.created_at, k.last_rotated_by, ru.display_name, k.last_rotated_at,
               k.expires_at, k.last_used_at, k.revoked_at
        from core.api_keys k
        left join core.roles r on r.id = k.role_id
        join core.users cu on cu.id = k.created_by
        left join core.users ru on ru.id = k.last_rotated_by
        """;

    private static object ReadKey(NpgsqlDataReader r, DateTimeOffset now)
    {
        var expiresAt = r.IsDBNull(11) ? (DateTimeOffset?)null : r.GetFieldValue<DateTimeOffset>(11);
        return new
        {
            id = r.GetGuid(0),
            name = r.GetString(1),
            prefix = r.GetString(2),
            role = r.IsDBNull(3) ? null : new { id = r.GetGuid(3), name = r.GetString(4) },
            createdBy = new { id = r.GetGuid(5), displayName = r.GetString(6) },
            createdAt = r.GetFieldValue<DateTimeOffset>(7),
            lastRotatedBy = r.IsDBNull(8) ? null : new { id = r.GetGuid(8), displayName = r.GetString(9) },
            lastRotatedAt = r.IsDBNull(10) ? (DateTimeOffset?)null : r.GetFieldValue<DateTimeOffset>(10),
            expiresAt,
            lastUsedAt = r.IsDBNull(12) ? (DateTimeOffset?)null : r.GetFieldValue<DateTimeOffset>(12),
            status = !r.IsDBNull(13) ? "revoked" : expiresAt <= now ? "expired" : "active",
        };
    }

    private static async Task<object?> KeyViewAsync(TenantSession session, Guid id, DateTimeOffset now, CancellationToken ct)
    {
        await using var command = await session.CommandAsync(KeySelect + " where k.id = $1", ct, id);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? ReadKey(reader, now) : null;
    }

    private static async Task<IResult> ListAsync(TenantSession session, TimeProvider time, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var items = new List<object>();
        await using var command = await session.CommandAsync(KeySelect + " order by k.created_at desc limit 1000", ct);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            items.Add(ReadKey(reader, now));
        }

        return Results.Ok(new { items, nextCursor = (string?)null, total = items.Count });
    }

    /// <summary>A new secret: 40 base-62 characters. Returns the full key and the secret part.</summary>
    private static (string Key, string Secret) NewKey(TenantContext tenant)
    {
        var secret = RandomText.FromAlphabet(RandomText.Base62, 40);
        return ($"lpk_{tenant.Tenant.ShortId}_{secret}", secret);
    }

    private static async Task<IResult> CreateAsync(HttpContext http, CreateApiKeyRequest body, TenantSession session, TenantContext tenant,
        IdempotencyStore idempotency, Caller caller, TimeProvider time, CancellationToken ct)
    {
        var errors = new Dictionary<string, string[]>();
        var name = body.Name?.Trim() ?? "";
        if (name.Length is 0 or > 100)
        {
            errors["name"] = ["Enter a name of 1 to 100 characters."];
        }
        else if (await session.ScalarAsync<long>("select count(*) from core.api_keys where lower(name) = lower($1) and revoked_at is null", ct, name) > 0)
        {
            errors["name"] = ["An API key with this name already exists."];
        }

        var role = body.RoleId is { } roleId ? await RoleAsync(session, roleId, ct) : null;
        if (role is null)
        {
            errors["roleId"] = ["Select a role."];
        }

        if (!Lifetimes.Contains(body.ExpiresInDays))
        {
            errors["expiresInDays"] = ["Choose 30, 90 or 365 days, or never."];
        }

        await session.BeginAsync(ct);
        switch (await idempotency.BeginAsync(http, body, ct))
        {
            case IdempotencyCheck.Refused refused:
                await session.RollbackAsync(ct);
                return refused.Answer;
            case IdempotencyCheck.Replay replay:
                var existing = await KeyViewAsync(session, Guid.Parse(replay.ResourceId), time.GetUtcNow(), ct);
                await session.RollbackAsync(ct);
                return Results.Json(new { apiKey = existing, secretAlreadyReturned = true }, statusCode: StatusCodes.Status201Created);
        }

        if (errors.Count > 0)
        {
            await session.RollbackAsync(ct);
            return Validation(errors);
        }

        // Binding a key to a role requires the role's permissions to be the caller's own (§9.6).
        if (ExceedsCaller(caller, role!.PermissionKeys))
        {
            return await RefuseAsync(session, "core.api_key.created", $"{caller.DisplayName} was refused creating the API key {name} with role {role.Name}",
                "api_key", null, name, ct);
        }

        var id = Guid.CreateVersion7();
        var now = time.GetUtcNow();
        var (key, secret) = NewKey(tenant);
        await session.ExecuteAsync("""
            insert into core.api_keys (id, name, prefix, key_hash, role_id, created_by, expires_at, created_at, updated_at)
            values ($1, $2, $3, $4, $5, $6, $7, $8, $8)
            """, ct, id, name, secret[..8], SecondFactor.TokenHash(secret), role.Id, caller.UserId, body.ExpiresInDays is { } days ? now.AddDays(days) : null, now);
        await idempotency.CompleteAsync("api_key", id.ToString(), ct);
        session.Append(new AuditEntry("core.api_key.created", $"{caller.DisplayName} created the API key {name} with role {role.Name}",
            TargetKind: "api_key", TargetId: id.ToString(), TargetName: name,
            Details: new JsonObject { ["roleId"] = role.Id.ToString(), ["role"] = role.Name, ["expiresInDays"] = body.ExpiresInDays }));
        var view = await KeyViewAsync(session, id, now, ct);
        await session.CommitAsync(ct);
        return Results.Json(new { apiKey = view, key }, statusCode: StatusCodes.Status201Created);
    }

    private sealed record KeyRow(Guid Id, string Name, Guid? RoleId, DateTimeOffset? RevokedAt);

    private static async Task<KeyRow?> KeyAsync(TenantSession session, Guid id, CancellationToken ct)
    {
        await using var command = await session.CommandAsync("select id, name, role_id, revoked_at from core.api_keys where id = $1", ct, id);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct)
            ? new KeyRow(reader.GetGuid(0), reader.GetString(1), reader.IsDBNull(2) ? null : reader.GetGuid(2),
                reader.IsDBNull(3) ? null : reader.GetFieldValue<DateTimeOffset>(3))
            : null;
    }

    private static async Task<IResult> RotateAsync(Guid id, TenantSession session, TenantContext tenant, Caller caller, TimeProvider time, CancellationToken ct)
    {
        var existing = await KeyAsync(session, id, ct);
        if (existing is null)
        {
            return NotFound("not_found.api_key", "This API key no longer exists.");
        }

        if (existing.RevokedAt is not null || existing.RoleId is null)
        {
            return Conflict("conflict.api_key_revoked", "A revoked API key can't be rotated.");
        }

        var role = await RoleAsync(session, existing.RoleId.Value, ct);
        if (ExceedsCaller(caller, role!.PermissionKeys))
        {
            return await RefuseAsync(session, "core.api_key.rotated", $"{caller.DisplayName} was refused rotating the API key {existing.Name}", "api_key",
                id.ToString(), existing.Name, ct);
        }

        var now = time.GetUtcNow();
        var (key, secret) = NewKey(tenant);
        await session.BeginAsync(ct);
        await session.ExecuteAsync("""
            update core.api_keys set key_hash = $2, prefix = $3, last_rotated_by = $4, last_rotated_at = $5, updated_at = $5, version = version + 1
            where id = $1
            """, ct, id, SecondFactor.TokenHash(secret), secret[..8], caller.UserId, now);
        session.Append(new AuditEntry("core.api_key.rotated", $"{caller.DisplayName} rotated the API key {existing.Name}", TargetKind: "api_key",
            TargetId: id.ToString(), TargetName: existing.Name));
        var view = await KeyViewAsync(session, id, now, ct);
        await session.CommitAsync(ct);
        return Results.Ok(new { apiKey = view, key });
    }

    private static async Task<IResult> RevokeAsync(Guid id, TenantSession session, Caller caller, TimeProvider time, CancellationToken ct)
    {
        var existing = await KeyAsync(session, id, ct);
        if (existing is null)
        {
            return NotFound("not_found.api_key", "This API key no longer exists.");
        }

        if (existing.RevokedAt is not null)
        {
            return Conflict("conflict.api_key_revoked", "This API key is already revoked.");
        }

        var now = time.GetUtcNow();
        await session.BeginAsync(ct);
        await session.ExecuteAsync("update core.api_keys set revoked_at = $2, updated_at = $2, version = version + 1 where id = $1", ct, id, now);
        session.Append(new AuditEntry("core.api_key.revoked", $"{caller.DisplayName} revoked the API key {existing.Name}", TargetKind: "api_key",
            TargetId: id.ToString(), TargetName: existing.Name));
        await session.CommitAsync(ct);
        return Results.NoContent();
    }
}

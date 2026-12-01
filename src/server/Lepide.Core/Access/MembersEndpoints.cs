using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Modules;
using Lepide.Infrastructure.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using static Lepide.Core.Access.AccessData;

namespace Lepide.Core.Access;

public sealed record AddUserRequest(string? DisplayName, string? Email, Guid? RoleId, ScopeBody? Scope, string? SignInMethod);

public sealed record ChangeAssignmentRequest(Guid? RoleId, ScopeBody? Scope, int? Version);

public sealed record RemoveMembersRequest(Guid[]? Ids);

public sealed record ChangeUserRequest(string? DisplayName, string? Status, int? Version);

/// <summary>
/// Members: local users and their role assignments (core.md §4.2, §9.6). A member carries one version, kept on the user row and mirrored on
/// the assignment (D-M1-09), so both PATCH endpoints check the same number the list shows.
/// </summary>
public static partial class MembersEndpoints
{
    private static readonly TimeSpan TemporaryLife = TimeSpan.FromHours(72);
    private static readonly int[] PageSizes = [10, 25, 50, 100];

    public static void Map(IEndpointRouteBuilder api)
    {
        var group = api.MapGroup("").WithTags("Members");
        group.MapGet("/role-assignments", ListAsync).RequirePermission(CorePermissions.UsersView);
        group.MapPost("/users", AddUserAsync).RequirePermission(CorePermissions.UsersManage).InteractiveOnly();
        group.MapPatch("/role-assignments/{id:guid}", ChangeAssignmentAsync).RequirePermission(CorePermissions.UsersManage).InteractiveOnly();
        group.MapPost("/role-assignments/remove", RemoveAsync).RequirePermission(CorePermissions.UsersManage).InteractiveOnly();
        group.MapPatch("/users/{id:guid}", ChangeUserAsync).RequirePermission(CorePermissions.UsersManage).InteractiveOnly();
        group.MapPost("/users/{id:guid}/reset-password", ResetPasswordAsync).RequirePermission(CorePermissions.UsersManage).InteractiveOnly();
        group.MapPost("/users/{id:guid}/reset-mfa", ResetMfaAsync).RequirePermission(CorePermissions.UsersManage).InteractiveOnly();
        group.MapPost("/users/{id:guid}/unlock", UnlockAsync).RequirePermission(CorePermissions.UsersManage).InteractiveOnly();
    }

    // ---- reading -------------------------------------------------------------------------------------------------------------------------

    private const string MemberSelect = """
        select a.id, u.id, a.principal_kind, a.principal_id, u.display_name, u.login, u.kind, r.id, r.name, a.scope::text, u.status, u.built_in,
               m.user_id is not null, a.created_at, u.last_sign_in_at, u.version,
               (coalesce(c.locked_until > $1, false) or coalesce(m.locked_until > $1, false) or coalesce(t.refused_until > $1, false)) as locked
        from core.role_assignments a
        join core.roles r on r.id = a.role_id
        join core.users u on a.principal_kind = 'user' and u.id = a.principal_id
        left join core.user_mfa m on m.user_id = u.id
        left join core.user_credentials c on c.user_id = u.id
        left join core.sign_in_throttle t on t.login = u.login
        where u.removed_at is null
        """;

    private static object ReadMember(Npgsql.NpgsqlDataReader r) => new
    {
        id = r.GetGuid(0),
        userId = r.GetGuid(1),
        principalKind = r.GetString(2),
        principalId = r.GetGuid(3),
        displayName = r.GetString(4),
        login = r.GetString(5),
        domain = (string?)null,
        type = r.GetString(6) switch { "local" => "local_user", "directory" => "directory_user", _ => "sso_user" },
        role = new { id = r.GetGuid(7), name = r.GetString(8) },
        scope = r.IsDBNull(9) ? (JsonElement?)null : JsonDocument.Parse(r.GetString(9)).RootElement.Clone(),
        throughGroups = Array.Empty<string>(),
        status = r.GetString(10) == "disabled" ? "disabled" : r.GetBoolean(16) ? "locked" : "active",
        builtIn = r.GetBoolean(11),
        mfaEnrolled = r.GetBoolean(12),
        addedAt = r.GetFieldValue<DateTimeOffset>(13),
        lastSignInAt = r.IsDBNull(14) ? (DateTimeOffset?)null : r.GetFieldValue<DateTimeOffset>(14),
        // The approver cooling-off arrives with the action framework (M8); until then nobody can sign off, so none is shown.
        canApproveFrom = (DateTimeOffset?)null,
        version = r.GetInt32(15),
    };

    private static async Task<object?> MemberOfUserAsync(TenantSession session, Guid userId, DateTimeOffset now, CancellationToken ct)
    {
        await using var command = await session.CommandAsync(MemberSelect + " and u.id = $2", ct, now, userId);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? ReadMember(reader) : null;
    }

    private static IResult BadRequest(string code, string detail) => ApiProblem.Create(StatusCodes.Status400BadRequest, code, "Bad request", detail);

    /// <summary>GET /role-assignments: paged on the server (API §1.3).</summary>
    private static async Task<IResult> ListAsync(HttpContext http, TenantSession session, TimeProvider time, CancellationToken ct)
    {
        var query = http.Request.Query;
        foreach (var key in query.Keys.Where(k => k.StartsWith("filter[", StringComparison.Ordinal)))
        {
            if (key is not ("filter[type]" or "filter[roleId]"))
            {
                return BadRequest("request.filter_unknown_field", $"The list can't be filtered by {key}.");
            }
        }

        var page = 1;
        var pageSize = 50;
        if (query.TryGetValue("page", out var pageText) && (!int.TryParse(pageText, out page) || page < 1))
        {
            return BadRequest("request.page_invalid", "page must be a whole number from 1.");
        }

        if (query.TryGetValue("pageSize", out var sizeText) && (!int.TryParse(sizeText, out pageSize) || !PageSizes.Contains(pageSize)))
        {
            return BadRequest("request.page_size_invalid", "pageSize must be 10, 25, 50 or 100.");
        }

        if ((long)page * pageSize > 10_000)
        {
            return BadRequest("request.page_out_of_range", "Only the first 10,000 rows can be paged through. Search or filter to narrow the list.");
        }

        var order = query["sort"].ToString() switch
        {
            "" or "displayName" => "lower(u.display_name), a.id",
            "-displayName" => "lower(u.display_name) desc, a.id",
            "addedAt" => "a.created_at, a.id",
            "-addedAt" => "a.created_at desc, a.id",
            _ => null,
        };
        if (order is null)
        {
            return BadRequest("request.sort_invalid", "sort must be displayName, -displayName, addedAt or -addedAt.");
        }

        var where = new StringBuilder();
        var values = new List<object?> { time.GetUtcNow() };
        if (query["q"].ToString().Trim() is { Length: > 0 } q)
        {
            values.Add("%" + q.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_") + "%");
            where.Append($" and (u.display_name ilike ${values.Count} or u.login ilike ${values.Count})");
        }

        if (query["filter[type]"].ToString() is { Length: > 0 } type)
        {
            var kind = type switch { "local_user" => "local", "directory_user" => "directory", "sso_user" => "sso", "directory_group" => "group", _ => null };
            if (kind is null)
            {
                return BadRequest("request.filter_value_invalid", "filter[type] must be local_user, directory_user, directory_group or sso_user.");
            }

            values.Add(kind);
            where.Append($" and u.kind = ${values.Count}");
        }

        if (query["filter[roleId]"].ToString() is { Length: > 0 } roleText)
        {
            if (!Guid.TryParse(roleText, out var roleId))
            {
                return BadRequest("request.filter_value_invalid", "filter[roleId] must be a role ID.");
            }

            values.Add(roleId);
            where.Append($" and a.role_id = ${values.Count}");
        }

        var total = await session.ScalarAsync<long>($"select count(*) from ({MemberSelect}{where}) m", ct, [.. values]);
        var items = new List<object>();
        await using (var command = await session.CommandAsync($"{MemberSelect}{where} order by {order} limit {pageSize} offset {(page - 1) * pageSize}", ct, [.. values]))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                items.Add(ReadMember(reader));
            }
        }

        return Results.Ok(new { items, page, pageSize, total, totalIsEstimate = false });
    }

    // ---- POST /users ---------------------------------------------------------------------------------------------------------------------

    [GeneratedRegex(@"^[^@\s]+@[^@\s]+\.[^@\s]+$")]
    private static partial Regex EmailPattern();

    private sealed record UserRow(Guid Id, string Login, string DisplayName, string Kind, string Status, bool BuiltIn, int Version, DateTimeOffset? RemovedAt);

    private static async Task<UserRow?> UserAsync(TenantSession session, string where, CancellationToken ct, params object?[] values)
    {
        await using var command = await session.CommandAsync(
            $"select id, login, display_name, kind, status, built_in, version, removed_at from core.users where {where}", ct, values);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct)
            ? new UserRow(reader.GetGuid(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), reader.GetString(4), reader.GetBoolean(5),
                reader.GetInt32(6), reader.IsDBNull(7) ? null : reader.GetFieldValue<DateTimeOffset>(7))
            : null;
    }

    private static object UserView(UserRow u, string? email) => new
    {
        id = u.Id, displayName = u.DisplayName, login = u.Login, email, kind = u.Kind, status = u.Status, builtIn = u.BuiltIn, version = u.Version,
    };

    private static async Task<IResult> AddUserAsync(HttpContext http, AddUserRequest body, TenantSession session, IdempotencyStore idempotency, Caller caller,
        IEnumerable<IModule> modules, PasswordHashing passwords, TimeProvider time, CancellationToken ct)
    {
        var errors = new Dictionary<string, string[]>();
        var displayName = body.DisplayName?.Trim() ?? "";
        var email = body.Email?.Trim().ToLowerInvariant() ?? "";
        if (displayName.Length is 0 or > 100)
        {
            errors["displayName"] = ["Enter the user's name."];
        }

        if (email.Length > 254 || !EmailPattern().IsMatch(email))
        {
            errors["email"] = ["Enter an email address such as name@company.com."];
        }

        if (body.SignInMethod is not ("password" or null))
        {
            errors["signInMethod"] = [body.SignInMethod == "sso" ? "Single sign-on is not set up." : "Choose how the user signs in."];
        }

        var role = body.RoleId is { } roleId ? await RoleAsync(session, roleId, ct) : null;
        if (role is null)
        {
            errors["roleId"] = ["Select a role."];
        }

        IReadOnlySet<string>? scope = null;
        if (role is not null)
        {
            (scope, var scopeError) = CheckScope(body.Scope, role, modules);
            if (scopeError is not null)
            {
                errors["scope"] = [scopeError];
            }
        }

        await session.BeginAsync(ct);
        var check = await idempotency.BeginAsync(http, body, ct);
        switch (check)
        {
            case IdempotencyCheck.Refused refused:
                await session.RollbackAsync(ct);
                return refused.Answer;
            case IdempotencyCheck.Replay replay:
                var existing = await UserAsync(session, "id = $1", ct, Guid.Parse(replay.ResourceId));
                var member = await MemberOfUserAsync(session, existing!.Id, time.GetUtcNow(), ct);
                await session.RollbackAsync(ct);
                return Results.Json(new { user = UserView(existing, existing.Login), assignment = member, temporaryPassword = (string?)null, secretAlreadyReturned = true },
                    statusCode: StatusCodes.Status201Created);
        }

        var previous = errors.ContainsKey("email") ? null : await UserAsync(session, "login = $1", ct, email);
        if (previous is { RemovedAt: null })
        {
            errors["email"] = ["A member with this email already exists."];
        }

        if (errors.Count > 0)
        {
            await session.RollbackAsync(ct);
            return Validation(errors);
        }

        if (ExceedsCaller(caller, role!.PermissionKeys, scope))
        {
            return await RefuseAsync(session, "core.user.created", $"{caller.DisplayName} was refused adding {displayName} with role {role.Name}",
                "user", previous?.Id.ToString(), email, ct);
        }

        var now = time.GetUtcNow();
        var temporary = RandomText.TemporaryPassword();
        var reactivated = previous is not null;
        var userId = previous?.Id ?? Guid.CreateVersion7();
        if (reactivated)
        {
            // The same account comes back with the same ID (§9.6): a fresh credential and enrolment, counted as an administrator's reset.
            await session.ExecuteAsync("""
                update core.users set removed_at = null, removed_by = null, display_name = $2, email = $3, status = 'active',
                       last_admin_reset_at = $4, last_admin_reset_by = $5, updated_at = $4, version = version + 1
                where id = $1
                """, ct, userId, displayName, email, now, caller.UserId);
        }
        else
        {
            await session.ExecuteAsync("""
                insert into core.users (id, kind, login, display_name, email, status, created_by, created_at, updated_at)
                values ($1, 'local', $2, $3, $2, 'active', $4, $5, $5)
                """, ct, userId, email, displayName, caller.UserId, now);
        }

        await session.ExecuteAsync("""
            insert into core.user_credentials (user_id, password_hash, password_changed_at, must_change_password, temporary_expires_at, created_at, updated_at)
            values ($1, $2, $3, true, $4, $3, $3)
            """, ct, userId, passwords.Hash(temporary), now, now + TemporaryLife);
        var version = await session.ScalarAsync<int>("select version from core.users where id = $1", ct, userId);
        await session.ExecuteAsync("""
            insert into core.role_assignments (id, role_id, principal_kind, principal_id, scope, granted_by, created_at, updated_at, version)
            values ($1, $2, 'user', $3, $4::jsonb, $5, $6, $6, $7)
            """, ct, Guid.CreateVersion7(), role.Id, userId, ScopeJson(scope), caller.UserId, now, version);
        await idempotency.CompleteAsync("user", userId.ToString(), ct);

        session.Append(new AuditEntry(reactivated ? "core.user.reactivated" : "core.user.created",
            reactivated ? $"{caller.DisplayName} restored user {displayName}" : $"{caller.DisplayName} added user {displayName}",
            TargetKind: "user", TargetId: userId.ToString(), TargetName: displayName, Details: new JsonObject { ["login"] = email, ["kind"] = "local" }));
        session.Append(new AuditEntry("core.role_assignment.created", $"{caller.DisplayName} added member {displayName} with role {role.Name}",
            TargetKind: "user", TargetId: userId.ToString(), TargetName: displayName,
            Details: new JsonObject { ["roleId"] = role.Id.ToString(), ["role"] = role.Name, ["scope"] = ScopeNode(scope) }));
        var member2 = await MemberOfUserAsync(session, userId, now, ct);
        var user = await UserAsync(session, "id = $1", ct, userId);
        await session.CommitAsync(ct);

        return Results.Json(new { user = UserView(user!, email), assignment = member2, temporaryPassword = temporary, reactivated },
            statusCode: StatusCodes.Status201Created);
    }

    private static JsonNode? ScopeNode(IReadOnlySet<string>? scope) =>
        scope is null ? null : new JsonObject { ["modules"] = new JsonArray(scope.Order(StringComparer.Ordinal).Select(m => (JsonNode)m!).ToArray()) };

    // ---- PATCH /role-assignments/{id} ----------------------------------------------------------------------------------------------------

    private static async Task<IResult> ChangeAssignmentAsync(Guid id, ChangeAssignmentRequest body, TenantSession session, Caller caller,
        IEnumerable<IModule> modules, TimeProvider time, CancellationToken ct)
    {
        var userId = await session.ScalarAsync<Guid?>("""
            select u.id from core.role_assignments a join core.users u on a.principal_kind = 'user' and u.id = a.principal_id
            where a.id = $1 and u.removed_at is null
            """, ct, id);
        if (userId is null)
        {
            return NotFound("not_found.member", "This member no longer exists.");
        }

        var user = (await UserAsync(session, "id = $1", ct, userId))!;
        if (user.BuiltIn)
        {
            return BuiltInAdministratorConflict();
        }

        if (user.Id == caller.UserId)
        {
            return SelfConflict();
        }

        var role = body.RoleId is { } roleId ? await RoleAsync(session, roleId, ct) : null;
        if (role is null)
        {
            return Validation("roleId", "Select a role.");
        }

        var (scope, scopeError) = CheckScope(body.Scope, role, modules);
        if (scopeError is not null)
        {
            return Validation("scope", scopeError);
        }

        if (ExceedsCaller(caller, role.PermissionKeys, scope) || ExceedsCaller(caller, await EffectiveOfUserAsync(session, user.Id, ct)))
        {
            return await RefuseAsync(session, "core.role_assignment.updated", $"{caller.DisplayName} was refused changing the role of {user.DisplayName} to {role.Name}",
                "user", user.Id.ToString(), user.DisplayName, ct);
        }

        if (body.Version != user.Version)
        {
            return VersionConflict();
        }

        var now = time.GetUtcNow();
        await session.BeginAsync(ct);
        await session.ExecuteAsync("update core.users set version = version + 1, updated_at = $2 where id = $1", ct, user.Id, now);
        await session.ExecuteAsync("""
            update core.role_assignments set role_id = $2, scope = $3::jsonb, granted_by = $4, updated_at = $5,
                   version = (select version from core.users where id = $6)
            where id = $1
            """, ct, id, role.Id, ScopeJson(scope), caller.UserId, now, user.Id);
        session.Append(new AuditEntry("core.role_assignment.updated", $"{caller.DisplayName} changed the role of {user.DisplayName} to {role.Name}",
            TargetKind: "user", TargetId: user.Id.ToString(), TargetName: user.DisplayName,
            Details: new JsonObject { ["roleId"] = role.Id.ToString(), ["role"] = role.Name, ["scope"] = ScopeNode(scope) }));
        var member = await MemberOfUserAsync(session, user.Id, now, ct);
        await session.CommitAsync(ct);
        return Results.Ok(member);
    }

    // ---- POST /role-assignments/remove ---------------------------------------------------------------------------------------------------

    private static async Task<IResult> RemoveAsync(RemoveMembersRequest body, TenantSession session, Caller caller, ISecretVault vault, TimeProvider time,
        CancellationToken ct)
    {
        if (body.Ids is not { Length: >= 1 and <= 100 })
        {
            return Validation("ids", "Select 1 to 100 members.");
        }

        var now = time.GetUtcNow();
        var results = new List<object>();
        await session.BeginAsync(ct);
        foreach (var id in body.Ids.Distinct())
        {
            var userId = await session.ScalarAsync<Guid?>("""
                select u.id from core.role_assignments a join core.users u on a.principal_kind = 'user' and u.id = a.principal_id
                where a.id = $1 and u.removed_at is null
                """, ct, id);
            var user = userId is null ? null : await UserAsync(session, "id = $1", ct, userId);
            var (code, detail) = user switch
            {
                null => ("not_found.member", "This member no longer exists."),
                { BuiltIn: true } => ("conflict.built_in_administrator", "The built-in administrator can't be changed or removed."),
                _ when user.Id == caller.UserId => ("conflict.self", "You can't change your own access."),
                _ when ExceedsCaller(caller, await EffectiveOfUserAsync(session, user.Id, ct)) => (ExceedsCode, ExceedsMessage),
                _ => (null, null),
            };

            if (code is not null)
            {
                // Every item has an entry, refused ones included (TC-CORE-15), so the answer is never a success without one.
                session.Append(new AuditEntry("core.role_assignment.removed", $"{caller.DisplayName} was refused removing member {user?.DisplayName ?? id.ToString()}",
                    "failure", "user", user?.Id.ToString() ?? id.ToString(), user?.DisplayName, new JsonObject { ["reason"] = code }));
                results.Add(new { id, status = "failed", error = new { code, detail } });
                continue;
            }

            await RemoveUserAsync(session, vault, user!, caller, now, ct);
            await session.ExecuteAsync("delete from core.role_assignments where id = $1", ct, id);
            session.Append(new AuditEntry("core.role_assignment.removed", $"{caller.DisplayName} removed member {user!.DisplayName}",
                TargetKind: "user", TargetId: user.Id.ToString(), TargetName: user.DisplayName));
            session.Append(new AuditEntry("core.user.removed", $"{caller.DisplayName} removed user {user.DisplayName}",
                TargetKind: "user", TargetId: user.Id.ToString(), TargetName: user.DisplayName));
            results.Add(new { id, status = "succeeded", error = (object?)null });
        }

        await session.CommitAsync(ct);
        return Results.Ok(new { results });
    }

    /// <summary>Soft delete (§9.6): the row and its ID stay; credentials, second factor and sessions go.</summary>
    private static async Task RemoveUserAsync(TenantSession session, ISecretVault vault, UserRow user, Caller caller, DateTimeOffset now, CancellationToken ct)
    {
        await DeleteSecondFactorAsync(session, vault, user.Id, ct);
        await session.ExecuteAsync("delete from core.user_credentials where user_id = $1", ct, user.Id);
        await session.ExecuteAsync("delete from core.address_throttle where user_id = $1", ct, user.Id);
        await session.ExecuteAsync("delete from core.pre_auth_tickets where user_id = $1", ct, user.Id);
        await RevokeSessionsAsync(session, user.Id, now, ct);
        await session.ExecuteAsync("update core.users set removed_at = $2, removed_by = $3, updated_at = $2, version = version + 1 where id = $1",
            ct, user.Id, now, caller.UserId);
    }

    private static async Task DeleteSecondFactorAsync(TenantSession session, ISecretVault vault, Guid userId, CancellationToken ct)
    {
        var secretRef = await session.ScalarAsync<Guid?>("select totp_secret_ref from core.user_mfa where user_id = $1", ct, userId);
        await session.ExecuteAsync("delete from core.user_mfa where user_id = $1", ct, userId);
        if (secretRef is { } reference)
        {
            await vault.DeleteAsync(reference, ct);
        }
    }

    // ---- PATCH /users/{id} ---------------------------------------------------------------------------------------------------------------

    private static async Task<(UserRow? User, IResult? Refusal)> TargetAsync(Guid id, TenantSession session, Caller caller, string action, string verb,
        bool selfAllowed, CancellationToken ct)
    {
        var user = await UserAsync(session, "id = $1 and removed_at is null", ct, id);
        if (user is null)
        {
            return (null, NotFound("not_found.user", "This user no longer exists."));
        }

        if (!selfAllowed && user.Id == caller.UserId)
        {
            return (user, SelfConflict());
        }

        if (ExceedsCaller(caller, await EffectiveOfUserAsync(session, user.Id, ct)))
        {
            return (user, await RefuseAsync(session, action, $"{caller.DisplayName} was refused {verb} {user.DisplayName}", "user", user.Id.ToString(),
                user.DisplayName, ct));
        }

        return (user, null);
    }

    private static async Task<IResult> ChangeUserAsync(Guid id, ChangeUserRequest body, TenantSession session, Caller caller, TimeProvider time,
        CancellationToken ct)
    {
        var existing = await UserAsync(session, "id = $1 and removed_at is null", ct, id);
        if (existing is null)
        {
            return NotFound("not_found.user", "This user no longer exists.");
        }

        var statusChange = body.Status is not null && body.Status != existing.Status;
        if (body.Status is not (null or "active" or "disabled"))
        {
            return Validation("status", "Choose active or disabled.");
        }

        if (statusChange && existing.BuiltIn)
        {
            return BuiltInAdministratorConflict();
        }

        var displayName = body.DisplayName?.Trim();
        if (displayName is { Length: 0 or > 100 })
        {
            return Validation("displayName", "Enter the user's name.");
        }

        var action = body.Status == "disabled" ? "core.user.disabled" : body.Status == "active" && statusChange ? "core.user.enabled" : "core.user.updated";
        var (user, refusal) = await TargetAsync(id, session, caller, action, "changing", selfAllowed: !statusChange, ct);
        if (refusal is not null)
        {
            return refusal;
        }

        if (body.Version != user!.Version)
        {
            return VersionConflict();
        }

        var now = time.GetUtcNow();
        await session.BeginAsync(ct);
        await session.ExecuteAsync("""
            update core.users set display_name = coalesce($2, display_name), status = coalesce($3, status), updated_at = $4, version = version + 1
            where id = $1
            """, ct, id, displayName, body.Status, now);
        await session.ExecuteAsync("update core.role_assignments set version = (select version from core.users where id = $1) where principal_kind = 'user' and principal_id = $1",
            ct, id);
        var renamed = displayName is not null && displayName != user.DisplayName;
        if (renamed)
        {
            session.Append(new AuditEntry("core.user.updated", $"{caller.DisplayName} renamed user {user.DisplayName} to {displayName}",
                TargetKind: "user", TargetId: id.ToString(), TargetName: displayName,
                Details: new JsonObject { ["before"] = user.DisplayName, ["after"] = displayName }));
        }

        if (statusChange)
        {
            if (body.Status == "disabled")
            {
                await RevokeSessionsAsync(session, id, now, ct);
            }

            session.Append(new AuditEntry(action, $"{caller.DisplayName} {(body.Status == "disabled" ? "disabled" : "enabled")} user {displayName ?? user.DisplayName}",
                TargetKind: "user", TargetId: id.ToString(), TargetName: displayName ?? user.DisplayName));
        }

        if (!renamed && !statusChange)
        {
            // Nothing to change is still a successful write of the same values: it is recorded, so the audit rule holds.
            session.Append(new AuditEntry("core.user.updated", $"{caller.DisplayName} saved user {user.DisplayName} unchanged",
                TargetKind: "user", TargetId: id.ToString(), TargetName: user.DisplayName));
        }

        var updated = await UserAsync(session, "id = $1", ct, id);
        var email = await session.ScalarAsync<string>("select email from core.users where id = $1", ct, id);
        await session.CommitAsync(ct);
        return Results.Ok(UserView(updated!, email));
    }

    // ---- resets and unlock ---------------------------------------------------------------------------------------------------------------

    private static async Task<IResult> ResetPasswordAsync(HttpContext http, Guid id, TenantSession session, IdempotencyStore idempotency, Caller caller,
        PasswordHashing passwords, TimeProvider time, CancellationToken ct)
    {
        var existing = await UserAsync(session, "id = $1 and removed_at is null", ct, id);
        if (existing is null)
        {
            return NotFound("not_found.user", "This user no longer exists.");
        }

        if (existing.BuiltIn)
        {
            return BuiltInAdministratorReset();
        }

        if (existing.Kind != "local")
        {
            return Conflict("conflict.not_local_user", "Only a local user's password can be reset here.");
        }

        var (user, refusal) = await TargetAsync(id, session, caller, "core.user.password_reset", "resetting the password of", selfAllowed: true, ct);
        if (refusal is not null)
        {
            return refusal;
        }

        await session.BeginAsync(ct);
        switch (await idempotency.BeginAsync(http, new { id }, ct))
        {
            case IdempotencyCheck.Refused refused:
                await session.RollbackAsync(ct);
                return refused.Answer;
            case IdempotencyCheck.Replay:
                await session.RollbackAsync(ct);
                return Results.Ok(new { temporaryPassword = (string?)null, secretAlreadyReturned = true });
        }

        var now = time.GetUtcNow();
        var temporary = RandomText.TemporaryPassword();
        await session.ExecuteAsync("""
            update core.user_credentials set password_hash = $2, password_changed_at = $3, must_change_password = true, temporary_expires_at = $4,
                   failed_count = 0, locked_until = null, updated_at = $3
            where user_id = $1
            """, ct, id, passwords.Hash(temporary), now, now + TemporaryLife);
        await MarkAdministratorResetAsync(session, id, caller, now, ct);
        await idempotency.CompleteAsync("user_password_reset", id.ToString(), ct);
        session.Append(new AuditEntry("core.user.password_reset", $"{caller.DisplayName} reset the password of {user!.DisplayName}",
            TargetKind: "user", TargetId: id.ToString(), TargetName: user.DisplayName));
        await session.CommitAsync(ct);
        return Results.Ok(new { temporaryPassword = temporary });
    }

    private static async Task MarkAdministratorResetAsync(TenantSession session, Guid userId, Caller caller, DateTimeOffset now, CancellationToken ct)
    {
        await RevokeSessionsAsync(session, userId, now, ct);
        await session.ExecuteAsync("""
            update core.users set last_admin_reset_at = $2, last_admin_reset_by = $3, updated_at = $2, version = version + 1 where id = $1
            """, ct, userId, now, caller.UserId);
        await session.ExecuteAsync("update core.role_assignments set version = (select version from core.users where id = $1) where principal_kind = 'user' and principal_id = $1",
            ct, userId);
    }

    private static async Task<IResult> ResetMfaAsync(Guid id, TenantSession session, Caller caller, ISecretVault vault, TimeProvider time, CancellationToken ct)
    {
        var existing = await UserAsync(session, "id = $1 and removed_at is null", ct, id);
        if (existing is null)
        {
            return NotFound("not_found.user", "This user no longer exists.");
        }

        if (existing.BuiltIn)
        {
            return BuiltInAdministratorReset();
        }

        var (user, refusal) = await TargetAsync(id, session, caller, "core.user.mfa_reset", "resetting two-factor authentication of", selfAllowed: true, ct);
        if (refusal is not null)
        {
            return refusal;
        }

        var now = time.GetUtcNow();
        await session.BeginAsync(ct);
        await DeleteSecondFactorAsync(session, vault, id, ct);
        await MarkAdministratorResetAsync(session, id, caller, now, ct);
        session.Append(new AuditEntry("core.user.mfa_reset", $"{caller.DisplayName} reset two-factor authentication of {user!.DisplayName}",
            TargetKind: "user", TargetId: id.ToString(), TargetName: user.DisplayName));
        await session.CommitAsync(ct);
        return Results.NoContent();
    }

    private static async Task<IResult> UnlockAsync(Guid id, TenantSession session, Caller caller, TimeProvider time, CancellationToken ct)
    {
        var user = await UserAsync(session, "id = $1 and removed_at is null", ct, id);
        if (user is null)
        {
            return NotFound("not_found.user", "This user no longer exists.");
        }

        var now = time.GetUtcNow();
        await session.BeginAsync(ct);
        await session.ExecuteAsync("update core.user_credentials set failed_count = 0, locked_until = null, updated_at = $2 where user_id = $1", ct, id, now);
        await session.ExecuteAsync("update core.user_mfa set failed_count = 0, locked_until = null, updated_at = $2 where user_id = $1", ct, id, now);
        await session.ExecuteAsync("delete from core.sign_in_throttle where login = $1", ct, user.Login);
        await session.ExecuteAsync("delete from core.address_throttle where user_id = $1", ct, id);
        session.Append(new AuditEntry("core.user.unlocked", $"{caller.DisplayName} unlocked {user.DisplayName}",
            TargetKind: "user", TargetId: id.ToString(), TargetName: user.DisplayName));
        await session.CommitAsync(ct);
        return Results.NoContent();
    }
}

using System.Net;
using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Core.Settings;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Security;
using Lepide.Infrastructure.Tenancy;
using Microsoft.AspNetCore.Http;
using OtpNet;

namespace Lepide.Core.Auth;

/// <summary>Sign-in attempts per address: 10 a minute (API §1.5).</summary>
public sealed class SignInRateLimiter(TenantCacheFactory factory, TimeProvider time)
{
    public TenantRateLimiter Limiter { get; } = new(factory, time, 10, TimeSpan.FromMinutes(1));
}

public sealed record SignInRequest(string? Email, string? Password);

public sealed record CodeRequest(string? Code, string? RecoveryCode);

public sealed record NewPasswordRequest(string? NewPassword);

public sealed record ChangePasswordRequest(string? CurrentPassword, string? NewPassword);

/// <summary>What the first sign-in step says comes next: change_password, enrol_mfa or second_factor.</summary>
public sealed record SignInNextResponse(string Next);

public sealed record EnrolmentResponse(string Secret, string OtpauthUri);

public sealed record RecoveryCodesResponse(IReadOnlyList<string> RecoveryCodes);

/// <summary>The sign-in and account rules of core.md §9.2, used by the endpoints in <see cref="AuthEndpoints"/>.</summary>
public sealed class SignInFlow(
    TenantContext tenant,
    TenantSession session,
    ISettings settings,
    PasswordHashing passwords,
    SecondFactor secondFactor,
    ISecretVault vault,
    SignInRateLimiter limiter,
    TestingSwitches testing,
    CoreRequestAuthenticator authenticator,
    Caller caller,
    TimeProvider time)
{
    private static readonly TimeSpan TicketLife = TimeSpan.FromMinutes(5);

    private static IResult Generic() => ApiProblem.Create(StatusCodes.Status401Unauthorized, "auth.invalid_credentials", "Unauthorized",
        "The email or password is incorrect.");

    private static IResult InvalidCode() => ApiProblem.Create(StatusCodes.Status401Unauthorized, "auth.invalid_code", "Unauthorized",
        "That code is not valid. Enter the current code from your authenticator app.");

    private static IResult InvalidRecoveryCode() => ApiProblem.Create(StatusCodes.Status401Unauthorized, "auth.invalid_recovery_code", "Unauthorized",
        "That recovery code is not valid or has already been used.");

    private static IResult Validation(string field, string message) => ApiProblem.Create(StatusCodes.Status422UnprocessableEntity, "validation.failed",
        "Validation failed", "One or more fields are invalid.", new Dictionary<string, string[]> { [field] = [message] });

    private sealed record LocalUser(Guid Id, string Login, string DisplayName, string Status, bool BuiltIn, string? PasswordHash, int FailedCount,
        DateTimeOffset? LockedUntil, bool MustChange, DateTimeOffset? TemporaryExpires, bool HasMfa, DateTimeOffset? MfaLockedUntil);

    // ---- POST /auth/sign-in ---------------------------------------------------------------------------------------------------------

    public async Task<IResult> SignInAsync(HttpContext http, SignInRequest body, CancellationToken ct)
    {
        var address = caller.RemoteAddress;
        var login = (body.Email ?? "").Trim().ToLowerInvariant();
        var password = body.Password ?? "";

        // 1. Rate limit per address.
        if (!testing.DisableSignInLimiter && !await limiter.Limiter.TryAcquireAsync(tenant, address.ToString(), ct))
        {
            http.Response.Headers.RetryAfter = "60";
            return ApiProblem.Create(StatusCodes.Status429TooManyRequests, "rate.sign_in", "Too many requests", "Too many attempts. Wait a minute, then try again.");
        }

        // 2. IP allow list, before any user is looked up.
        if (!await authenticator.IpAllowedAsync(address, ct))
        {
            await FailAsync(null, login, "ip_not_allowed", ct);
            return AuthProblems.IpNotAllowed();
        }

        // 3. An empty password never reaches a directory (and never matches a hash).
        var user = password.Length == 0 ? null : await FindLocalUserAsync(login, ct);

        // One hash verification on every path, so an unknown name, a wrong password, a disabled and a locked account take the same time.
        var check = passwords.Verify(user?.PasswordHash ?? passwords.DummyHash, password.Length == 0 ? "\u0000" : password);
        if (user is null)
        {
            await FailAsync(null, login, "password", ct);
            return Generic();
        }

        var now = time.GetUtcNow();
        var lockout = !testing.DisableLockout;
        var threshold = await settings.GetAsync<int>(CoreSettings.LockoutThreshold, ct);
        var lockMinutes = await settings.GetAsync<int>(CoreSettings.LockoutMinutes, ct);

        if (user.BuiltIn)
        {
            // The built-in administrator is never locked; its failures are counted per address (§9.2).
            var refused = await session.ScalarAsync<DateTimeOffset?>(
                "select refused_until from core.address_throttle where user_id = $1 and address = $2", ct, user.Id, address.ToString());
            if (lockout && refused > now)
            {
                await FailAsync(user, login, "throttled", ct);
                return Generic();
            }
        }
        else if (user.Status != "active" || user.LockedUntil > now || user.MfaLockedUntil > now)
        {
            await FailAsync(user, login, user.Status != "active" ? "disabled" : "locked", ct);
            return Generic();
        }

        if (check == PasswordCheck.Invalid)
        {
            await CountPasswordFailureAsync(user, address, lockout, threshold, lockMinutes, ct);
            await FailAsync(user, login, "password", ct);
            return Generic();
        }

        // The built-in administrator's per-address count is cleared only by a complete sign-in (CompleteSignInAsync), so a right password
        // between wrong codes does not start the count again (M1-R1).
        if (!user.BuiltIn && user.FailedCount > 0)
        {
            await session.ExecuteAsync("update core.user_credentials set failed_count = 0 where user_id = $1", ct, user.Id);
        }

        if (check == PasswordCheck.ValidRehashNeeded)
        {
            await session.ExecuteAsync("update core.user_credentials set password_hash = $2 where user_id = $1", ct, user.Id, passwords.Hash(password));
        }

        if (user.TemporaryExpires is { } expires && expires <= now)
        {
            await FailAsync(user, login, "password", ct);
            return ApiProblem.Create(StatusCodes.Status401Unauthorized, "auth.temporary_password_expired", "Unauthorized",
                "Your temporary password has expired. Ask an administrator for a new one.");
        }

        var next = user.MustChange ? "change_password" : user.HasMfa ? "second_factor" : "enrol_mfa";
        var token = RandomText.Token();
        await session.ExecuteAsync("""
            insert into core.pre_auth_tickets (id, token_hash, user_id, purpose, ip, created_at, expires_at) values ($1, $2, $3, $4, $5, $6, $7)
            """, ct, Guid.CreateVersion7(), SecondFactor.TokenHash(token), user.Id, next, address.ToString(), now, now + TicketLife);
        await session.CommitAsync(ct);
        AuthCookies.SetPreAuth(http.Response, token);
        return Results.Ok(new SignInNextResponse(next));
    }

    private async Task<LocalUser?> FindLocalUserAsync(string login, CancellationToken ct)
    {
        await using var command = await session.CommandAsync("""
            select u.id, u.login, u.display_name, u.status, u.built_in, c.password_hash, coalesce(c.failed_count, 0), c.locked_until,
                   coalesce(c.must_change_password, false), c.temporary_expires_at, m.user_id is not null, m.locked_until
            from core.users u
            left join core.user_credentials c on c.user_id = u.id
            left join core.user_mfa m on m.user_id = u.id
            where u.login = $1 and u.kind = 'local' and u.removed_at is null
            """, ct, login);
        await using var reader = await command.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct) || reader.IsDBNull(5))
        {
            return null;
        }

        return new LocalUser(reader.GetGuid(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), reader.GetBoolean(4), reader.GetString(5),
            reader.GetInt32(6), reader.IsDBNull(7) ? null : reader.GetFieldValue<DateTimeOffset>(7), reader.GetBoolean(8),
            reader.IsDBNull(9) ? null : reader.GetFieldValue<DateTimeOffset>(9), reader.GetBoolean(10),
            reader.IsDBNull(11) ? null : reader.GetFieldValue<DateTimeOffset>(11));
    }

    private async Task CountPasswordFailureAsync(LocalUser user, IPAddress address, bool lockout, int threshold, int lockMinutes, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        if (user.BuiltIn)
        {
            await CountAddressFailureAsync(user.Id, address, lockout, threshold, lockMinutes, ct);
            return;
        }

        // One statement counts the failure and, at the threshold, locks: concurrent failures are each counted (M1-R2).
        var until = now.AddMinutes(lockMinutes);
        var locked = await session.ScalarAsync<bool>("""
            update core.user_credentials
            set failed_count = case when $2 and failed_count + 1 >= $3 then 0 else failed_count + 1 end,
                locked_until = case when $2 and failed_count + 1 >= $3 then $4 else locked_until end
            where user_id = $1
            returning $2 and failed_count = 0 and locked_until = $4
            """, ct, user.Id, lockout, threshold, until);
        if (locked)
        {
            await LockedAsync(user.Id, user.Login, until, "password");
        }
    }

    /// <summary>
    /// The built-in administrator's failures, password or second factor, counted per client address (§9.2): at the threshold that address is
    /// refused for <paramref name="lockMinutes"/>. True when this failure reached the threshold.
    /// </summary>
    private async Task<bool> CountAddressFailureAsync(Guid userId, IPAddress address, bool lockout, int threshold, int lockMinutes, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        return await session.ScalarAsync<bool>("""
            insert into core.address_throttle as t (user_id, address, failed_count, refused_until, updated_at)
            values ($1, $2, case when $4 and 1 >= $5 then 0 else 1 end, case when $4 and 1 >= $5 then $6 end, $3)
            on conflict (user_id, address) do update
            set failed_count = case when $4 and t.failed_count + 1 >= $5 then 0 else t.failed_count + 1 end,
                refused_until = case when $4 and t.failed_count + 1 >= $5 then $6 else t.refused_until end,
                updated_at = $3
            returning $4 and refused_until = $6
            """, ct, userId, address.ToString(), now, lockout, threshold, now.AddMinutes(lockMinutes));
    }

    private Task LockedAsync(Guid userId, string login, DateTimeOffset until, string cause)
    {
        session.Publish("core.user.locked.v1", new { userId, login, until, cause }, "user", userId.ToString());
        session.Append(new AuditEntry("core.user.locked", $"Account locked for {login}", TargetKind: "user", TargetId: userId.ToString(), TargetName: login,
            Details: new JsonObject { ["login"] = login, ["until"] = until.ToString("O"), ["cause"] = cause }, Actor: AuditActor.Service()));
        return Task.CompletedTask;
    }

    /// <summary>Records a refused sign-in: audit entry and event, with the reason that the caller never sees.</summary>
    private async Task FailAsync(LocalUser? user, string login, string reason, CancellationToken ct)
    {
        var ip = caller.RemoteAddress.ToString();
        var userId = reason == "ip_not_allowed" ? null : user?.Id;
        session.Publish("core.user.sign_in_failed.v1", new { userId, login, ip, reason }, "user", userId?.ToString());
        session.Append(new AuditEntry("core.user.sign_in_failed", $"Sign-in failed for {login}", "failure", "user", userId?.ToString(), login,
            new JsonObject { ["login"] = login, ["reason"] = reason },
            userId is { } id ? new AuditActor("user", id, user!.DisplayName) : AuditActor.Unknown));
        await session.CommitAsync(ct);
    }

    // ---- Pre-sign-in steps ----------------------------------------------------------------------------------------------------------

    private async Task<bool> TicketHasPurposeAsync(string purpose, CancellationToken ct) =>
        caller.Kind == CallerKind.PreSignIn && caller.PreAuthPurpose == purpose
        && await session.ScalarAsync<bool>("select exists (select 1 from core.pre_auth_tickets where id = $1 and consumed_at is null)", ct, caller.PreAuthTicketId);

    /// <summary>POST /auth/sign-in/verify</summary>
    public async Task<IResult> VerifyAsync(HttpContext http, CodeRequest body, CancellationToken ct)
    {
        if (caller.Kind != CallerKind.PreSignIn || caller.PreAuthPurpose != "second_factor")
        {
            return AuthProblems.PreAuthExpired();
        }

        // One verification of a ticket, and of a user's second factor, at a time: the ticket row and the user_mfa row are locked until this
        // request commits, so concurrent requests see what the first one spent or counted (M1-R2, M1-R4).
        await session.BeginAsync(ct);
        if (!await session.ScalarAsync<bool>(
                "select exists (select 1 from core.pre_auth_tickets where id = $1 and consumed_at is null for update)", ct, caller.PreAuthTicketId))
        {
            return AuthProblems.PreAuthExpired();
        }

        var userId = caller.UserId!.Value;
        var mfa = await ReadMfaAsync(userId, ct);
        var now = time.GetUtcNow();
        if (mfa is null || mfa.LockedUntil > now || (mfa.BuiltIn && !testing.DisableLockout && await AddressRefusedAsync(userId, now, ct)))
        {
            return AuthProblems.PreAuthExpired();
        }

        string method;
        if (!string.IsNullOrWhiteSpace(body.RecoveryCode))
        {
            var hash = await secondFactor.HashRecoveryCodeAsync(tenant, body.RecoveryCode, ct);
            if (!mfa.RecoveryHashes.Contains(hash))
            {
                return await SecondFactorFailedAsync(userId, mfa, InvalidRecoveryCode(), ct);
            }

            if (await session.ExecuteAsync("""
                    update core.user_mfa set recovery_codes_hash = array_remove(recovery_codes_hash, $2), failed_count = 0
                    where user_id = $1 and $2 = any(recovery_codes_hash)
                    """, ct, userId, hash) == 0)
            {
                return await SecondFactorFailedAsync(userId, mfa, InvalidRecoveryCode(), ct);
            }

            method = "recovery_code";
        }
        else
        {
            var secret = await vault.RevealAsync(mfa.SecretRef, ct);
            var step = secret is null ? null : secondFactor.Verify(secret, body.Code);
            if (step is null || (mfa.LastStep is { } last && step <= last))
            {
                return await SecondFactorFailedAsync(userId, mfa, InvalidCode(), ct);
            }

            if (await session.ExecuteAsync("""
                    update core.user_mfa set last_totp_step = $2, failed_count = 0
                    where user_id = $1 and (last_totp_step is null or last_totp_step < $2)
                    """, ct, userId, step.Value) == 0)
            {
                return await SecondFactorFailedAsync(userId, mfa, InvalidCode(), ct);
            }

            method = "totp";
        }

        return await CompleteSignInAsync(http, userId, method, ct) ? Results.NoContent() : AuthProblems.PreAuthExpired();
    }

    private sealed record MfaRow(Guid SecretRef, string[] RecoveryHashes, long? LastStep, int FailedCount, DateTimeOffset? LockedUntil, bool BuiltIn);

    private async Task<MfaRow?> ReadMfaAsync(Guid userId, CancellationToken ct)
    {
        await using var command = await session.CommandAsync("""
            select m.totp_secret_ref, m.recovery_codes_hash, m.last_totp_step, m.failed_count, m.locked_until, u.built_in
            from core.user_mfa m join core.users u on u.id = m.user_id where m.user_id = $1
            for update of m
            """, ct, userId);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct)
            ? new MfaRow(reader.GetGuid(0), reader.GetFieldValue<string[]>(1), reader.IsDBNull(2) ? null : reader.GetInt64(2), reader.GetInt32(3),
                reader.IsDBNull(4) ? null : reader.GetFieldValue<DateTimeOffset>(4), reader.GetBoolean(5))
            : null;
    }

    private async Task<bool> AddressRefusedAsync(Guid userId, DateTimeOffset now, CancellationToken ct) =>
        await session.ScalarAsync<DateTimeOffset?>("select refused_until from core.address_throttle where user_id = $1 and address = $2", ct,
            userId, caller.RemoteAddress.ToString()) > now;

    private async Task<IResult> SecondFactorFailedAsync(Guid userId, MfaRow mfa, IResult answer, CancellationToken ct)
    {
        var threshold = await settings.GetAsync<int>(CoreSettings.LockoutThreshold, ct);
        var lockMinutes = await settings.GetAsync<int>(CoreSettings.LockoutMinutes, ct);
        var lockout = !testing.DisableLockout;
        var login = caller.DisplayName;
        bool reached;
        if (mfa.BuiltIn)
        {
            // Never locked; counted per address like its password failures, and the ticket ends at the threshold (§9.2, M1-R1).
            reached = await CountAddressFailureAsync(userId, caller.RemoteAddress, lockout, threshold, lockMinutes, ct);
        }
        else
        {
            var until = time.GetUtcNow().AddMinutes(lockMinutes);
            reached = await session.ScalarAsync<bool>("""
                update core.user_mfa
                set failed_count = case when $2 and failed_count + 1 >= $3 then 0 else failed_count + 1 end,
                    locked_until = case when $2 and failed_count + 1 >= $3 then $4 else locked_until end
                where user_id = $1
                returning $2 and failed_count = 0 and locked_until = $4
                """, ct, userId, lockout, threshold, until);
            if (reached)
            {
                await LockedAsync(userId, login, until, "second_factor");
            }
        }

        if (reached && caller.PreAuthTicketId is { } ticket)
        {
            await session.ExecuteAsync("update core.pre_auth_tickets set consumed_at = $2 where id = $1", ct, ticket, time.GetUtcNow());
        }

        session.Publish("core.user.sign_in_failed.v1", new { userId, login, ip = caller.RemoteAddress.ToString(), reason = "second_factor" }, "user", userId.ToString());
        session.Append(new AuditEntry("core.user.sign_in_failed", $"Sign-in failed for {login}", "failure", "user", userId.ToString(), login,
            new JsonObject { ["reason"] = "second_factor" }, new AuditActor("user", userId, login)));
        await session.CommitAsync(ct);
        return answer;
    }

    /// <summary>POST /auth/sign-in/password</summary>
    public async Task<IResult> ReplaceTemporaryPasswordAsync(NewPasswordRequest body, CancellationToken ct)
    {
        if (!await TicketHasPurposeAsync("change_password", ct))
        {
            return AuthProblems.PreAuthExpired();
        }

        var userId = caller.UserId!.Value;
        var (login, currentHash) = await LoginAndHashAsync(userId, ct);
        var message = PasswordPolicy.Check(body.NewPassword ?? "", await settings.GetAsync<int>(CoreSettings.PasswordMinLength, ct), login,
            p => passwords.Verify(currentHash, p) != PasswordCheck.Invalid);
        if (message is not null)
        {
            return Validation("newPassword", message);
        }

        await session.BeginAsync(ct);
        await session.ExecuteAsync("""
            update core.user_credentials set password_hash = $2, password_changed_at = $3, must_change_password = false, temporary_expires_at = null,
                updated_at = $3 where user_id = $1
            """, ct, userId, passwords.Hash(body.NewPassword!), time.GetUtcNow());
        var hasMfa = await session.ScalarAsync<bool>("select exists (select 1 from core.user_mfa where user_id = $1)", ct, userId);
        var next = hasMfa ? "second_factor" : "enrol_mfa";
        await session.ExecuteAsync("update core.pre_auth_tickets set purpose = $2 where id = $1", ct, caller.PreAuthTicketId, next);
        session.Append(new AuditEntry("core.user.password_changed", $"{login} changed their password", TargetKind: "user", TargetId: userId.ToString(),
            TargetName: login, Actor: new AuditActor("user", userId, caller.DisplayName)));
        await session.CommitAsync(ct);
        return Results.Ok(new SignInNextResponse(next));
    }

    private async Task<(string Login, string Hash)> LoginAndHashAsync(Guid userId, CancellationToken ct)
    {
        await using var command = await session.CommandAsync(
            "select u.login, c.password_hash from core.users u join core.user_credentials c on c.user_id = u.id where u.id = $1", ct, userId);
        await using var reader = await command.ExecuteReaderAsync(ct);
        await reader.ReadAsync(ct);
        return (reader.GetString(0), reader.GetString(1));
    }

    /// <summary>POST /auth/mfa/enrol: the secret is held on the ticket until confirmed; a repeat returns the same secret.</summary>
    public async Task<IResult> StartEnrolmentAsync(CancellationToken ct)
    {
        if (!await TicketHasPurposeAsync("enrol_mfa", ct))
        {
            return AuthProblems.PreAuthExpired();
        }

        var userId = caller.UserId!.Value;
        var login = await session.ScalarAsync<string>("select login from core.users where id = $1", ct, userId) ?? "";
        var pendingRef = await session.ScalarAsync<Guid?>("select pending_totp_secret_ref from core.pre_auth_tickets where id = $1", ct, caller.PreAuthTicketId);
        var secret = pendingRef is { } r ? await vault.RevealAsync(r, ct) : null;
        if (secret is null)
        {
            secret = SecondFactor.NewSecret();
            var reference = await vault.StorePendingAsync("totp_secret", secret, TimeSpan.FromMinutes(30), ct);
            await session.ExecuteAsync("update core.pre_auth_tickets set pending_totp_secret_ref = $2 where id = $1", ct, caller.PreAuthTicketId, reference);
        }

        session.Append(new AuditEntry("core.user.mfa_enrolment_started", $"{login} started second-factor enrolment", TargetKind: "user",
            TargetId: userId.ToString(), TargetName: login, Actor: new AuditActor("user", userId, caller.DisplayName)));
        await session.CommitAsync(ct);

        return Results.Ok(new EnrolmentResponse(Base32Encoding.ToString(secret), SecondFactor.OtpAuthUri(login, secret)));
    }

    /// <summary>POST /auth/mfa/enrol/confirm</summary>
    public async Task<IResult> ConfirmEnrolmentAsync(HttpContext http, CodeRequest body, CancellationToken ct)
    {
        if (!await TicketHasPurposeAsync("enrol_mfa", ct))
        {
            return AuthProblems.PreAuthExpired();
        }

        var userId = caller.UserId!.Value;
        var pendingRef = await session.ScalarAsync<Guid?>("select pending_totp_secret_ref from core.pre_auth_tickets where id = $1", ct, caller.PreAuthTicketId);
        var secret = pendingRef is { } r ? await vault.RevealAsync(r, ct) : null;
        if (secret is null)
        {
            return Validation("code", "Start enrolment again: the setup key has expired.");
        }

        var step = secondFactor.Verify(secret, body.Code);
        if (step is null)
        {
            return InvalidCode();
        }

        await vault.PromoteAsync(pendingRef!.Value, ct);
        var codes = SecondFactor.NewRecoveryCodes();
        var hashes = new List<string>();
        foreach (var code in codes)
        {
            hashes.Add(await secondFactor.HashRecoveryCodeAsync(tenant, code, ct));
        }

        var now = time.GetUtcNow();
        await session.BeginAsync(ct);
        await session.ExecuteAsync("""
            insert into core.user_mfa (user_id, totp_secret_ref, enrolled_at, recovery_codes_hash, last_totp_step, created_at, updated_at)
            values ($1, $2, $3, $4, $5, $3, $3)
            on conflict (user_id) do update set totp_secret_ref = excluded.totp_secret_ref, enrolled_at = excluded.enrolled_at,
                recovery_codes_hash = excluded.recovery_codes_hash, last_totp_step = excluded.last_totp_step, failed_count = 0, locked_until = null, updated_at = excluded.updated_at
            """, ct, userId, pendingRef.Value, now, hashes.ToArray(), step.Value);
        var login = await session.ScalarAsync<string>("select login from core.users where id = $1", ct, userId) ?? "";
        session.Append(new AuditEntry("core.user.mfa_enrolled", $"{login} enrolled a second factor", TargetKind: "user", TargetId: userId.ToString(),
            TargetName: login, Actor: new AuditActor("user", userId, caller.DisplayName)));
        return await CompleteSignInAsync(http, userId, "totp", ct) ? Results.Ok(new RecoveryCodesResponse(codes)) : AuthProblems.PreAuthExpired();
    }

    /// <summary>
    /// Consumes the ticket, creates the session and its cookie, and records the sign-in (in the session's open transaction, if any). False,
    /// with everything rolled back, when another request has already spent the ticket (M1-R4).
    /// </summary>
    private async Task<bool> CompleteSignInAsync(HttpContext http, Guid userId, string method, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var hours = await settings.GetAsync<int>(CoreSettings.SessionAbsoluteHours, ct);
        var token = RandomText.Token();
        var ip = caller.RemoteAddress.ToString();
        if (await session.ExecuteAsync("update core.pre_auth_tickets set consumed_at = $2 where id = $1 and consumed_at is null", ct, caller.PreAuthTicketId, now) == 0)
        {
            await session.RollbackAsync(ct);
            return false;
        }

        await session.ExecuteAsync("delete from core.address_throttle where user_id = $1 and address = $2", ct, userId, ip);
        await session.ExecuteAsync("""
            insert into core.sessions (id, user_id, token_hash, second_factor_verified_at, ip, user_agent, created_at, last_seen_at, expires_at)
            values ($1, $2, $3, $4, $5, $6, $4, $4, $7)
            """, ct, Guid.CreateVersion7(), userId, SecondFactor.TokenHash(token), now, ip, http.Request.Headers.UserAgent.ToString(), now.AddHours(hours));
        var (login, displayName, kind) = await UserNamesAsync(userId, ct);
        await session.ExecuteAsync("update core.users set last_sign_in_at = $2 where id = $1", ct, userId, now);
        session.Publish("core.user.signed_in.v1", new { userId, kind, ip, method }, "user", userId.ToString());
        session.Append(new AuditEntry("core.user.signed_in", $"{displayName} signed in", TargetKind: "user", TargetId: userId.ToString(), TargetName: login,
            Details: new JsonObject { ["method"] = method }, Actor: new AuditActor("user", userId, displayName)));
        await session.CommitAsync(ct);
        AuthCookies.SetSession(http.Response, token);
        AuthCookies.ClearPreAuth(http.Response);
        return true;
    }

    private async Task<(string Login, string DisplayName, string Kind)> UserNamesAsync(Guid userId, CancellationToken ct)
    {
        await using var command = await session.CommandAsync("select login, display_name, kind from core.users where id = $1", ct, userId);
        await using var reader = await command.ExecuteReaderAsync(ct);
        await reader.ReadAsync(ct);
        return (reader.GetString(0), reader.GetString(1), reader.GetString(2));
    }

    // ---- Signed-in account endpoints ------------------------------------------------------------------------------------------------

    /// <summary>POST /auth/second-factor: the step-up before a sign-off. A recovery code is not accepted.</summary>
    public async Task<IResult> ReverifyAsync(CodeRequest body, CancellationToken ct)
    {
        var userId = caller.UserId!.Value;
        var mfa = await ReadMfaAsync(userId, ct);
        var secret = mfa is null ? null : await vault.RevealAsync(mfa.SecretRef, ct);
        var step = secret is null ? null : secondFactor.Verify(secret, body.Code);
        if (mfa is null || step is null || (mfa.LastStep is { } last && step <= last) || mfa.LockedUntil > time.GetUtcNow())
        {
            return mfa is null ? InvalidCode() : await SecondFactorFailedAsync(userId, mfa, InvalidCode(), ct);
        }

        await session.BeginAsync(ct);
        await session.ExecuteAsync("update core.user_mfa set last_totp_step = $2, failed_count = 0 where user_id = $1", ct, userId, step.Value);
        await session.ExecuteAsync("update core.sessions set second_factor_verified_at = $2 where id = $1", ct, caller.SessionId, time.GetUtcNow());
        session.Append(new AuditEntry("core.user.second_factor_reverified", $"{caller.DisplayName} confirmed their second factor",
            TargetKind: "user", TargetId: userId.ToString(), TargetName: caller.DisplayName));
        await session.CommitAsync(ct);
        return Results.NoContent();
    }

    /// <summary>POST /auth/mfa/recovery-codes: new codes; the old ones stop working.</summary>
    public async Task<IResult> ReplaceRecoveryCodesAsync(CodeRequest body, CancellationToken ct)
    {
        var userId = caller.UserId!.Value;
        var mfa = await ReadMfaAsync(userId, ct);
        var secret = mfa is null ? null : await vault.RevealAsync(mfa.SecretRef, ct);
        var step = secret is null ? null : secondFactor.Verify(secret, body.Code);
        if (mfa is null || step is null || (mfa.LastStep is { } last && step <= last))
        {
            return mfa is null ? InvalidCode() : await SecondFactorFailedAsync(userId, mfa, InvalidCode(), ct);
        }

        var codes = SecondFactor.NewRecoveryCodes();
        var hashes = new List<string>();
        foreach (var code in codes)
        {
            hashes.Add(await secondFactor.HashRecoveryCodeAsync(tenant, code, ct));
        }

        await session.BeginAsync(ct);
        await session.ExecuteAsync("update core.user_mfa set recovery_codes_hash = $2, last_totp_step = $3, failed_count = 0 where user_id = $1",
            ct, userId, hashes.ToArray(), step.Value);
        session.Append(new AuditEntry("core.user.recovery_codes_replaced", $"{caller.DisplayName} replaced their recovery codes",
            TargetKind: "user", TargetId: userId.ToString(), TargetName: caller.DisplayName));
        await session.CommitAsync(ct);
        return Results.Ok(new RecoveryCodesResponse(codes));
    }

    /// <summary>POST /auth/password: local users; revokes the user's other sessions.</summary>
    public async Task<IResult> ChangePasswordAsync(ChangePasswordRequest body, CancellationToken ct)
    {
        var userId = caller.UserId!.Value;
        var kind = await session.ScalarAsync<string>("select kind from core.users where id = $1", ct, userId);
        if (kind != "local")
        {
            return AuthProblems.Forbidden("forbidden.not_local_user", "Only a local account's password can be changed here.");
        }

        var (login, hash) = await LoginAndHashAsync(userId, ct);
        if (passwords.Verify(hash, body.CurrentPassword ?? "") == PasswordCheck.Invalid)
        {
            return Validation("currentPassword", "The current password is incorrect.");
        }

        var message = PasswordPolicy.Check(body.NewPassword ?? "", await settings.GetAsync<int>(CoreSettings.PasswordMinLength, ct), login,
            p => passwords.Verify(hash, p) != PasswordCheck.Invalid);
        if (message is not null)
        {
            return Validation("newPassword", message);
        }

        var now = time.GetUtcNow();
        await session.BeginAsync(ct);
        await session.ExecuteAsync("update core.user_credentials set password_hash = $2, password_changed_at = $3, updated_at = $3 where user_id = $1",
            ct, userId, passwords.Hash(body.NewPassword!), now);
        await session.ExecuteAsync("update core.sessions set revoked_at = $3 where user_id = $1 and id <> $2 and revoked_at is null", ct, userId, caller.SessionId, now);
        session.Append(new AuditEntry("core.user.password_changed", $"{caller.DisplayName} changed their password", TargetKind: "user",
            TargetId: userId.ToString(), TargetName: login));
        await session.CommitAsync(ct);
        return Results.NoContent();
    }

    /// <summary>POST /auth/sign-out</summary>
    public async Task<IResult> SignOutAsync(HttpContext http, CancellationToken ct)
    {
        await session.BeginAsync(ct);
        if (caller.SessionId is { } sessionId)
        {
            await session.ExecuteAsync("update core.sessions set revoked_at = $2 where id = $1", ct, sessionId, time.GetUtcNow());
        }

        session.Append(new AuditEntry("core.user.signed_out", $"{caller.DisplayName} signed out", TargetKind: "user", TargetId: caller.UserId?.ToString(),
            TargetName: caller.DisplayName));
        await session.CommitAsync(ct);
        AuthCookies.ClearSession(http.Response);
        return Results.NoContent();
    }
}

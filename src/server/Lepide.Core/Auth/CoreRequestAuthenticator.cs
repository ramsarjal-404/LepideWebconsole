using System.Net;
using System.Text.RegularExpressions;
using Lepide.Contracts.Platform;
using Lepide.Core.Settings;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Security;
using Lepide.Infrastructure.Tenancy;
using Microsoft.AspNetCore.Http;

namespace Lepide.Core.Auth;

/// <summary>
/// Authenticates every tenant-bound API request (core.md §9.2, §9.3): the IP allow list first, then an API key, a session cookie or a
/// pre-auth cookie, each looked up in this tenant's database only, so another tenant's cookie or key is simply unknown here.
/// </summary>
public sealed partial class CoreRequestAuthenticator(
    TenantContext tenant,
    TenantSession session,
    ISettings settings,
    AccessEvaluator access,
    SecondFactor secondFactor,
    TimeProvider time) : IRequestAuthenticator
{
    public const string SignInPath = "/api/v1/auth/sign-in";

    public ValueTask<string> CsrfTokenAsync(string sessionToken, CancellationToken ct) => secondFactor.CsrfTokenAsync(tenant, sessionToken, ct);

    public async Task<IResult?> AuthenticateAsync(HttpContext context, Caller caller, CancellationToken ct)
    {
        // §9.3: the allow list covers every /api/v1 request; sign-in checks it itself, so its refusal can be audited with the login.
        if (!string.Equals(context.Request.Path.Value?.TrimEnd('/'), SignInPath, StringComparison.OrdinalIgnoreCase)
            && !await IpAllowedAsync(caller.RemoteAddress, ct))
        {
            return AuthProblems.IpNotAllowed();
        }

        var authorization = context.Request.Headers.Authorization.ToString();
        if (authorization.StartsWith("Bearer ", StringComparison.Ordinal))
        {
            return await AuthenticateApiKeyAsync(authorization["Bearer ".Length..].Trim(), caller, ct);
        }

        var background = context.Request.Headers[AuthCookies.BackgroundHeader] == "1";
        if (context.Request.Cookies.TryGetValue(AuthCookies.Session, out var sessionToken) && !string.IsNullOrEmpty(sessionToken))
        {
            await AuthenticateSessionAsync(sessionToken, background, caller, ct);
            if (caller.Kind == CallerKind.User)
            {
                return null;
            }
        }

        if (context.Request.Cookies.TryGetValue(AuthCookies.PreAuth, out var preAuthToken) && !string.IsNullOrEmpty(preAuthToken))
        {
            await AuthenticatePreAuthAsync(preAuthToken, caller, ct);
        }

        return null;
    }

    public async Task<bool> IpAllowedAsync(IPAddress address, CancellationToken ct)
    {
        if (IPAddress.IsLoopback(address))
        {
            return true;
        }

        var list = await settings.GetAsync<IpAllowListValue>(CoreSettings.IpAllowList, ct);
        if (list is null || !list.Enabled)
        {
            return true;
        }

        return list.Ranges.Any(r => IpRange.TryParse(r, out var range) && range.Contains(address));
    }

    private async Task AuthenticateSessionAsync(string token, bool background, Caller caller, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        Guid sessionId, userId;
        DateTimeOffset expiresAt, lastSeenAt, secondFactorAt;
        Guid[] groups;
        string displayName;
        await using (var command = await session.CommandAsync("""
            select s.id, s.user_id, s.expires_at, s.last_seen_at, s.second_factor_verified_at, s.directory_group_ids, u.display_name
            from core.sessions s join core.users u on u.id = s.user_id
            where s.token_hash = $1 and s.revoked_at is null and u.status = 'active' and u.removed_at is null
            """, ct, SecondFactor.TokenHash(token)))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            if (!await reader.ReadAsync(ct))
            {
                caller.MarkSessionExpired();
                return;
            }

            (sessionId, userId, expiresAt, lastSeenAt, secondFactorAt, groups, displayName) = (reader.GetGuid(0), reader.GetGuid(1),
                reader.GetFieldValue<DateTimeOffset>(2), reader.GetFieldValue<DateTimeOffset>(3), reader.GetFieldValue<DateTimeOffset>(4),
                reader.GetFieldValue<Guid[]>(5), reader.GetString(6));
        }

        var idleMinutes = await settings.GetAsync<int>(CoreSettings.SessionIdleMinutes, ct);
        if (now >= expiresAt || now - lastSeenAt > TimeSpan.FromMinutes(idleMinutes))
        {
            caller.MarkSessionExpired();
            return;
        }

        var permissions = await access.ForSessionAsync(session, sessionId, userId, groups, ct);
        if (permissions.Count == 0)
        {
            // No role at all any more: every session of the user ends (§9.6).
            await session.ExecuteAsync("update core.sessions set revoked_at = $2 where user_id = $1 and revoked_at is null", ct, userId, now);
            access.Forget(tenant, sessionId);
            caller.MarkSessionExpired();
            return;
        }

        // last_seen_at moves at most once a minute, and never for the application's own background requests (§9.2).
        if (!background && now - lastSeenAt >= TimeSpan.FromMinutes(1))
        {
            await session.ExecuteAsync("update core.sessions set last_seen_at = $2 where id = $1", ct, sessionId, now);
        }

        caller.SetUser(userId, sessionId, displayName, token, secondFactorAt, permissions);
    }

    private async Task AuthenticatePreAuthAsync(string token, Caller caller, CancellationToken ct)
    {
        await using var command = await session.CommandAsync("""
            select t.id, t.user_id, t.purpose, u.display_name from core.pre_auth_tickets t join core.users u on u.id = t.user_id
            where t.token_hash = $1 and t.consumed_at is null and t.expires_at > $2 and u.status = 'active' and u.removed_at is null
            """, ct, SecondFactor.TokenHash(token), time.GetUtcNow());
        await using var reader = await command.ExecuteReaderAsync(ct);
        if (await reader.ReadAsync(ct))
        {
            caller.SetPreSignIn(reader.GetGuid(0), reader.GetGuid(1), reader.GetString(2), reader.GetString(3));
        }
    }

    private async Task<IResult?> AuthenticateApiKeyAsync(string key, Caller caller, CancellationToken ct)
    {
        var match = ApiKeyPattern().Match(key);
        // The short ID in the key must be this tenant's: otherwise 401 and no database is consulted (§9.2).
        if (!match.Success || match.Groups[1].Value != tenant.Tenant.ShortId)
        {
            return AuthProblems.Unauthenticated("auth.invalid_api_key", "The API key is not valid.");
        }

        var now = time.GetUtcNow();
        Guid id, roleId;
        string name;
        DateTimeOffset? lastUsed;
        await using (var command = await session.CommandAsync("""
            select k.id, k.role_id, k.name, k.last_used_at from core.api_keys k join core.roles r on r.id = k.role_id
            where k.key_hash = $1 and k.revoked_at is null and (k.expires_at is null or k.expires_at > $2)
            """, ct, SecondFactor.TokenHash(match.Groups[2].Value), now))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            if (!await reader.ReadAsync(ct))
            {
                return AuthProblems.Unauthenticated("auth.invalid_api_key", "The API key is not valid.");
            }

            (id, roleId, name, lastUsed) = (reader.GetGuid(0), reader.GetGuid(1), reader.GetString(2),
                reader.IsDBNull(3) ? null : reader.GetFieldValue<DateTimeOffset>(3));
        }

        if (lastUsed is null || now - lastUsed >= TimeSpan.FromMinutes(1))
        {
            await session.ExecuteAsync("update core.api_keys set last_used_at = $2 where id = $1", ct, id, now);
        }

        caller.SetApiKey(id, name, await AccessEvaluator.ForApiKeyRoleAsync(session, roleId, ct));
        return null;
    }

    [GeneratedRegex("^lpk_([0-9a-f]{12})_([0-9A-Za-z]{40})$")]
    private static partial Regex ApiKeyPattern();

    public sealed record IpAllowListValue(bool Enabled, string[] Ranges);
}

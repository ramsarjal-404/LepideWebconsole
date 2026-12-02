using System.Text.Json;
using Lepide.Contracts;
using Lepide.Contracts.Platform;
using Lepide.Core.Settings;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Hosting;
using Lepide.Infrastructure.Modules;
using Lepide.Infrastructure.Security;
using Lepide.Infrastructure.Tenancy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Npgsql;

namespace Lepide.Core.Auth;

/// <summary>Sign-in and session endpoints (core.md §4.1).</summary>
public static class AuthEndpoints
{
    public static void Map(IEndpointRouteBuilder api)
    {
        var auth = api.MapGroup("/auth").WithTags("Sign-in").AllowedWhenReadOnly();

        auth.MapPost("/sign-in", (HttpContext http, SignInRequest body, SignInFlow flow, CancellationToken ct) => flow.SignInAsync(http, body, ct))
            .AllowAnonymousAccess()
            // D-M1-05: success creates only a five-minute ticket; the sign-in is audited when it completes (core.user.signed_in) or fails.
            .NoAuditEntry("audited at completion as core.user.signed_in, or as core.user.sign_in_failed")
            .Produces<SignInNextResponse>();
        auth.MapPost("/sign-in/verify", (HttpContext http, CodeRequest body, SignInFlow flow, CancellationToken ct) => flow.VerifyAsync(http, body, ct))
            .RequirePreSignIn();
        auth.MapPost("/sign-in/password", (NewPasswordRequest body, SignInFlow flow, CancellationToken ct) => flow.ReplaceTemporaryPasswordAsync(body, ct))
            .RequirePreSignIn()
            .Produces<SignInNextResponse>();
        auth.MapPost("/mfa/enrol", (SignInFlow flow, CancellationToken ct) => flow.StartEnrolmentAsync(ct))
            .RequirePreSignIn()
            .Produces<EnrolmentResponse>();
        auth.MapPost("/mfa/enrol/confirm", (HttpContext http, CodeRequest body, SignInFlow flow, CancellationToken ct) => flow.ConfirmEnrolmentAsync(http, body, ct))
            .RequirePreSignIn()
            .Produces<RecoveryCodesResponse>();
        auth.MapPost("/second-factor", (CodeRequest body, SignInFlow flow, CancellationToken ct) => flow.ReverifyAsync(body, ct))
            .RequireAuthenticated().InteractiveOnly();
        auth.MapPost("/mfa/recovery-codes", (CodeRequest body, SignInFlow flow, CancellationToken ct) => flow.ReplaceRecoveryCodesAsync(body, ct))
            .RequireAuthenticated().InteractiveOnly()
            .Produces<RecoveryCodesResponse>();
        auth.MapPost("/password", (ChangePasswordRequest body, SignInFlow flow, CancellationToken ct) => flow.ChangePasswordAsync(body, ct))
            .RequireAuthenticated().InteractiveOnly();
        auth.MapPost("/sign-out", (HttpContext http, SignInFlow flow, CancellationToken ct) => flow.SignOutAsync(http, ct))
            .RequireAuthenticated().InteractiveOnly();

        api.MapGet("/session", GetSessionAsync).RequireAuthenticated().WithTags("Sign-in").Produces<SessionResponse>();
    }

    /// <summary>GET /session: everything the shell needs (core.md §9.9).</summary>
    private static async Task<IResult> GetSessionAsync(Caller caller, TenantContext tenant, TenantSession session, ISettings settings,
        ControlPlane controlPlane, IEnumerable<IModule> modules, SecondFactor secondFactor, Licensing.EntitlementsStore store, IEntitlements entitlements,
        TimeProvider time, CancellationToken ct)
    {
        var deployment = await DeploymentAsync(controlPlane, tenant, ct);
        var permissions = caller.Permissions.Keys
            .Where(k => deployment.PrimaryTenant || !(k.StartsWith("core.installation.", StringComparison.Ordinal) || k.StartsWith("core.backups.", StringComparison.Ordinal)))
            .Order(StringComparer.Ordinal)
            .ToList();
        var licence = await LicenceSummaryAsync(store, entitlements, tenant, modules, time, ct);

        SessionUser? user = null;
        var roles = new List<SessionRole>();
        if (caller.Kind == CallerKind.User)
        {
            await using (var command = await session.CommandAsync("""
                select u.id, u.display_name, u.login, u.email, u.kind, u.built_in, coalesce(cardinality(m.recovery_codes_hash), 0)
                from core.users u left join core.user_mfa m on m.user_id = u.id where u.id = $1
                """, ct, caller.UserId))
            await using (var reader = await command.ExecuteReaderAsync(ct))
            {
                await reader.ReadAsync(ct);
                user = new SessionUser(reader.GetGuid(0), reader.GetString(1), reader.GetString(2), reader.IsDBNull(3) ? null : reader.GetString(3),
                    reader.GetString(4), reader.GetBoolean(5), reader.GetInt32(6));
            }

            await using (var command = await session.CommandAsync("""
                select r.id, r.name, a.scope::text from core.role_assignments a join core.roles r on r.id = a.role_id
                where a.principal_kind = 'user' and a.principal_id = $1
                """, ct, caller.UserId))
            await using (var reader = await command.ExecuteReaderAsync(ct))
            {
                while (await reader.ReadAsync(ct))
                {
                    var scope = reader.IsDBNull(2) ? null : JsonSerializer.Deserialize<SessionScope>(reader.GetString(2), JsonSerializerOptions.Web);
                    roles.Add(new SessionRole(reader.GetGuid(0), reader.GetString(1), scope));
                }
            }
        }

        var organisationName = await settings.GetAsync<string?>(CoreSettings.OrganisationName, ct) ?? tenant.Tenant.Name;
        DateTimeOffset? expiresAt = caller.SessionId is { } sid
            ? await session.ScalarAsync<DateTimeOffset>("select expires_at from core.sessions where id = $1", ct, sid)
            : null;

        return Results.Ok(new SessionResponse(
            user,
            new SessionTenant(tenant.TenantId, tenant.Tenant.Name),
            roles,
            permissions,
            modules.Where(m => m.Name != ModuleNames.Core).Select(m => new SessionModule(m.Name, ModuleDisplayName(m.Name), licence.Modules.Contains(m.Name),
                licence.Modules.Contains(m.Name) && permissions.Any(p => p.StartsWith(m.Name + ".", StringComparison.Ordinal)))).ToList(),
            [],
            new SessionLicence(licence.Status, licence.ValidTo, licence.GraceEndsOn, licence.DaysRemaining, licence.ReadOnly, []),
            new SessionDeployment("self_hosted", deployment.PrimaryTenant, deployment.MultiTenant),
            new SessionSettings(organisationName, await settings.GetAsync<string>(CoreSettings.TimeZone, ct),
                await settings.GetAsync<int>(CoreSettings.DashboardsRefreshMinutes, ct), false, await settings.GetAsync<int>(CoreSettings.SessionIdleMinutes, ct)),
            new SessionTimes(expiresAt, caller.SecondFactorVerifiedAt),
            caller.SessionToken is { } token ? await secondFactor.CsrfTokenAsync(tenant, token, ct) : null,
            ProductVersion.Current));
    }

    public static string ModuleDisplayName(string key) => key switch
    {
        ModuleNames.Auditor => "Auditor",
        ModuleNames.Trust => "Trust",
        ModuleNames.Identify => "Identify",
        ModuleNames.Protect => "Protect",
        ModuleNames.Detect => "Detect",
        ModuleNames.Ai => "Lepide AI",
        _ => key,
    };

    public sealed record Deployment(bool PrimaryTenant, bool MultiTenant);

    public static async Task<Deployment> DeploymentAsync(ControlPlane controlPlane, TenantContext tenant, CancellationToken ct)
    {
        await using var connection = await controlPlane.OpenAsync(ct);
        await using var command = new NpgsqlCommand("""
            select (select value #>> '{}' from installation_settings where key = 'installation.primary_tenant_id'),
                   (select count(*) from tenants where status in ('active', 'suspended'))
            """, connection);
        await using var reader = await command.ExecuteReaderAsync(ct);
        await reader.ReadAsync(ct);
        var primary = !reader.IsDBNull(0) && Guid.TryParse(reader.GetString(0), out var id) && id == tenant.TenantId;
        return new Deployment(primary, reader.GetInt64(1) > 1);
    }

    public sealed record LicenceSummary(string Status, DateTimeOffset? ValidTo, DateTimeOffset? GraceEndsOn, int? DaysRemaining, IReadOnlySet<string> Modules,
        bool ReadOnly);

    /// <summary>The tenant's licence for the shell (core.md §9.5, §9.9); status "none" when there is none.</summary>
    public static async Task<LicenceSummary> LicenceSummaryAsync(Licensing.EntitlementsStore store, IEntitlements entitlements, TenantContext tenant,
        IEnumerable<IModule> modules, TimeProvider time, CancellationToken ct)
    {
        var stored = await store.GetAsync(tenant, ct);
        var status = Lepide.Infrastructure.Licensing.LicenceStatus.Of(stored?.Document, time.GetUtcNow());
        var licensed = new HashSet<string>(StringComparer.Ordinal);
        foreach (var module in modules.Where(m => m.Name != ModuleNames.Core))
        {
            if (await entitlements.IsLicensedAsync(module.Name, ct))
            {
                licensed.Add(module.Name);
            }
        }

        return new LicenceSummary(status.Status, stored?.Document.ValidTo, status.GraceEndsOn, status.DaysRemaining, licensed,
            await entitlements.GetStateAsync(ct) == "expired");
    }
}

/// <summary>The <c>/session</c> payload (core.md §9.9): everything the shell needs.</summary>
public sealed record SessionResponse(SessionUser? User, SessionTenant Tenant, IReadOnlyList<SessionRole> Roles, IReadOnlyList<string> Permissions,
    IReadOnlyList<SessionModule> Modules, IReadOnlyList<string> Features, SessionLicence Licence, SessionDeployment Deployment, SessionSettings Settings,
    SessionTimes Session, string? CsrfToken, string ProductVersion);

public sealed record SessionUser(Guid Id, string DisplayName, string Login, string? Email, string Kind, bool BuiltIn, int RecoveryCodesLeft);

public sealed record SessionTenant(Guid Id, string Name);

public sealed record SessionScope(IReadOnlyList<string>? Modules);

public sealed record SessionRole(Guid Id, string Name, SessionScope? Scope);

public sealed record SessionModule(string Key, string Name, bool Licensed, bool Accessible);

public sealed record SessionLicence(string Status, DateTimeOffset? ValidTo, DateTimeOffset? GraceEndsOn, int? DaysRemaining, bool ReadOnly,
    IReadOnlyList<string> OverMetrics);

public sealed record SessionDeployment(string Profile, bool PrimaryTenant, bool MultiTenant);

public sealed record SessionSettings(string OrganisationName, string TimeZone, int DashboardRefreshMinutes, bool AiEnabled, int IdleTimeoutMinutes);

public sealed record SessionTimes(DateTimeOffset? ExpiresAt, DateTimeOffset? SecondFactorVerifiedAt);

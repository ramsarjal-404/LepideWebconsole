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
        var auth = api.MapGroup("/auth").WithTags("Sign-in");

        auth.MapPost("/sign-in", (HttpContext http, SignInRequest body, SignInFlow flow, CancellationToken ct) => flow.SignInAsync(http, body, ct))
            .AllowAnonymousAccess()
            // D-M1-05: success creates only a five-minute ticket; the sign-in is audited when it completes (core.user.signed_in) or fails.
            .NoAuditEntry("audited at completion as core.user.signed_in, or as core.user.sign_in_failed");
        auth.MapPost("/sign-in/verify", (HttpContext http, CodeRequest body, SignInFlow flow, CancellationToken ct) => flow.VerifyAsync(http, body, ct))
            .RequirePreSignIn();
        auth.MapPost("/sign-in/password", (NewPasswordRequest body, SignInFlow flow, CancellationToken ct) => flow.ReplaceTemporaryPasswordAsync(body, ct))
            .RequirePreSignIn();
        auth.MapPost("/mfa/enrol", (SignInFlow flow, CancellationToken ct) => flow.StartEnrolmentAsync(ct))
            .RequirePreSignIn();
        auth.MapPost("/mfa/enrol/confirm", (HttpContext http, CodeRequest body, SignInFlow flow, CancellationToken ct) => flow.ConfirmEnrolmentAsync(http, body, ct))
            .RequirePreSignIn();
        auth.MapPost("/second-factor", (CodeRequest body, SignInFlow flow, CancellationToken ct) => flow.ReverifyAsync(body, ct))
            .RequireAuthenticated().InteractiveOnly();
        auth.MapPost("/mfa/recovery-codes", (CodeRequest body, SignInFlow flow, CancellationToken ct) => flow.ReplaceRecoveryCodesAsync(body, ct))
            .RequireAuthenticated().InteractiveOnly();
        auth.MapPost("/password", (ChangePasswordRequest body, SignInFlow flow, CancellationToken ct) => flow.ChangePasswordAsync(body, ct))
            .RequireAuthenticated().InteractiveOnly();
        auth.MapPost("/sign-out", (HttpContext http, SignInFlow flow, CancellationToken ct) => flow.SignOutAsync(http, ct))
            .RequireAuthenticated().InteractiveOnly();

        api.MapGet("/session", GetSessionAsync).RequireAuthenticated().WithTags("Sign-in");
    }

    /// <summary>GET /session: everything the shell needs (core.md §9.9).</summary>
    private static async Task<IResult> GetSessionAsync(Caller caller, TenantContext tenant, TenantSession session, ISettings settings,
        ControlPlane controlPlane, IEnumerable<IModule> modules, SecondFactor secondFactor, CancellationToken ct)
    {
        var deployment = await DeploymentAsync(controlPlane, tenant, ct);
        var permissions = caller.Permissions.Keys
            .Where(k => deployment.PrimaryTenant || !(k.StartsWith("core.installation.", StringComparison.Ordinal) || k.StartsWith("core.backups.", StringComparison.Ordinal)))
            .Order(StringComparer.Ordinal)
            .ToList();
        var licence = await LicenceSummaryAsync(controlPlane, tenant, ct);

        object? user = null;
        var roles = new List<object>();
        if (caller.Kind == CallerKind.User)
        {
            await using (var command = await session.CommandAsync("""
                select u.id, u.display_name, u.login, u.email, u.kind, u.built_in, coalesce(cardinality(m.recovery_codes_hash), 0)
                from core.users u left join core.user_mfa m on m.user_id = u.id where u.id = $1
                """, ct, caller.UserId))
            await using (var reader = await command.ExecuteReaderAsync(ct))
            {
                await reader.ReadAsync(ct);
                user = new
                {
                    id = reader.GetGuid(0),
                    displayName = reader.GetString(1),
                    login = reader.GetString(2),
                    email = reader.IsDBNull(3) ? null : reader.GetString(3),
                    kind = reader.GetString(4),
                    builtIn = reader.GetBoolean(5),
                    recoveryCodesLeft = reader.GetInt32(6),
                };
            }

            await using (var command = await session.CommandAsync("""
                select r.id, r.name, a.scope::text from core.role_assignments a join core.roles r on r.id = a.role_id
                where a.principal_kind = 'user' and a.principal_id = $1
                """, ct, caller.UserId))
            await using (var reader = await command.ExecuteReaderAsync(ct))
            {
                while (await reader.ReadAsync(ct))
                {
                    roles.Add(new { id = reader.GetGuid(0), name = reader.GetString(1), scope = reader.IsDBNull(2) ? (JsonElement?)null : JsonDocument.Parse(reader.GetString(2)).RootElement.Clone() });
                }
            }
        }

        var organisationName = await settings.GetAsync<string?>(CoreSettings.OrganisationName, ct) ?? tenant.Tenant.Name;
        DateTimeOffset? expiresAt = caller.SessionId is { } sid
            ? await session.ScalarAsync<DateTimeOffset>("select expires_at from core.sessions where id = $1", ct, sid)
            : null;

        return Results.Ok(new
        {
            user,
            tenant = new { id = tenant.TenantId, name = tenant.Tenant.Name },
            roles,
            permissions,
            modules = modules.Where(m => m.Name != ModuleNames.Core).Select(m => new
            {
                key = m.Name,
                name = ModuleDisplayName(m.Name),
                licensed = licence.Modules.Contains(m.Name),
                accessible = licence.Modules.Contains(m.Name) && permissions.Any(p => p.StartsWith(m.Name + ".", StringComparison.Ordinal)),
            }),
            features = Array.Empty<string>(),
            licence = new { status = licence.Status, validTo = licence.ValidTo, graceEndsOn = (DateTimeOffset?)null, daysRemaining = licence.DaysRemaining, readOnly = false, overMetrics = Array.Empty<string>() },
            deployment = new { profile = "self_hosted", primaryTenant = deployment.PrimaryTenant, multiTenant = deployment.MultiTenant },
            settings = new
            {
                organisationName,
                timeZone = await settings.GetAsync<string>(CoreSettings.TimeZone, ct),
                dashboardRefreshMinutes = await settings.GetAsync<int>(CoreSettings.DashboardsRefreshMinutes, ct),
                aiEnabled = false,
                idleTimeoutMinutes = await settings.GetAsync<int>(CoreSettings.SessionIdleMinutes, ct),
            },
            session = new { expiresAt, secondFactorVerifiedAt = caller.SecondFactorVerifiedAt },
            csrfToken = caller.SessionToken is { } token ? await secondFactor.CsrfTokenAsync(tenant, token, ct) : null,
            productVersion = ProductVersion.Current,
        });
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

    public sealed record LicenceSummary(string Status, DateTimeOffset? ValidTo, int? DaysRemaining, IReadOnlySet<string> Modules);

    /// <summary>The tenant's licence as stored in the control plane; status "none" when there is none (core.md §9.5).</summary>
    public static async Task<LicenceSummary> LicenceSummaryAsync(ControlPlane controlPlane, TenantContext tenant, CancellationToken ct)
    {
        await using var connection = await controlPlane.OpenAsync(ct);
        await using var command = new NpgsqlCommand("select document::text, valid_to, status from licences where tenant_id = $1", connection);
        command.Parameters.AddWithValue(tenant.TenantId);
        await using var reader = await command.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            return new LicenceSummary("none", null, null, new HashSet<string>());
        }

        using var document = JsonDocument.Parse(reader.GetString(0));
        var modules = document.RootElement.TryGetProperty("modules", out var m)
            ? m.EnumerateArray().Select(e => e.GetString()!).ToHashSet(StringComparer.Ordinal)
            : [];
        var validTo = reader.GetFieldValue<DateTimeOffset>(1);
        return new LicenceSummary(reader.GetString(2), validTo, (int)Math.Ceiling((validTo - DateTimeOffset.UtcNow).TotalDays), modules);
    }
}

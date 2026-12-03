using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Core.Access;
using Lepide.Core.Auth;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Hosting;
using Lepide.Infrastructure.Modules;
using Lepide.Infrastructure.Security;
using Lepide.Infrastructure.Settings;
using Lepide.Infrastructure.Tenancy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Npgsql;
using static Lepide.Core.Access.AccessData;

namespace Lepide.Core.Settings;

public sealed record PutSettingRequest(JsonNode? Value, int? Version);

public sealed record PatchSettingsItem(string? Key, JsonNode? Value, int? Version);

public sealed record PatchSettingsRequest(PatchSettingsItem[]? Items);

public sealed record UrlCheckRequest(string? Url);

/// <summary>One tenant setting as the API shows it (core.md §4.3): version 0 when never set.</summary>
public sealed record SettingItem(string Key, JsonNode? Value, JsonNode? Default, int Version, Guid? UpdatedBy, DateTimeOffset? UpdatedAt);

public sealed record SettingsList(IReadOnlyList<SettingItem> Items, string? NextCursor, int? Total);

public sealed record UrlCheckResponse(bool Reachable, bool CertificateTrusted, string Detail);

/// <summary>Tenant settings (core.md §4.3, §8.1), the Application URL (§9.8) and the IP allow list's lock-out rule (§9.3).</summary>
public static class SettingsEndpoints
{
    public static void Map(IEndpointRouteBuilder api)
    {
        var group = api.MapGroup("").WithTags("Settings");
        group.MapGet("/settings", ListAsync).RequirePermission(CorePermissions.SettingsView).Produces<SettingsList>();
        group.MapGet("/settings/{key}", GetAsync).RequirePermission(CorePermissions.SettingsView).Produces<SettingItem>();
        // Per item: each key's write permission, checked in the handler (§4.3).
        group.MapPut("/settings/{key}", PutAsync).RequirePermission(CorePermissions.SettingsManage, CorePermissions.SecurityManage).Produces<SettingItem>();
        group.MapPatch("/settings", PatchAsync).RequirePermission(CorePermissions.SettingsManage, CorePermissions.SecurityManage).Produces<SettingsList>();
        group.MapPost("/application-url/check", CheckUrlAsync).RequirePermission(CorePermissions.SettingsManage)
            .NoAuditEntry("changes nothing (core.md 9.11)").Produces<UrlCheckResponse>();
        group.MapGet("/retention/partitions", () => Results.Ok(new { items = Array.Empty<object>(), nextCursor = (string?)null, total = 0 }))
            .RequirePermission(CorePermissions.SettingsView);
    }

    private sealed record Stored(JsonNode? Value, int Version, Guid? UpdatedBy, DateTimeOffset? UpdatedAt);

    private static IEnumerable<SettingDefinition> Visible(SettingsRegistry registry) =>
        registry.All.Where(d => d.Profile != DeploymentProfile.SaaS).OrderBy(d => d.Key, StringComparer.Ordinal);

    private static JsonNode? DefaultOf(SettingDefinition definition, TenantContext tenant) =>
        definition.Key == CoreSettings.OrganisationName ? JsonValue.Create(tenant.Tenant.Name) : definition.Default();

    private static async Task<Dictionary<string, Stored>> StoredAsync(TenantSession session, CancellationToken ct, string[]? keys = null)
    {
        var result = new Dictionary<string, Stored>(StringComparer.Ordinal);
        await using var command = await session.CommandAsync(
            "select key, value::text, version, updated_by, updated_at from core.settings where $1::text[] is null or key = any($1)", ct, (object?)keys);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            result[reader.GetString(0)] = new Stored(JsonNode.Parse(reader.GetString(1)), reader.GetInt32(2), reader.IsDBNull(3) ? null : reader.GetGuid(3),
                reader.GetFieldValue<DateTimeOffset>(4));
        }

        return result;
    }

    private static SettingItem Item(SettingDefinition definition, Stored? stored, TenantContext tenant) => new(
        definition.Key,
        definition.Secret ? null : stored?.Value?.DeepClone() ?? DefaultOf(definition, tenant),
        definition.Secret ? null : DefaultOf(definition, tenant),
        stored?.Version ?? 0,
        stored?.UpdatedBy,
        stored?.UpdatedAt);

    private static async Task<IResult> ListAsync(HttpContext http, TenantSession session, SettingsRegistry registry, TenantContext tenant, CancellationToken ct)
    {
        var prefix = http.Request.Query["prefix"].ToString();
        var stored = await StoredAsync(session, ct);
        var items = Visible(registry).Where(d => d.Key.StartsWith(prefix, StringComparison.Ordinal))
            .Select(d => Item(d, stored.GetValueOrDefault(d.Key), tenant)).ToList();
        return Results.Ok(new SettingsList(items, null, items.Count));
    }

    private static IResult UnknownSetting(string key) => NotFound("not_found.setting", $"There is no setting {key}.");

    private static async Task<IResult> GetAsync(string key, TenantSession session, SettingsRegistry registry, TenantContext tenant, CancellationToken ct)
    {
        var definition = Visible(registry).FirstOrDefault(d => d.Key == key);
        if (definition is null)
        {
            return UnknownSetting(key);
        }

        var stored = await StoredAsync(session, ct, [key]);
        return Results.Ok(Item(definition, stored.GetValueOrDefault(key), tenant));
    }

    /// <summary>The key's write permission (§8.1). An API key is told when a person must do it (§5).</summary>
    private static IResult? CheckWritePermission(SettingDefinition definition, Caller caller, IEnumerable<IModule> modules)
    {
        if (caller.Has(definition.WritePermission))
        {
            return null;
        }

        var keyForbidden = modules.SelectMany(m => m.Permissions).Any(p => p.Key == definition.WritePermission && p.ApiKeyForbidden);
        return caller.Kind == CallerKind.ApiKey && keyForbidden ? AuthProblems.InteractiveOnly() : AuthProblems.MissingPermission();
    }

    /// <summary>The value's rules, then the rules that depend on the request: the allow list must include the caller (§9.3).</summary>
    private static string? Check(SettingDefinition definition, JsonNode? value, Caller caller)
    {
        if (definition.Validate(value) is { } message)
        {
            return message;
        }

        if (definition.Key == CoreSettings.IpAllowList && value!["enabled"]!.GetValue<bool>() && !IPAddress.IsLoopback(caller.RemoteAddress))
        {
            var inside = value["ranges"]!.AsArray().Any(r => IpRange.TryParse(r!.GetValue<string>(), out var range) && range.Contains(caller.RemoteAddress));
            if (!inside)
            {
                return $"Your current address {caller.RemoteAddress} is not in the list. Add it so you are not locked out.";
            }
        }

        return null;
    }

    /// <summary>The value as stored: the Application URL normalised (§9.8); everything else as sent.</summary>
    private static JsonNode? Normalised(SettingDefinition definition, JsonNode? value) =>
        definition.Key == CoreSettings.ApplicationUrl ? JsonValue.Create(ApplicationUrl.Normalise(value!.GetValue<string>())) : value?.DeepClone();

    /// <summary>The people answerable for a change (§3.2): the user; for an API key its creator and last rotator.</summary>
    private static async Task<Guid[]> AnswerableAsync(TenantSession session, Caller caller, CancellationToken ct)
    {
        if (caller.Kind == CallerKind.User)
        {
            return [caller.UserId!.Value];
        }

        await using var command = await session.CommandAsync("select created_by, last_rotated_by from core.api_keys where id = $1", ct, caller.ApiKeyId);
        await using var reader = await command.ExecuteReaderAsync(ct);
        await reader.ReadAsync(ct);
        return new[] { reader.GetGuid(0), reader.IsDBNull(1) ? Guid.Empty : reader.GetGuid(1) }.Where(g => g != Guid.Empty).Distinct().ToArray();
    }

    private static async Task WriteAsync(TenantSession session, Caller caller, SettingDefinition definition, Stored? before, JsonNode? value, Guid[] answerable,
        DateTimeOffset now, TenantContext tenant, CancellationToken ct)
    {
        var json = value?.ToJsonString() ?? "null";
        var updatedBy = caller.UserId ?? caller.ApiKeyId;
        if (before is null)
        {
            await session.ExecuteAsync("""
                insert into core.settings (key, value, updated_by, changed_by_user_ids, created_at, updated_at, version) values ($1, $2::jsonb, $3, $4, $5, $5, 1)
                """, ct, definition.Key, json, updatedBy, answerable, now);
        }
        else
        {
            await session.ExecuteAsync("""
                update core.settings set value = $2::jsonb, updated_by = $3, changed_by_user_ids = $4, updated_at = $5, version = version + 1 where key = $1
                """, ct, definition.Key, json, updatedBy, answerable, now);
        }

        var details = new JsonObject { ["key"] = definition.Key, ["securityChange"] = definition.SecurityChange };
        if (!definition.Secret)
        {
            details["before"] = before?.Value?.DeepClone() ?? DefaultOf(definition, tenant);
            details["after"] = value?.DeepClone();
        }

        session.Append(new AuditEntry("core.setting.updated", $"{caller.DisplayName} changed {definition.Label ?? definition.Key}", TargetKind: "setting",
            TargetId: definition.Key, TargetName: definition.Label ?? definition.Key, Details: details));
    }

    private static async Task<IResult> PutAsync(string key, PutSettingRequest body, TenantSession session, SettingsRegistry registry, TenantContext tenant,
        Caller caller, IEnumerable<IModule> modules, ControlPlane controlPlane, TenantRegistry tenants, TimeProvider time, CancellationToken ct)
    {
        var definition = Visible(registry).FirstOrDefault(d => d.Key == key);
        if (definition is null)
        {
            return UnknownSetting(key);
        }

        if (CheckWritePermission(definition, caller, modules) is { } refused)
        {
            return refused;
        }

        if (key == CoreSettings.ApplicationUrl && (await AuthEndpoints.DeploymentAsync(controlPlane, tenant, ct)).MultiTenant)
        {
            return AuthProblems.Forbidden("forbidden.operator_only", "Host names for this installation are assigned by a platform operator with Lepide.Admin.");
        }

        if (Check(definition, body.Value, caller) is { } message)
        {
            return Validation("value", message);
        }

        var stored = (await StoredAsync(session, ct, [key])).GetValueOrDefault(key);
        if (body.Version != (stored?.Version ?? 0))
        {
            return VersionConflict();
        }

        var value = Normalised(definition, body.Value);
        string? newHost = null;
        if (key == CoreSettings.ApplicationUrl)
        {
            // Step 1 (§9.8): add the new host as an alias in the control plane; additive and harmless on its own.
            newHost = new Uri(value!.GetValue<string>()).Host;
            if (await ApplicationUrlReconciler.AddAliasAsync(controlPlane, tenant.TenantId, newHost, ct) is false)
            {
                return Conflict("conflict.host_in_use", "This host name is already used by another tenant.");
            }
        }

        // Step 2: the setting and its audit entry, in one tenant transaction.
        var now = time.GetUtcNow();
        await session.BeginAsync(ct);
        await WriteAsync(session, caller, definition, stored, value, await AnswerableAsync(session, caller, ct), now, tenant, ct);
        await session.CommitAsync(ct);

        if (newHost is not null)
        {
            // Step 3: move the primary. If the server stops before this, the start-up reconciler finishes it.
            await ApplicationUrlReconciler.MakePrimaryAsync(controlPlane, tenant.TenantId, newHost, ct);
            tenants.Invalidate();
        }

        var after = (await StoredAsync(session, ct, [key])).GetValueOrDefault(key);
        return Results.Ok(Item(definition, after, tenant));
    }

    private static async Task<IResult> PatchAsync(PatchSettingsRequest body, TenantSession session, SettingsRegistry registry, TenantContext tenant, Caller caller,
        IEnumerable<IModule> modules, TimeProvider time, CancellationToken ct)
    {
        if (body.Items is not { Length: >= 1 and <= 100 } items || items.Any(i => string.IsNullOrEmpty(i.Key)))
        {
            return Validation("items", "Send 1 to 100 settings, each with its key.");
        }

        if (items.Select(i => i.Key).Distinct(StringComparer.Ordinal).Count() != items.Length)
        {
            return Validation("items", "Send each setting once.");
        }

        var definitions = new List<(PatchSettingsItem Item, SettingDefinition Definition)>();
        foreach (var item in items)
        {
            var definition = Visible(registry).FirstOrDefault(d => d.Key == item.Key);
            if (definition is null)
            {
                return UnknownSetting(item.Key!);
            }

            if (CheckWritePermission(definition, caller, modules) is { } refused)
            {
                return refused;
            }

            definitions.Add((item, definition));
        }

        var errors = new Dictionary<string, string[]>();
        foreach (var (item, definition) in definitions)
        {
            var message = definition.Key == CoreSettings.ApplicationUrl
                ? "The Application URL is changed on its own page."
                : Check(definition, item.Value, caller);
            if (message is not null)
            {
                errors[definition.Key] = [message];
            }
        }

        if (errors.Count > 0)
        {
            return Validation(errors);
        }

        var now = time.GetUtcNow();
        await session.BeginAsync(ct);
        var stored = await StoredAsync(session, ct, [.. definitions.Select(d => d.Definition.Key)]);
        if (definitions.Any(d => d.Item.Version != (stored.GetValueOrDefault(d.Definition.Key)?.Version ?? 0)))
        {
            await session.RollbackAsync(ct);
            return VersionConflict();
        }

        var answerable = await AnswerableAsync(session, caller, ct);
        foreach (var (item, definition) in definitions)
        {
            await WriteAsync(session, caller, definition, stored.GetValueOrDefault(definition.Key), Normalised(definition, item.Value), answerable, now, tenant, ct);
        }

        var after = await StoredAsync(session, ct, [.. definitions.Select(d => d.Definition.Key)]);
        await session.CommitAsync(ct);
        return Results.Ok(new SettingsList(definitions.Select(d => Item(d.Definition, after.GetValueOrDefault(d.Definition.Key), tenant)).ToList(), null, definitions.Count));
    }

    /// <summary>
    /// POST /application-url/check (§9.8): one HTTPS request to <c>{url}/api/v1/health</c> with a 5-second time-out, compared with this
    /// server's instance ID. The certificate is reported, not required. Link-local and cloud metadata addresses are never contacted (§9.15).
    /// </summary>
    private static async Task<IResult> CheckUrlAsync(UrlCheckRequest body, CancellationToken ct)
    {
        var url = ApplicationUrl.Normalise(body.Url);
        if (url is null)
        {
            return Validation("url", "Enter an address such as https://lepide.corp.example.com.");
        }

        var host = new Uri(url).Host;
        IPAddress[] addresses;
        try
        {
            addresses = IPAddress.TryParse(host.Trim('[', ']'), out var literal) ? [literal] : await Dns.GetHostAddressesAsync(host, ct);
        }
        catch (SocketException)
        {
            return Results.Ok(new UrlCheckResponse(false, false, $"The name {host} could not be found."));
        }

        if (addresses.Any(IsLinkLocal))
        {
            return Results.Ok(new UrlCheckResponse(false, false, "This address can't be checked from the server."));
        }

        var trusted = false;
        using var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (_, _, _, errors) =>
            {
                trusted = errors == System.Net.Security.SslPolicyErrors.None;
                return true;
            },
        };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
        try
        {
            using var response = await client.GetAsync(new Uri(url + "/api/v1/health"), ct);
            var health = await response.Content.ReadFromJsonAsync<JsonElement>(ct);
            var same = health.TryGetProperty("instanceId", out var id) && id.GetString() == PlatformServices.InstanceId.ToString();
            return Results.Ok(new UrlCheckResponse(same, trusted, same ? "The console answers at this address." : "Another server answers at this address."));
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or JsonException)
        {
            return Results.Ok(new UrlCheckResponse(false, trusted, "The server could not reach this address."));
        }
    }

    private static bool IsLinkLocal(IPAddress address) =>
        address.IsIPv6LinkLocal || (address.AddressFamily == AddressFamily.InterNetwork && address.GetAddressBytes() is [169, 254, ..]);
}

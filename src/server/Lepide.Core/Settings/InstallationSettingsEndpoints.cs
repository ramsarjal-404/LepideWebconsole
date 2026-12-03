using System.Globalization;
using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Core.Access;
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

namespace Lepide.Core.Settings;

/// <summary>An installation setting (core.md §8.2), stored in the control plane's <c>installation_settings</c>.</summary>
public sealed record InstallationSettingDefinition(string Key, Func<JsonNode?> Default, Func<JsonNode?, string?> Validate, string WritePermission,
    bool ReadOnly = false)
{
    public bool IsBackup => Key.StartsWith("installation.backup.", StringComparison.Ordinal);
}

/// <summary>One installation setting as the API shows it; same shape as a tenant setting plus whether it is read-only.</summary>
public sealed record InstallationSettingItem(string Key, JsonNode? Value, JsonNode? Default, int Version, string? UpdatedBy, DateTimeOffset? UpdatedAt, bool ReadOnly);

public sealed record InstallationSettingsList(IReadOnlyList<InstallationSettingItem> Items, string? NextCursor, int? Total);

/// <summary>Installation settings (core.md §4.4, §8.2): self-hosted, primary tenant only.</summary>
public static class InstallationSettingsEndpoints
{
    private static JsonNode? N(object? value) => value is null ? null : System.Text.Json.JsonSerializer.SerializeToNode(value);

    private static Func<JsonNode?, string?> WholeNumber(int min, int max, string message) => node =>
        node is JsonValue v && v.TryGetValue<int>(out var n) && n >= min && n <= max ? null : message;

    private static string? Boolean(JsonNode? node) => node is JsonValue v && v.TryGetValue<bool>(out _) ? null : "Choose on or off.";

    private static string? BackupDirectory(JsonNode? node) =>
        node is JsonValue v && v.TryGetValue<string>(out var path) && path.Length is > 0 and <= 248 && (Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal))
            ? null
            : "Enter a full local path or a network path of up to 248 characters.";

    private static string? Schedule(JsonNode? node)
    {
        if (node is not JsonObject o || o["mode"]?.GetValue<string>() is not ("off" or "daily" or "weekly") ||
            o["time"]?.GetValue<string>() is not { } time || !TimeOnly.TryParseExact(time, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out _) ||
            o["dayOfWeek"]?.GetValue<string>() is not ("monday" or "tuesday" or "wednesday" or "thursday" or "friday" or "saturday" or "sunday"))
        {
            return "Choose when backups run.";
        }

        return null;
    }

    public static IReadOnlyList<InstallationSettingDefinition> All { get; } =
    [
        new("installation.logging.directory", () => N(@"C:\ProgramData\Lepide\Logs"), _ => "The log directory is set when the product is installed.",
            CorePermissions.InstallationManage, ReadOnly: true),
        new("installation.logging.max_file_size_mb", () => N(15), WholeNumber(1, 1_024, "Enter a size from 1 to 1,024 MB."), CorePermissions.InstallationManage),
        new("installation.logging.retention_enabled", () => N(true), Boolean, CorePermissions.InstallationManage),
        new("installation.logging.retention_days", () => N(30), WholeNumber(1, 365, "Enter a number of days from 1 to 365."), CorePermissions.InstallationManage),
        new("installation.backup.directory", () => N(@"C:\ProgramData\Lepide\Backups"), BackupDirectory, CorePermissions.BackupsManage),
        new("installation.backup.schedule", () => N(new { mode = "off", time = "01:00", dayOfWeek = "sunday" }), Schedule, CorePermissions.BackupsManage),
        new("installation.backup.keep_count", () => N(7), WholeNumber(1, 365, "Enter a number from 1 to 365."), CorePermissions.BackupsManage),
        new("installation.backup.passphrase_set", () => N(false), _ => "This value is set by saving a backup passphrase.", CorePermissions.BackupsManage,
            ReadOnly: true),
    ];

    public static void Map(IEndpointRouteBuilder api)
    {
        var group = api.MapGroup("/installation/settings").WithTags("Installation");
        group.MapGet("", ListAsync).RequirePermission(CorePermissions.InstallationView, CorePermissions.BackupsView).Produces<InstallationSettingsList>();
        // Per item: core.installation.manage, or core.backups.manage for keys under installation.backup. (§4.4).
        group.MapPatch("", PatchAsync).RequirePermission(CorePermissions.InstallationManage, CorePermissions.BackupsManage).Produces<InstallationSettingsList>();
    }

    private sealed record Stored(JsonNode? Value, int Version, string? UpdatedBy, DateTimeOffset? UpdatedAt);

    private static IResult OutOfScope() =>
        AuthProblems.Forbidden("forbidden.installation_scope", "Installation settings belong to the primary organisation of a self-hosted installation.");

    private static async Task<Dictionary<string, Stored>> StoredAsync(NpgsqlConnection connection, NpgsqlTransaction? tx, CancellationToken ct)
    {
        var result = new Dictionary<string, Stored>(StringComparer.Ordinal);
        await using var command = new NpgsqlCommand(
            "select key, value::text, version, updated_by, updated_at from installation_settings where key like 'installation.%'", connection, tx);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            result[reader.GetString(0)] = new Stored(JsonNode.Parse(reader.GetString(1)), reader.GetInt32(2), reader.GetString(3), reader.GetFieldValue<DateTimeOffset>(4));
        }

        return result;
    }

    private static InstallationSettingItem Item(InstallationSettingDefinition d, Stored? s) =>
        new(d.Key, s?.Value?.DeepClone() ?? d.Default(), d.Default(), s?.Version ?? 0, s?.UpdatedBy, s?.UpdatedAt, d.ReadOnly);

    private static bool Visible(InstallationSettingDefinition d, Caller caller) => caller.Has(CorePermissions.InstallationView) || (d.IsBackup && caller.Has(CorePermissions.BackupsView));

    private static async Task<IResult> ListAsync(TenantContext tenant, ControlPlane controlPlane, Caller caller, CancellationToken ct)
    {
        if (!(await AuthEndpoints.DeploymentAsync(controlPlane, tenant, ct)).PrimaryTenant)
        {
            return OutOfScope();
        }

        await using var connection = await controlPlane.OpenAsync(ct);
        var stored = await StoredAsync(connection, null, ct);
        var items = All.Where(d => Visible(d, caller)).Select(d => Item(d, stored.GetValueOrDefault(d.Key))).ToList();
        return Results.Ok(new InstallationSettingsList(items, null, items.Count));
    }

    private static async Task<IResult> PatchAsync(PatchSettingsRequest body, TenantContext tenant, TenantSession session, ControlPlane controlPlane, Caller caller,
        TimeProvider time, CancellationToken ct)
    {
        var deployment = await AuthEndpoints.DeploymentAsync(controlPlane, tenant, ct);
        if (!deployment.PrimaryTenant)
        {
            return OutOfScope();
        }

        if (body.Items is not { Length: >= 1 and <= 50 } items || items.Any(i => string.IsNullOrEmpty(i.Key)) ||
            items.Select(i => i.Key).Distinct(StringComparer.Ordinal).Count() != items.Length)
        {
            return Validation("items", "Send 1 to 50 settings, each once, with its key.");
        }

        var changes = new List<(PatchSettingsItem Item, InstallationSettingDefinition Definition)>();
        foreach (var item in items)
        {
            if (All.FirstOrDefault(d => d.Key == item.Key) is not { } definition)
            {
                return NotFound("not_found.setting", $"There is no setting {item.Key}.");
            }

            if (!caller.Has(definition.WritePermission))
            {
                return AuthProblems.MissingPermission();
            }

            if (definition.IsBackup && deployment.MultiTenant)
            {
                return AuthProblems.Forbidden("forbidden.operator_only", "Backups of this installation are managed by a platform operator with Lepide.Admin.");
            }

            changes.Add((item, definition));
        }

        var errors = changes.Select(c => (c.Definition.Key, Message: c.Definition.ReadOnly ? c.Definition.Validate(null) : c.Definition.Validate(c.Item.Value)))
            .Where(e => e.Message is not null).ToDictionary(e => e.Key, e => new[] { e.Message! });
        if (errors.Count > 0)
        {
            return Validation(errors);
        }

        await using var control = await controlPlane.OpenAsync(ct);
        var stored = await StoredAsync(control, null, ct);
        if (changes.Any(c => c.Item.Version != (stored.GetValueOrDefault(c.Definition.Key)?.Version ?? 0)))
        {
            return VersionConflict();
        }

        // Tenant first (§9.11): the audit entries, carrying the new version, are committed before the control-plane rows change.
        var now = time.GetUtcNow();
        await session.BeginAsync(ct);
        foreach (var (item, definition) in changes)
        {
            var before = stored.GetValueOrDefault(definition.Key);
            session.Append(new AuditEntry("core.installation_setting.updated", $"{caller.DisplayName} changed {definition.Key}", TargetKind: "installation_setting",
                TargetId: definition.Key, TargetName: definition.Key,
                Details: new JsonObject
                {
                    ["key"] = definition.Key,
                    ["before"] = before?.Value?.DeepClone() ?? definition.Default(),
                    ["after"] = item.Value?.DeepClone(),
                    ["version"] = (before?.Version ?? 0) + 1,
                }));
        }

        await session.CommitAsync(ct);

        try
        {
            await using var tx = await control.BeginTransactionAsync(ct);
            foreach (var (item, definition) in changes)
            {
                await using var upsert = new NpgsqlCommand("""
                    insert into installation_settings (key, value, updated_by, updated_at, version) values ($1, $2::jsonb, $3, $4, 1)
                    on conflict (key) do update set value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at,
                        version = installation_settings.version + 1
                    """, control, tx);
                upsert.Parameters.AddWithValue(definition.Key);
                upsert.Parameters.AddWithValue(item.Value?.ToJsonString() ?? "null");
                upsert.Parameters.AddWithValue(caller.DisplayName);
                upsert.Parameters.AddWithValue(now);
                await upsert.ExecuteNonQueryAsync(ct);
            }

            await tx.CommitAsync(ct);
        }
        catch (NpgsqlException)
        {
            // An entry for a change that then failed is safer than a change with no entry (§9.11); record the failure as well.
            session.Append(new AuditEntry("core.installation_setting.update_failed", $"Changing {string.Join(", ", changes.Select(c => c.Definition.Key))} did not complete",
                "failure", "installation_setting", null, null, new JsonObject { ["keys"] = new JsonArray(changes.Select(c => (JsonNode)c.Definition.Key!).ToArray()) },
                AuditActor.Service()));
            await session.CommitAsync(ct);
            return ApiProblem.Create(StatusCodes.Status500InternalServerError, "server.installation_setting_failed", "Server error", "Something went wrong. Try again.");
        }

        var after = await StoredAsync(control, null, ct);
        return Results.Ok(new InstallationSettingsList(changes.Select(c => Item(c.Definition, after.GetValueOrDefault(c.Definition.Key))).ToList(), null, changes.Count));
    }
}

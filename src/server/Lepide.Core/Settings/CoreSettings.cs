using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Core.Access;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Modules;

namespace Lepide.Core.Settings;

/// <summary>Core's tenant settings keys (core.md §8.1), with their types, rules and defaults.</summary>
public static class CoreSettings
{
    public const string OrganisationName = "core.organisation.name";
    public const string TimeZone = "core.display.time_zone";
    public const string DashboardsRefreshMinutes = "core.dashboards.refresh_minutes";
    public const string AuditEventsMonths = "core.retention.audit_events_months";
    public const string AuditLogMonths = "core.retention.audit_log_months";
    public const string NotificationsSentDays = "core.retention.notifications_sent_days";
    public const string OperationalDays = "core.retention.operational_days";
    public const string ExportFilesDays = "core.retention.export_files_days";
    public const string ExpiredSessionsDays = "core.retention.expired_sessions_days";
    public const string SubscriptionZip = "core.reporting.subscription_zip";
    public const string SkipEmptySubscriptions = "core.reporting.skip_empty_subscriptions";
    public const string StorageWarnFreeGb = "core.storage.warn_free_gb";
    public const string ApplicationUrl = "core.application_url";
    public const string HeartbeatSeconds = "core.collection.heartbeat_seconds";
    public const string CollectorsSettings = "core.collectors.settings";
    public const string AdReconcileCron = "core.collection.active_directory.reconcile_cron";
    public const string LogonIncludeComputerAccounts = "core.collection.logon.include_computer_accounts";
    public const string MaxStagedBatches = "core.ingestion.max_staged_batches";
    public const string GraphEdgeHistoryMonths = "core.graph.edge_history_months";
    public const string GraphBroadGroupMemberThreshold = "core.graph.broad_group_member_threshold";
    public const string NotificationsRepeatHours = "core.notifications.repeat_hours";
    public const string NotificationsDigestTime = "core.notifications.digest_time";
    public const string IpAllowList = "core.security.ip_allow_list";
    public const string SessionIdleMinutes = "core.security.session_idle_minutes";
    public const string SessionAbsoluteHours = "core.security.session_absolute_hours";
    public const string LockoutThreshold = "core.security.lockout_threshold";
    public const string LockoutMinutes = "core.security.lockout_minutes";
    public const string PasswordMinLength = "core.security.password_min_length";
    public const string NewApproverWaitHours = "core.actions.new_approver_wait_hours";
    public const string SsoOidc = "core.sso.oidc";

    private static JsonNode? N(object? value) => value is null ? null : JsonSerializer.SerializeToNode(value);

    private static Func<JsonNode?, string?> WholeNumber(int min, int max, string? message = null) => node =>
        node is JsonValue v && v.TryGetValue<int>(out var n) && n >= min && n <= max
            ? null
            : message ?? string.Create(CultureInfo.InvariantCulture, $"Enter a whole number from {min:N0} to {max:N0}.");

    private static Func<JsonNode?, string?> OneOf(params int[] allowed) => node =>
        node is JsonValue v && v.TryGetValue<int>(out var n) && allowed.Contains(n)
            ? null
            : "Choose one of " + string.Join(", ", allowed) + ".";

    private static string? Boolean(JsonNode? node) =>
        node is JsonValue v && v.TryGetValue<bool>(out _) ? null : "Choose on or off.";

    private static string? Text(JsonNode? node, int min, int max) =>
        node is JsonValue v && v.TryGetValue<string>(out var s) && s.Trim().Length >= min && s.Trim().Length <= max
            ? null
            : string.Create(CultureInfo.InvariantCulture, $"Enter {min} to {max} characters.");

    private static string? IanaZone(JsonNode? node) =>
        node is JsonValue v && v.TryGetValue<string>(out var id) && TimeZoneInfo.TryFindSystemTimeZoneById(id, out var zone) && zone.HasIanaId
            ? null
            : "Choose a time zone from the list.";

    /// <summary><c>{ enabled: bool, ranges: string[] }</c>, up to 100 IPv4 or IPv6 addresses or CIDR ranges.</summary>
    /// <summary>
    /// <c>{ bufferLimitGb, autoUpdate }</c> (settings-add-data-source-file-server-general.md §2.2): a whole number of gigabytes from 1 to 500
    /// and a switch. The collector configuration sends them as <c>bufferLimitBytes</c> and <c>autoUpdate</c>.
    /// </summary>
    public static string? CollectorSettingsRule(JsonNode? node)
    {
        if (node is not JsonObject o || o.Count != 2 || o["bufferLimitGb"] is not JsonValue limit || o["autoUpdate"] is not JsonValue auto
            || !auto.TryGetValue<bool>(out _))
        {
            return "Enter the buffer limit and the automatic update choice.";
        }

        return limit.GetValueKind() == JsonValueKind.Number && limit.TryGetValue<int>(out var gb) && gb is >= 1 and <= 500 && limit.ToJsonString() == gb.ToString()
            ? null
            : "Enter a whole number from 1 to 500.";
    }

    public static string? IpAllowListRule(JsonNode? node)
    {
        if (node is not JsonObject o || o["enabled"] is not JsonValue e || !e.TryGetValue<bool>(out _) || o["ranges"] is not JsonArray ranges)
        {
            return "Enter whether the list is on and its addresses.";
        }

        if (ranges.Count > 100)
        {
            return "Enter up to 100 addresses or ranges.";
        }

        foreach (var r in ranges)
        {
            if (r is not JsonValue rv || !rv.TryGetValue<string>(out var text) || !IpRange.TryParse(text, out _))
            {
                return $"'{r}' is not an IPv4 or IPv6 address or CIDR range.";
            }
        }

        return null;
    }

    public static IReadOnlyList<SettingDefinition> All { get; } =
    [
        new(OrganisationName, () => null, n => Text(n, 1, 100), CorePermissions.SettingsManage, Label: "Organisation name"),
        new(TimeZone, () => N("Etc/UTC"), IanaZone, CorePermissions.SettingsManage, Label: "Time zone"),
        new(DashboardsRefreshMinutes, () => N(15), OneOf(0, 5, 15, 30, 60), CorePermissions.SettingsManage),
        new(AuditEventsMonths, () => N(12), OneOf(3, 6, 12, 24, 36, 60, 84), CorePermissions.SettingsManage),
        new(AuditLogMonths, () => N(24), OneOf(12, 24, 36, 60, 84), CorePermissions.SettingsManage),
        new(NotificationsSentDays, () => N(90), WholeNumber(30, 365), CorePermissions.SettingsManage),
        new(OperationalDays, () => N(30), WholeNumber(7, 90), CorePermissions.SettingsManage),
        new(ExportFilesDays, () => N(7), WholeNumber(1, 30), CorePermissions.SettingsManage),
        new(ExpiredSessionsDays, () => N(30), WholeNumber(1, 90), CorePermissions.SettingsManage),
        new(SubscriptionZip, () => N(false), Boolean, CorePermissions.SettingsManage),
        new(HeartbeatSeconds, () => N(60), WholeNumber(30, 300), CorePermissions.CollectorsManage),
        new(CollectorsSettings, () => N(new { bufferLimitGb = 10, autoUpdate = false }), CollectorSettingsRule, CorePermissions.CollectorsManage, Label: "Collector settings"),
        new(AdReconcileCron, () => N("0 3 * * 0"), n => Text(n, 9, 100), CorePermissions.DataSourcesManage),
        new(LogonIncludeComputerAccounts, () => N(false), Boolean, CorePermissions.DataSourcesManage),
        new(MaxStagedBatches, () => N(2_000), WholeNumber(100, 100_000), CorePermissions.DataSourcesManage),
        new(GraphEdgeHistoryMonths, () => N(12), WholeNumber(1, 84), CorePermissions.SettingsManage),
        new(GraphBroadGroupMemberThreshold, () => N(1_000), WholeNumber(100, 1_000_000), CorePermissions.SettingsManage),
        new(NotificationsRepeatHours, () => N(24), WholeNumber(1, 168), CorePermissions.NotificationsManage),
        new(NotificationsDigestTime, () => N("08:00"), n => Text(n, 5, 5), CorePermissions.NotificationsManage),
        new(SkipEmptySubscriptions, () => N(true), Boolean, CorePermissions.SettingsManage),
        new(StorageWarnFreeGb, () => N(20), n => n is null ? null : WholeNumber(1, 10_000)(n), CorePermissions.SettingsManage, DeploymentProfile.SelfHosted),
        new(ApplicationUrl, () => null, n => n is JsonValue v && v.TryGetValue<string>(out var s) && Lepide.Infrastructure.Api.ApplicationUrl.Normalise(s) is not null
            ? null : "Enter an address such as https://lepide.corp.example.com.", CorePermissions.SettingsManage),
        new(IpAllowList, () => N(new { enabled = false, ranges = Array.Empty<string>() }), IpAllowListRule, CorePermissions.SecurityManage, SecurityChange: true),
        new(SessionIdleMinutes, () => N(30), WholeNumber(5, 240), CorePermissions.SecurityManage, SecurityChange: true),
        new(SessionAbsoluteHours, () => N(8), WholeNumber(1, 24), CorePermissions.SecurityManage, SecurityChange: true),
        new(LockoutThreshold, () => N(5), WholeNumber(3, 20), CorePermissions.SecurityManage, SecurityChange: true),
        new(LockoutMinutes, () => N(15), WholeNumber(1, 1_440), CorePermissions.SecurityManage, SecurityChange: true),
        new(PasswordMinLength, () => N(12), WholeNumber(12, 128), CorePermissions.SecurityManage, SecurityChange: true),
        new(NewApproverWaitHours, () => N(24), WholeNumber(1, 168), CorePermissions.SecurityManage, SecurityChange: true),
    ];
}

/// <summary>An IPv4 or IPv6 address or CIDR range.</summary>
public readonly record struct IpRange(IPAddress Network, int PrefixLength)
{
    public static bool TryParse(string text, out IpRange range)
    {
        range = default;
        var parts = text.Trim().Split('/');
        if (parts.Length > 2 || !IPAddress.TryParse(parts[0], out var address))
        {
            return false;
        }

        var max = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
        var prefix = max;
        if (parts.Length == 2 && (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out prefix) || prefix < 0 || prefix > max))
        {
            return false;
        }

        range = new IpRange(address, prefix);
        return true;
    }

    public bool Contains(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (address.AddressFamily != Network.AddressFamily)
        {
            return false;
        }

        var a = address.GetAddressBytes();
        var n = Network.GetAddressBytes();
        var bits = PrefixLength;
        for (var i = 0; i < a.Length && bits > 0; i++, bits -= 8)
        {
            var mask = bits >= 8 ? 0xFF : (byte)(0xFF << (8 - bits));
            if ((a[i] & mask) != (n[i] & mask))
            {
                return false;
            }
        }

        return true;
    }
}

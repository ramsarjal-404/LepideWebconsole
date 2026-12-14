using Lepide.Contracts;
using Lepide.Infrastructure.Modules;
using static Lepide.Infrastructure.Modules.BuiltInRoles;

namespace Lepide.Core.Access;

/// <summary>Core's permissions and which built-in roles hold them (core.md §5).</summary>
public static class CorePermissions
{
    public const string HomeView = "core.home.view";
    public const string SettingsView = "core.settings.view";
    public const string SettingsManage = "core.settings.manage";
    public const string SecurityManage = "core.security.manage";
    public const string UsersView = "core.users.view";
    public const string UsersManage = "core.users.manage";
    public const string RolesView = "core.roles.view";
    public const string RolesManage = "core.roles.manage";
    public const string ApiKeysView = "core.api_keys.view";
    public const string ApiKeysManage = "core.api_keys.manage";
    public const string DirectorySearch = "core.directory.search";
    public const string AuditLogView = "core.audit_log.view";
    public const string AuditLogExport = "core.audit_log.export";
    public const string LicenceView = "core.licence.view";
    public const string LicenceManage = "core.licence.manage";
    public const string JobsView = "core.jobs.view";
    public const string JobsManage = "core.jobs.manage";
    public const string InstallationView = "core.installation.view";
    public const string InstallationManage = "core.installation.manage";
    public const string BackupsView = "core.backups.view";
    public const string BackupsCreate = "core.backups.create";
    public const string BackupsManage = "core.backups.manage";
    public const string BackupsRestore = "core.backups.restore";
    public const string CollectionManage = "core.collection.manage";
    public const string DataSourcesView = "core.data_sources.view";
    public const string DataSourcesManage = "core.data_sources.manage";
    public const string CollectorsView = "core.collectors.view";
    public const string CollectorsManage = "core.collectors.manage";
    public const string FileAuditingView = "core.file_auditing.view";
    public const string FileAuditingManage = "core.file_auditing.manage";
    public const string NotificationsView = "core.notifications.view";
    public const string NotificationsManage = "core.notifications.manage";
    public const string IdentitiesView = "core.identities.view";
    public const string ResourcesView = "core.resources.view";
    public const string GraphQuery = "core.graph.query";

    private static PermissionDefinition P(string key, string description, bool highImpact, string[] roles, bool apiKeyForbidden = false)
        => new(key, ModuleNames.Core, description, highImpact, roles, apiKeyForbidden);

    public static readonly IReadOnlyList<PermissionDefinition> All =
    [
        P(HomeView, "Open the console and Home; use global search", false, [PlatformAdmin, ProductAdmin, Analyst, Auditor]),
        P(SettingsView, "See the Settings area, General settings, Application URL and retention partitions", false, [PlatformAdmin, ProductAdmin, Auditor]),
        P(SettingsManage, "Change tenant settings that are not security settings", false, [PlatformAdmin]),
        P(SecurityManage, "Change security settings: IP allow list, session, lockout and password policy", true, [PlatformAdmin], apiKeyForbidden: true),
        P(UsersView, "See members and their roles", false, [PlatformAdmin, ProductAdmin, Auditor]),
        P(UsersManage, "Add, remove, disable and unlock members; change a member's role; reset a password or second factor", true, [PlatformAdmin], apiKeyForbidden: true),
        P(RolesView, "See roles and the permission catalogue", false, [PlatformAdmin, ProductAdmin, Auditor]),
        P(RolesManage, "Add, change and remove custom roles", true, [PlatformAdmin], apiKeyForbidden: true),
        P(ApiKeysView, "See API keys (never the key itself)", false, [PlatformAdmin, Auditor]),
        P(ApiKeysManage, "Create and revoke API keys", true, [PlatformAdmin], apiKeyForbidden: true),
        P(DirectorySearch, "Search users and groups of registered domains", false, [PlatformAdmin, ProductAdmin]),
        P(AuditLogView, "See the platform audit log and its integrity result", false, [PlatformAdmin, Auditor]),
        P(AuditLogExport, "Export the platform audit log", false, [PlatformAdmin, Auditor]),
        P(LicenceView, "See the licence and usage; refresh", false, [PlatformAdmin, ProductAdmin, Auditor]),
        P(LicenceManage, "Activate a licence", true, [PlatformAdmin]),
        P(JobsView, "See and cancel own jobs", false, [PlatformAdmin, ProductAdmin, Analyst, Auditor]),
        P(JobsManage, "See and cancel any job", false, [PlatformAdmin]),
        P(InstallationView, "See installation settings and services", false, [PlatformAdmin, ProductAdmin, Auditor]),
        P(InstallationManage, "Change installation settings (diagnostic logging)", true, [PlatformAdmin]),
        P(BackupsView, "See backups and backup settings", false, [PlatformAdmin, Auditor]),
        P(BackupsCreate, "Start a backup", false, [PlatformAdmin]),
        P(BackupsManage, "Change the backup folder, schedule and passphrase; delete a backup file", true, [PlatformAdmin]),
        P(BackupsRestore, "Upload a backup file and restore", true, [PlatformAdmin], apiKeyForbidden: true),
        P(CollectionManage, "Read a quarantined record's raw text; reprocess quarantined records and stuck batches", false, [PlatformAdmin]),
        P(DataSourcesView, "See data sources, domains, domain controllers, their health and scan history", false, [PlatformAdmin, ProductAdmin, Auditor]),
        P(DataSourcesManage, "Add, change, test, start, stop, scan and remove data sources; change domain controllers", false, [PlatformAdmin]),
        P(CollectorsView, "See collectors, their status and the connection details", false, [PlatformAdmin, ProductAdmin, Auditor]),
        P(CollectorsManage, "Create enrolment tokens, download the installer, ask a collector to update, revoke a collector, change collector settings", true, [PlatformAdmin]),
        P(FileAuditingView, "See file-server audit rules, policies and user groups", false, [PlatformAdmin, ProductAdmin, Auditor]),
        P(FileAuditingManage, "Add, change, enable, disable and remove them", false, [PlatformAdmin]),
        P(NotificationsView, "See notification settings, channels, rules and the sent log", false, [PlatformAdmin, ProductAdmin, Auditor]),
        P(NotificationsManage, "Change email delivery and component rules; send a test", false, [PlatformAdmin]),
        P(IdentitiesView, "Search and read identities", false, [PlatformAdmin, ProductAdmin, Analyst, Auditor]),
        P(ResourcesView, "Search and read resources", false, [PlatformAdmin, ProductAdmin, Analyst, Auditor]),
        P(GraphQuery, "Call the graph endpoints", false, [PlatformAdmin, ProductAdmin, Analyst, Auditor]),
    ];
}

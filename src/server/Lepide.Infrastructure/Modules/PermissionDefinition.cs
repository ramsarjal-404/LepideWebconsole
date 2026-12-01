namespace Lepide.Infrastructure.Modules;

/// <summary>The four built-in roles (BD-54). Their permissions are what each module grants them.</summary>
public static class BuiltInRoles
{
    public const string PlatformAdmin = "platform_admin";
    public const string ProductAdmin = "product_admin";
    public const string Analyst = "analyst";
    public const string Auditor = "auditor";

    public static readonly IReadOnlyList<(string Key, string Name, string Description)> All =
    [
        (PlatformAdmin, "Platform admin", "Full access to every module and to platform settings."),
        (ProductAdmin, "Product admin", "Administers the modules named in the assignment's scope."),
        (Analyst, "Analyst", "Runs reports and works with findings and alerts."),
        (Auditor, "Auditor", "Read-only access to configuration, reports and the audit log."),
    ];
}

/// <summary>A permission a module registers (core.md §5), with the built-in roles that hold it.</summary>
public sealed record PermissionDefinition(
    string Key,
    string Module,
    string Description,
    bool HighImpact,
    IReadOnlyList<string> BuiltInRoles,
    bool ApiKeyForbidden = false);

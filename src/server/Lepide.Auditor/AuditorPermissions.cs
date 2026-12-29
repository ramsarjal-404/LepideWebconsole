using Lepide.Contracts;
using Lepide.Infrastructure.Modules;

namespace Lepide.Auditor;

/// <summary>Auditor's permissions built so far, and which built-in roles hold them (auditor.md §5).</summary>
public static class AuditorPermissions
{
    public const string ReportsView = "auditor.reports.view";
    public const string EventsView = "auditor.events.view";

    private static readonly string[] Everyone = [BuiltInRoles.PlatformAdmin, BuiltInRoles.ProductAdmin, BuiltInRoles.Analyst, BuiltInRoles.Auditor];

    public static readonly IReadOnlyList<PermissionDefinition> All =
    [
        new(ReportsView, ModuleNames.Auditor, "See Auditor's reports and audited sources", false, Everyone),
        new(EventsView, ModuleNames.Auditor, "Read audit events and one event's detail", false, Everyone),
    ];
}

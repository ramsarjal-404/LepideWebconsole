using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Infrastructure.Modules;

/// <summary>
/// One per module. Registers the module's services and endpoints at start-up (stack §2).
/// Permissions, settings, reports, dashboard parts, event handlers, jobs and actions are added here as they are built.
/// </summary>
public interface IModule
{
    string Name { get; }

    /// <summary>
    /// True once the module exists at the current milestone (07-BUILD-ORDER.md). A module that is not built is never licensed, whatever a
    /// licence or the Testing override says (core.md §9.5).
    /// </summary>
    bool Built => false;

    /// <summary>Permissions the module registers, and which built-in roles hold each (core.md §5, §9.6).</summary>
    IReadOnlyList<PermissionDefinition> Permissions => [];

    /// <summary>Tenant settings the module registers (core.md §8.1).</summary>
    IReadOnlyList<SettingDefinition> Settings => [];

    /// <summary>Schedules the module keeps in every tenant (core.md §7).</summary>
    IReadOnlyList<Lepide.Contracts.Platform.ScheduleDefinition> Schedules => [];

    void AddServices(IServiceCollection services, IConfiguration configuration);

    /// <summary>Maps the module's endpoints under <c>/api/v1</c>.</summary>
    void MapEndpoints(IEndpointRouteBuilder api);

    /// <summary>Maps the module's calls of the collector protocol under <c>/collector/v1</c> (API §4); most modules have none.</summary>
    void MapCollectorEndpoints(IEndpointRouteBuilder collector)
    {
    }
}

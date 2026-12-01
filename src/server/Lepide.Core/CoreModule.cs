using Lepide.Contracts;
using Lepide.Infrastructure.Modules;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Core;

public sealed class CoreModule : IModule
{
    public string Name => ModuleNames.Core;

    public IReadOnlyList<PermissionDefinition> Permissions => Access.CorePermissions.All;

    public void AddServices(IServiceCollection services, IConfiguration configuration)
    {
    }

    public void MapEndpoints(IEndpointRouteBuilder api)
    {
    }
}

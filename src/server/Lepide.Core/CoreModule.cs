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

    public IReadOnlyList<SettingDefinition> Settings => Lepide.Core.Settings.CoreSettings.All;

    public void AddServices(IServiceCollection services, IConfiguration configuration)
    {
        services.AddSingleton<Auth.AccessEvaluator>();
        services.AddSingleton<Auth.SecondFactor>();
        services.AddSingleton<Auth.SignInRateLimiter>();
        services.AddScoped<Auth.CoreRequestAuthenticator>();
        services.AddScoped<Lepide.Infrastructure.Security.IRequestAuthenticator>(sp => sp.GetRequiredService<Auth.CoreRequestAuthenticator>());
        services.AddScoped<Auth.SignInFlow>();
        services.AddSingleton<Lepide.Core.Settings.ApplicationUrlReconciler>();
        services.AddHostedService(sp => sp.GetRequiredService<Lepide.Core.Settings.ApplicationUrlReconciler>());
    }

    public void MapEndpoints(IEndpointRouteBuilder api)
    {
        Auth.AuthEndpoints.Map(api);
        Access.MembersEndpoints.Map(api);
        Access.RolesEndpoints.Map(api);
        Access.ApiKeysEndpoints.Map(api);
        Lepide.Core.Settings.SettingsEndpoints.Map(api);
    }
}

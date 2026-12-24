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

    public IReadOnlyList<Lepide.Contracts.Platform.ScheduleDefinition> Schedules => Jobs.CoreJobTypes.Schedules;

    public void AddServices(IServiceCollection services, IConfiguration configuration)
    {
        services.AddScoped<Lepide.Contracts.Collection.IDataSourceDirectory, Collection.DataSourceDirectory>();
        services.AddScoped<Collection.Ingestion.SourceHealth>();
        services.AddScoped<Collection.Ingestion.IdentityResolver>();
        services.AddScoped<Collection.Ingestion.ScanRuns>();
        services.AddScoped<Graph.BroadClasses>();
        services.AddScoped<Graph.EffectiveAccessCalculator>();
        services.AddScoped<Lepide.Contracts.Graph.IGraphService, Graph.GraphService>();
        services.AddScoped<Lepide.Contracts.Platform.IJobHandler, Graph.RefreshEffectiveAccessJob>();
        services.AddScoped<Collection.Commands.CommandSigner>();
        services.AddScoped<Collection.Commands.CollectorCommandQueue>();
        services.AddScoped<Collection.CollectorConfigService>();
        services.AddSingleton<Collection.CollectorPackages>();
        services.AddScoped<Collection.CollectorUpdates>();
        services.AddScoped<Lepide.Contracts.Platform.IJobHandler, Collection.CollectorUpdateJob>();
        services.AddScoped<Lepide.Contracts.Platform.IJobHandler, Collection.DataSources.CreateDataSourceJob>();
        services.AddScoped<Lepide.Contracts.Platform.IJobHandler, Collection.DataSources.TestDataSourceConnectionJob>();
        services.AddScoped<Lepide.Contracts.Platform.IJobHandler, Collection.DataSources.DataSourceCommandJob>();
        services.AddScoped<Lepide.Contracts.Platform.IJobHandler, Collection.DataSources.DataSourceConnectionJob>();
        services.AddScoped<Lepide.Contracts.Platform.IJobHandler, Collection.Ingestion.NormaliseEventsJob>();
        services.AddScoped<Lepide.Contracts.Platform.IJobHandler, Collection.Ingestion.NormaliseStateJob>();
        services.AddScoped<Lepide.Contracts.Platform.IJobHandler, Collection.Ingestion.IngestionSweepJob>();
        services.AddScoped<Lepide.Contracts.Platform.IJobHandler, Collection.SourceHealthJob>();
        services.AddScoped<Notifications.NotificationService>();
        services.AddScoped<Lepide.Contracts.Platform.IEventHandler>(sp => sp.GetRequiredService<Notifications.NotificationService>());
        services.AddSingleton<Notifications.IEmailTransport, Notifications.MailKitEmailTransport>();
        services.AddScoped<Lepide.Contracts.Platform.IJobHandler, Notifications.NotificationDeliverJob>();
        services.AddScoped<Lepide.Contracts.Platform.IJobHandler, Notifications.NotificationDigestJob>();
        services.AddScoped<Lepide.Contracts.Platform.IJobHandler, Notifications.NotificationRepeatJob>();
        services.AddScoped<Lepide.Contracts.Platform.IJobHandler, Jobs.AuditLogVerifyJob>();
        services.AddScoped<Lepide.Contracts.Platform.IJobHandler, Jobs.AuditLogAnchorJob>();
        services.AddScoped<Lepide.Contracts.Platform.IJobHandler, Jobs.AuditLogPruneJob>();
        services.AddScoped<Lepide.Contracts.Platform.IJobHandler, Jobs.SessionsCleanupJob>();
        services.AddScoped<Lepide.Contracts.Platform.IJobHandler, Jobs.JobsCleanupJob>();
        services.AddScoped<Lepide.Contracts.Platform.IJobHandler, Jobs.SecretsSweepJob>();
        services.AddScoped<Lepide.Contracts.Platform.IJobHandler, Licensing.LicenceCheckJob>();
        services.AddScoped<Lepide.Contracts.Platform.IJobHandler, Licensing.LicenceMeterJob>();
        services.AddSingleton(sp => new Licensing.BuiltModules(sp.GetServices<Lepide.Infrastructure.Modules.IModule>()));
        services.AddSingleton<Licensing.EntitlementsStore>();
        services.AddSingleton<Lepide.Infrastructure.Testing.IEntitlementOverrides>(sp => sp.GetRequiredService<Licensing.EntitlementsStore>());
        services.AddScoped<Lepide.Contracts.Platform.IEntitlements, Licensing.Entitlements>();
        services.AddScoped<Licensing.LicenceService>();
        services.AddSingleton<Lepide.Infrastructure.Jobs.IModuleGate, Licensing.EntitlementModuleGate>();
        services.AddSingleton<Auth.AccessEvaluator>();
        services.AddSingleton<Auth.SecondFactor>();
        services.AddSingleton<Auth.SignInRateLimiter>();
        services.AddScoped<Auth.CoreRequestAuthenticator>();
        services.AddScoped<Lepide.Infrastructure.Security.IRequestAuthenticator>(sp => sp.GetRequiredService<Auth.CoreRequestAuthenticator>());
        services.AddScoped<Auth.SignInFlow>();
        services.AddSingleton<Lepide.Core.Settings.ApplicationUrlReconciler>();
        services.AddHostedService(sp => sp.GetRequiredService<Lepide.Core.Settings.ApplicationUrlReconciler>());
        services.AddSingleton<Lepide.Core.Settings.InstallationSettingsReconciler>();
        services.AddHostedService(sp => sp.GetRequiredService<Lepide.Core.Settings.InstallationSettingsReconciler>());
    }

    public void MapEndpoints(IEndpointRouteBuilder api)
    {
        Auth.AuthEndpoints.Map(api);
        Access.MembersEndpoints.Map(api);
        Access.RolesEndpoints.Map(api);
        Access.ApiKeysEndpoints.Map(api);
        Lepide.Core.Settings.SettingsEndpoints.Map(api);
        Jobs.JobsEndpoints.Map(api);
        Licensing.LicenceEndpoints.Map(api);
        Lepide.Core.Audit.AuditLogEndpoints.Map(api);
        Lepide.Core.Settings.InstallationSettingsEndpoints.Map(api);
        Collection.CollectorsEndpoints.Map(api);
        Collection.DataSources.DataSourcesEndpoints.Map(api);
        Collection.FileAuditing.FileAuditingEndpoints.Map(api);
        Notifications.NotificationsEndpoints.Map(api);
        Graph.GraphEndpoints.Map(api);
        Collection.IdentitiesEndpoints.Map(api);
        Collection.ResourcesEndpoints.Map(api);
    }

    public void MapCollectorEndpoints(IEndpointRouteBuilder collector) => Collection.CollectorProtocolEndpoints.Map(collector);
}

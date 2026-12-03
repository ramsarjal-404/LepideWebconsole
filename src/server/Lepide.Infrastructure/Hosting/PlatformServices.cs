using System.Runtime.Versioning;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Configuration;
using Lepide.Infrastructure.Security;
using Lepide.Infrastructure.Tenancy;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Lepide.Infrastructure.Hosting;

/// <summary>The platform services every module relies on. Registered once by the host.</summary>
public static class PlatformServices
{
    /// <summary>Process identity reported by <c>GET /health</c> (core.md §4.1, §9.8 application-URL check).</summary>
    public static readonly Guid InstanceId = Guid.CreateVersion7();

    [SupportedOSPlatform("windows")]
    public static IServiceCollection AddLepidePlatform(this IServiceCollection services)
    {
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IMachineProtector, DpapiMachineProtector>();
        // LEPIDE_CONFIG names another server.json (a test installation's); otherwise %ProgramData%\Lepide\server.json.
        services.TryAddSingleton(sp => ServerConfiguration.Load(Environment.GetEnvironmentVariable("LEPIDE_CONFIG"), sp.GetRequiredService<IMachineProtector>()));
        services.TryAddSingleton(sp => MasterKey.Load(sp.GetRequiredService<ServerConfiguration>().KeysDirectory, sp.GetRequiredService<IMachineProtector>()));
        services.TryAddSingleton<ControlPlane>();
        services.TryAddSingleton<TenantRegistry>();
        services.TryAddSingleton<TenantDataSources>();
        services.TryAddSingleton<TenantCacheFactory>();
        services.TryAddSingleton<TenantKeyRing>();
        services.TryAddSingleton<PasswordHashing>();
        services.TryAddSingleton<Audit.AuditChain>();
        services.TryAddSingleton<Audit.IAnchorEventLog, Audit.WindowsAnchorEventLog>();
        services.TryAddSingleton<Audit.AuditVerifier>();

        services.TryAddScoped<TenantContext>();
        services.TryAddScoped<ITenantDatabase, TenantDatabase>();
        services.TryAddScoped<ISecretVault, SecretVault>();
        services.TryAddScoped<Security.CurrentActor>();
        services.TryAddScoped<ICurrentActor>(sp => sp.GetRequiredService<Security.CurrentActor>());
        services.TryAddScoped<Caller>();
        services.TryAddSingleton<TestingSwitches>();
        services.TryAddScoped<Data.TenantSession>();
        services.TryAddScoped<Collection.CollectorCaller>();
        services.TryAddSingleton<Collection.CollectorCertificateAuthority>();
        services.TryAddSingleton<ServerIdentity>();
        services.TryAddScoped<Data.IdempotencyStore>();
        services.TryAddScoped<IJobScheduler, Jobs.JobScheduler>();
        services.TryAddSingleton<Jobs.JobEngine>();
        services.TryAddSingleton<Jobs.OutboxDispatcher>();
        services.TryAddSingleton<Jobs.IModuleGate, Jobs.AllModulesGate>();
        services.TryAddSingleton<Jobs.JobHost>();
        services.AddHostedService(sp => sp.GetRequiredService<Jobs.JobHost>());
        services.TryAddScoped<IAuditLog>(sp => sp.GetRequiredService<Data.TenantSession>());
        services.TryAddScoped<IEventPublisher>(sp => sp.GetRequiredService<Data.TenantSession>());
        services.TryAddSingleton<Settings.SettingsRegistry>();
        services.TryAddScoped<ISettings, Settings.TenantSettings>();
        return services;
    }
}

using Lepide.Contracts;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Modules;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Auditor;

public sealed class AuditorModule : IModule
{
    public string Name => ModuleNames.Auditor;

    public IReadOnlyList<ScheduleDefinition> Schedules { get; } = [new("auditor.partitions.ensure", Sink.PartitionsEnsureJob.JobType, "30 0 * * *", "UTC")];

    public void AddServices(IServiceCollection services, IConfiguration configuration)
    {
        services.AddScoped<Lepide.Contracts.Auditing.IAuditEventSink, Sink.AuditEventSink>();
        services.AddScoped<IJobHandler, Sink.PartitionsEnsureJob>();
    }

    public void MapEndpoints(IEndpointRouteBuilder api)
    {
    }
}

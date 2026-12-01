using System.Collections.Concurrent;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Modules;
using Lepide.Infrastructure.Tenancy;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace Lepide.Infrastructure.Jobs;

/// <summary>Which modules' jobs, schedules and handlers may run for a tenant (core.md §7, §9.5). Core's own always run.</summary>
public interface IModuleGate
{
    Task<Func<string, bool>> ForTenantAsync(TenantInfo tenant, CancellationToken ct);
}

/// <summary>Until entitlements are wired, every built module may run.</summary>
public sealed class AllModulesGate : IModuleGate
{
    public Task<Func<string, bool>> ForTenantAsync(TenantInfo tenant, CancellationToken ct) => Task.FromResult<Func<string, bool>>(_ => true);
}

/// <summary>
/// The one host loop of core.md §7 "Serving several tenants": re-reads the active tenants (through the 30-second registry cache), and for each
/// in turn evaluates due schedules, dispatches the outbox and hands due jobs to one shared pool of workers (4), with a fairness cap so no tenant
/// holds more than half of the pool while another tenant has work waiting. Turned off with <c>Jobs:Run = false</c>.
/// </summary>
public sealed class JobHost(
    JobEngine engine,
    OutboxDispatcher outbox,
    TenantRegistry registry,
    ControlPlane controlPlane,
    IModuleGate gate,
    IEnumerable<IModule> modules,
    IConfiguration configuration,
    ILogger<JobHost> logger) : BackgroundService
{
    public const int PoolSize = 4;
    private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(2);
    private readonly SemaphoreSlim _pool = new(PoolSize);
    private readonly ConcurrentDictionary<Guid, int> _running = new();
    private readonly HashSet<Guid> _scheduled = [];

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!configuration.GetValue("Jobs:Run", true))
        {
            logger.LogInformation("The job host is turned off (Jobs:Run = false)");
            return;
        }

        using var timer = new PeriodicTimer(PollInterval);
        do
        {
            try
            {
                await PassAsync(stoppingToken);
            }
            catch (Exception e) when (e is NpgsqlException or InvalidOperationException or TimeoutException)
            {
                logger.LogError(e, "A pass of the job host failed; the next pass retries");
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    /// <summary>One pass over every active tenant.</summary>
    public async Task PassAsync(CancellationToken ct)
    {
        var tenants = (await registry.GetTenantsAsync(ct)).Where(t => t.IsActive).ToList();
        var primary = await PrimaryTenantIdAsync(ct);
        var waiting = new List<(TenantInfo Tenant, Func<string, bool> Allowed, IReadOnlyList<string> Types)>();

        foreach (var tenant in tenants)
        {
            try
            {
                var allowed = await gate.ForTenantAsync(tenant, ct);
                if (_scheduled.Add(tenant.Id))
                {
                    await engine.EnsureSchedulesAsync(tenant, modules.SelectMany(m => m.Schedules), tenant.Id == primary, ct);
                }

                await engine.EvaluateSchedulesAsync(tenant, allowed, ct);
                await outbox.DispatchAsync(tenant, allowed, ct);
                await using var scope = engine.ScopeFor(tenant);
                waiting.Add((tenant, allowed, engine.RunnableTypes(scope.ServiceProvider, allowed)));
            }
            catch (Exception e) when (e is NpgsqlException or InvalidOperationException)
            {
                _scheduled.Remove(tenant.Id);
                logger.LogError(e, "Tenant {TenantId}: schedules or outbox failed in this pass", tenant.Id);
            }
        }

        // Hand out jobs round-robin, one per tenant per turn, so a long queue in one tenant does not starve another.
        var cap = waiting.Count > 1 ? PoolSize / 2 : PoolSize;
        var active = waiting.ToList();
        while (active.Count > 0 && _pool.CurrentCount > 0)
        {
            foreach (var entry in active.ToList())
            {
                if (_running.GetValueOrDefault(entry.Tenant.Id) >= cap || !await _pool.WaitAsync(0, ct))
                {
                    active.Remove(entry);
                    continue;
                }

                var job = await engine.TakeAsync(entry.Tenant, entry.Types, null, ct);
                if (job is null)
                {
                    _pool.Release();
                    active.Remove(entry);
                    continue;
                }

                _running.AddOrUpdate(entry.Tenant.Id, 1, (_, n) => n + 1);
                _ = Task.Run(async () =>
                {
                    try
                    {
                        await engine.RunAsync(entry.Tenant, job, ct);
                    }
                    catch (Exception e)
                    {
                        logger.LogError(e, "Job {JobId} could not be finished; its lease will run out and it will be taken again", job.Id);
                    }
                    finally
                    {
                        _running.AddOrUpdate(entry.Tenant.Id, 0, (_, n) => n - 1);
                        _pool.Release();
                    }
                }, ct);
            }
        }
    }

    private async Task<Guid?> PrimaryTenantIdAsync(CancellationToken ct)
    {
        await using var connection = await controlPlane.OpenAsync(ct);
        await using var command = new NpgsqlCommand("select value #>> '{}' from installation_settings where key = 'installation.primary_tenant_id'", connection);
        return await command.ExecuteScalarAsync(ct) is string text && Guid.TryParse(text, out var id) ? id : null;
    }

    public override void Dispose()
    {
        _pool.Dispose();
        base.Dispose();
    }
}

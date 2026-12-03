using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Tenancy;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace Lepide.Core.Settings;

/// <summary>
/// The start-up reconciler of core.md §9.11 for <c>PUT /settings/core.application_url</c>: makes <c>tenant_hosts.is_primary</c> follow each
/// tenant's <c>core.application_url</c>, adding the host when it is missing and leaving every other alias in place.
/// </summary>
public sealed class ApplicationUrlReconciler(ControlPlane controlPlane, IServiceScopeFactory scopes, TenantRegistry registry,
    ILogger<ApplicationUrlReconciler> logger) : IHostedService
{
    /// <summary>A repair, never a gate: if the control plane cannot be read, the server still starts and the failure is logged.</summary>
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            await RunAsync(cancellationToken);
        }
        catch (Exception e) when (e is NpgsqlException or InvalidOperationException)
        {
            logger.LogError(e, "The application URL reconciler could not run at start-up");
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public async Task RunAsync(CancellationToken ct)
    {
        foreach (var tenant in await controlPlane.GetTenantsAsync(ct))
        {
            if (tenant.Status is not ("active" or "suspended"))
            {
                continue;
            }

            try
            {
                // The tenant's database is reached through its own TenantContext, as a request of that tenant would reach it.
                await using var scope = scopes.CreateAsyncScope();
                scope.ServiceProvider.GetRequiredService<TenantContext>().Set(tenant);
                await using var connection = await scope.ServiceProvider.GetRequiredService<ITenantDatabase>().OpenAsync(ct);
                await using var command = new NpgsqlCommand("select value #>> '{}' from core.settings where key = 'core.application_url'", connection);
                if (ApplicationUrl.Normalise(await command.ExecuteScalarAsync(ct) as string) is not { } url)
                {
                    continue;
                }

                var host = new Uri(url).Host;
                if (await AddAliasAsync(controlPlane, tenant.Id, host, ct) is false)
                {
                    logger.LogError("Tenant {TenantId}: application URL host {Host} belongs to another tenant; left as it is", tenant.Id, host);
                    continue;
                }

                if (await MakePrimaryAsync(controlPlane, tenant.Id, host, ct))
                {
                    logger.LogWarning("Tenant {TenantId}: primary host moved to {Host} to follow core.application_url", tenant.Id, host);
                }
            }
            catch (NpgsqlException e)
            {
                logger.LogError(e, "Tenant {TenantId}: application URL could not be reconciled", tenant.Id);
            }
        }

        registry.Invalidate();
    }

    /// <summary>Adds the host as an alias of the tenant. False when it belongs to another tenant.</summary>
    public static async Task<bool> AddAliasAsync(ControlPlane controlPlane, Guid tenantId, string host, CancellationToken ct)
    {
        await using var connection = await controlPlane.OpenAsync(ct);
        await using var insert = new NpgsqlCommand("insert into tenant_hosts (host, tenant_id) values ($1, $2) on conflict (host) do nothing", connection);
        insert.Parameters.AddWithValue(host);
        insert.Parameters.AddWithValue(tenantId);
        await insert.ExecuteNonQueryAsync(ct);
        await using var owner = new NpgsqlCommand("select tenant_id from tenant_hosts where host = $1", connection);
        owner.Parameters.AddWithValue(host);
        return (Guid?)await owner.ExecuteScalarAsync(ct) == tenantId;
    }

    /// <summary>Makes the host the tenant's primary one. True when something changed.</summary>
    public static async Task<bool> MakePrimaryAsync(ControlPlane controlPlane, Guid tenantId, string host, CancellationToken ct)
    {
        await using var connection = await controlPlane.OpenAsync(ct);
        await using var tx = await connection.BeginTransactionAsync(ct);
        await using var check = new NpgsqlCommand("select is_primary from tenant_hosts where host = $1 and tenant_id = $2", connection, tx);
        check.Parameters.AddWithValue(host);
        check.Parameters.AddWithValue(tenantId);
        if (await check.ExecuteScalarAsync(ct) is true)
        {
            return false;
        }

        await using var clear = new NpgsqlCommand("update tenant_hosts set is_primary = false where tenant_id = $1 and is_primary", connection, tx);
        clear.Parameters.AddWithValue(tenantId);
        await clear.ExecuteNonQueryAsync(ct);
        await using var set = new NpgsqlCommand("update tenant_hosts set is_primary = true where host = $1 and tenant_id = $2", connection, tx);
        set.Parameters.AddWithValue(host);
        set.Parameters.AddWithValue(tenantId);
        await set.ExecuteNonQueryAsync(ct);
        await tx.CommitAsync(ct);
        return true;
    }
}

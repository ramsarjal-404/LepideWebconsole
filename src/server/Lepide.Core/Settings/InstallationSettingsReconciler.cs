using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Tenancy;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace Lepide.Core.Settings;

/// <summary>
/// The start-up reconciler of core.md §9.11 for <c>PATCH /installation/settings</c>, which commits the tenant's audit entry (carrying the
/// new <c>version</c>) before the control-plane row. For each key whose newest <c>core.installation_setting.updated</c> entry is ahead of
/// the stored row, and which has no <c>core.installation_setting.update_failed</c> entry after it, it appends that failure entry.
/// </summary>
public sealed class InstallationSettingsReconciler(ControlPlane controlPlane, IServiceScopeFactory scopes, ILogger<InstallationSettingsReconciler> logger)
    : IHostedService
{
    /// <summary>A repair, never a gate: if a database cannot be read, the server still starts and the failure is logged.</summary>
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            await RunAsync(cancellationToken);
        }
        catch (Exception e) when (e is NpgsqlException or InvalidOperationException)
        {
            logger.LogError(e, "The installation settings reconciler could not run at start-up");
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public async Task RunAsync(CancellationToken ct)
    {
        var stored = new Dictionary<string, int>(StringComparer.Ordinal);
        await using (var control = await controlPlane.OpenAsync(ct))
        await using (var command = new NpgsqlCommand("select key, version from installation_settings where key like 'installation.%'", control))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                stored[reader.GetString(0)] = reader.GetInt32(1);
            }
        }

        foreach (var tenant in await controlPlane.GetTenantsAsync(ct))
        {
            if (tenant.Status is not ("active" or "suspended"))
            {
                continue;
            }

            try
            {
                await ReconcileAsync(tenant, stored, ct);
            }
            catch (NpgsqlException e)
            {
                logger.LogError(e, "Tenant {TenantId}: installation settings could not be reconciled", tenant.Id);
            }
        }
    }

    private async Task ReconcileAsync(TenantInfo tenant, IReadOnlyDictionary<string, int> stored, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantContext>().Set(tenant);
        var session = scope.ServiceProvider.GetRequiredService<TenantSession>();

        // The newest update entry per key, and whether a failure entry for that key follows it.
        var gaps = new List<(string Key, int Version)>();
        await using (var command = await session.CommandAsync("""
            select u.key, u.version
            from (
                select distinct on (details ->> 'key') details ->> 'key' as key, (details ->> 'version')::int as version, seq
                from core.audit_log
                where action = 'core.installation_setting.updated' and details ? 'version'
                order by details ->> 'key', seq desc
            ) u
            where not exists (
                select 1 from core.audit_log f
                where f.action = 'core.installation_setting.update_failed' and f.seq > u.seq and f.details -> 'keys' ? u.key)
            """, ct))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                var key = reader.GetString(0);
                var version = reader.GetInt32(1);
                if (version > stored.GetValueOrDefault(key))
                {
                    gaps.Add((key, version));
                }
            }
        }

        if (gaps.Count == 0)
        {
            return;
        }

        foreach (var (key, version) in gaps)
        {
            logger.LogWarning("Tenant {TenantId}: the change of {Key} to version {Version} did not reach the control plane", tenant.Id, key, version);
            session.Append(new AuditEntry("core.installation_setting.update_failed", $"Changing {key} did not complete", "failure", "installation_setting", key, key,
                new JsonObject { ["keys"] = new JsonArray(key), ["version"] = version, ["foundAt"] = "start-up" }, AuditActor.Service()));
        }

        await session.CommitAsync(ct);
    }
}

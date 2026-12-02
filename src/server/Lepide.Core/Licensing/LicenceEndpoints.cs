using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Contracts;
using Lepide.Contracts.Platform;
using Lepide.Core.Access;
using Lepide.Core.Auth;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Licensing;
using Lepide.Infrastructure.Security;
using Lepide.Infrastructure.Tenancy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Npgsql;
using static Lepide.Core.Access.AccessData;

namespace Lepide.Core.Licensing;

/// <summary>Reading, activating and refreshing the tenant's licence (core.md §4.5, §9.5).</summary>
public sealed class LicenceService(TenantContext tenant, TenantSession session, EntitlementsStore store, ControlPlane controlPlane, Caller caller,
    TimeProvider time)
{
    public const string StatusChangedType = "core.licence.status_changed.v1";
    private const int MaxFileBytes = 64 * 1024;

    public async Task<object> ViewAsync(CancellationToken ct)
    {
        var stored = await store.GetAsync(tenant, ct);
        var status = LicenceStatus.Of(stored?.Document, time.GetUtcNow());
        var doc = stored?.Document;
        return new
        {
            status = status.Status,
            licenceId = doc?.LicenceId,
            customerName = doc?.CustomerName,
            kind = doc?.Kind,
            provider = stored?.Provider,
            validFrom = doc?.ValidFrom,
            validTo = doc?.ValidTo,
            graceEndsOn = status.GraceEndsOn,
            daysRemaining = status.DaysRemaining,
            modules = LicenceCodec.ModuleKeys.Select(m => new { key = m, name = AuthEndpoints.ModuleDisplayName(m), licensed = doc?.Modules.Contains(m) ?? false }),
            installationId = await InstallationIdAsync(ct),
            activatedAt = stored?.ActivatedAt,
            activatedBy = stored?.ActivatedBy,
            lastCheckedAt = stored?.LastCheckedAt,
            readOnly = status.State == "expired",
        };
    }

    public async Task<Guid> InstallationIdAsync(CancellationToken ct)
    {
        await using var connection = await controlPlane.OpenAsync(ct);
        await using var command = new NpgsqlCommand("select value #>> '{}' from installation_settings where key = 'installation.id'", connection);
        return await command.ExecuteScalarAsync(ct) is string text && Guid.TryParse(text, out var id) ? id : Guid.Empty;
    }

    /// <summary>POST /licence/activate. Offline: a multipart <c>.lic</c> file. Online: not configured until A-03 and A-CORE-07 are verified.</summary>
    public async Task<IResult> ActivateAsync(HttpContext http, CancellationToken ct)
    {
        if (!http.Request.HasFormContentType)
        {
            return ApiProblem.Create(StatusCodes.Status503ServiceUnavailable, "unavailable.online_activation", "Service unavailable",
                "Online activation is not configured. Activate offline with a licence file.");
        }

        var form = await http.Request.ReadFormAsync(ct);
        if (form["mode"] != "offline" || form.Files.Count != 1)
        {
            return Validation("file", "Choose one licence file (.lic).");
        }

        var file = form.Files[0];
        if (file.Length is 0 or > MaxFileBytes || !file.FileName.EndsWith(".lic", StringComparison.OrdinalIgnoreCase))
        {
            return Validation("file", "Choose a licence file (.lic) of up to 64 KB.");
        }

        using var buffer = new MemoryStream();
        await file.CopyToAsync(buffer, ct);
        return await ActivateFileAsync(buffer.ToArray(), ct);
    }

    public async Task<IResult> ActivateFileAsync(byte[] file, CancellationToken ct)
    {
        var previous = await EntitlementsStore.ReadAsync(controlPlane, tenant.TenantId, ct);
        var now = time.GetUtcNow();
        SignedLicence signed;
        LicenceDocument document;
        try
        {
            signed = LicenceCodec.Parse(file);
            document = LicenceVerifier.Verify(signed, LicenceKeys.Trusted,
                new LicenceCheckContext(now, await InstallationIdAsync(ct), tenant.TenantId, "self_hosted", LicenceKeys.DevelopmentBuild, previous?.Document));
        }
        catch (LicenceException e)
        {
            return ApiProblem.Create(StatusCodes.Status422UnprocessableEntity, e.Code, "Validation failed", e.Message,
                new Dictionary<string, string[]> { ["file"] = [e.Message] });
        }

        var status = LicenceStatus.Of(document, now);

        // Tenant first (§9.11): the audit entry, and the event when status or modules change, commit together; then the control-plane row.
        await session.BeginAsync(ct);
        session.Append(new AuditEntry("core.licence.activated", $"{caller.DisplayName} activated licence {document.LicenceId}", TargetKind: "licence",
            TargetId: document.LicenceId, TargetName: document.CustomerName,
            Details: new JsonObject { ["licenceId"] = document.LicenceId, ["serial"] = document.Serial, ["kind"] = document.Kind }));
        PublishIfChanged(previous, document, status.Status);
        await session.CommitAsync(ct);

        await using (var connection = await controlPlane.OpenAsync(ct))
        await using (var upsert = new NpgsqlCommand("""
            insert into licences (tenant_id, document, signature, key_id, provider, valid_from, valid_to, status, activated_at, activated_by, last_checked_at)
            values ($1, $2::jsonb, $3, $4, 'signed_file', $5, $6, $7, $8, $9, $8)
            on conflict (tenant_id) do update set document = excluded.document, signature = excluded.signature, key_id = excluded.key_id,
                provider = excluded.provider, valid_from = excluded.valid_from, valid_to = excluded.valid_to, status = excluded.status,
                activated_at = excluded.activated_at, activated_by = excluded.activated_by, last_checked_at = excluded.last_checked_at, updated_at = $8
            """, connection))
        {
            upsert.Parameters.AddWithValue(tenant.TenantId);
            upsert.Parameters.AddWithValue(signed.Licence.ToJsonString());
            upsert.Parameters.AddWithValue(signed.Signature);
            upsert.Parameters.AddWithValue(signed.KeyId);
            upsert.Parameters.AddWithValue(document.ValidFrom);
            upsert.Parameters.AddWithValue(document.ValidTo);
            upsert.Parameters.AddWithValue(status.Status);
            upsert.Parameters.AddWithValue(now);
            upsert.Parameters.AddWithValue(caller.DisplayName);
            await upsert.ExecuteNonQueryAsync(ct);
        }

        store.Forget(tenant);
        return Results.Ok(await ViewAsync(ct));
    }

    /// <summary>Queues core.licence.status_changed.v1 when the status or the licensed modules differ from before (§6).</summary>
    public void PublishIfChanged(StoredLicence? previous, LicenceDocument current, string status)
    {
        var before = previous?.Document.Modules ?? [];
        var added = current.Modules.Except(before).ToArray();
        var removed = before.Except(current.Modules).ToArray();
        if (previous is not null && previous.StoredStatus == status && added.Length == 0 && removed.Length == 0)
        {
            return;
        }

        session.Publish(StatusChangedType, new
        {
            status,
            previousStatus = previous?.StoredStatus ?? "none",
            licenceId = current.LicenceId,
            validTo = current.ValidTo,
            modules = current.Modules,
            addedModules = added,
            removedModules = removed,
        }, "licence", tenant.TenantId.ToString());
    }

    /// <summary>Recomputes the status from the dates; stores it and publishes a change. The signed-file provider has nothing newer to fetch.</summary>
    public async Task<string?> RecheckAsync(bool audit, CancellationToken ct)
    {
        var stored = await EntitlementsStore.ReadAsync(controlPlane, tenant.TenantId, ct);
        var now = time.GetUtcNow();
        var status = stored is null ? "none" : LicenceStatus.Of(stored.Document, now).Status;
        if (stored is not null)
        {
            await session.BeginAsync(ct);
            if (status != stored.StoredStatus)
            {
                PublishIfChanged(stored, stored.Document, status);
            }

            if (audit)
            {
                session.Append(new AuditEntry("core.licence.refreshed", $"{caller.DisplayName} refreshed the licence", TargetKind: "licence",
                    TargetId: stored.Document.LicenceId, TargetName: stored.Document.CustomerName,
                    Details: new JsonObject { ["licenceId"] = stored.Document.LicenceId, ["serial"] = stored.Document.Serial }));
            }

            await session.CommitAsync(ct);
            await using var connection = await controlPlane.OpenAsync(ct);
            await using var update = new NpgsqlCommand("update licences set status = $2, last_checked_at = $3, updated_at = $3 where tenant_id = $1", connection);
            update.Parameters.AddWithValue(tenant.TenantId);
            update.Parameters.AddWithValue(status);
            update.Parameters.AddWithValue(now);
            await update.ExecuteNonQueryAsync(ct);
            store.Forget(tenant);
        }

        return status;
    }

    /// <summary>Counts every metric and stores the result (§9.5). Data sources and identities arrive with collection (M2); until then each is 0.</summary>
    public async Task<IReadOnlyList<(string Metric, long Used, long? Limit)>> MeterAsync(CancellationToken ct)
    {
        var stored = await store.GetAsync(tenant, ct);
        var now = time.GetUtcNow();
        var result = new List<(string, long, long?)>();
        foreach (var (metric, _) in Metrics.All)
        {
            long? limit = stored is null ? 0 : stored.Document.Limits.TryGetValue(metric, out var l) ? l : 0;
            const long used = 0;
            await session.ExecuteAsync("""
                insert into core.licence_usage (metric, used, "limit", measured_at) values ($1, $2, $3, $4)
                on conflict (metric) do update set used = excluded.used, "limit" = excluded."limit", measured_at = excluded.measured_at
                """, ct, metric, used, limit, now);
            result.Add((metric, used, limit));
        }

        return result;
    }

    public async Task<object> UsageAsync(CancellationToken ct)
    {
        var items = new List<object>();
        DateTimeOffset? measuredAt = null;
        await using var command = await session.CommandAsync("select metric, used, \"limit\", measured_at from core.licence_usage", ct);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var rows = new Dictionary<string, (long Used, long? Limit)>();
        while (await reader.ReadAsync(ct))
        {
            rows[reader.GetString(0)] = (reader.GetInt64(1), reader.IsDBNull(2) ? null : reader.GetInt64(2));
            measuredAt = reader.GetFieldValue<DateTimeOffset>(3);
        }

        foreach (var (metric, label) in Metrics.All)
        {
            var (used, limit) = rows.GetValueOrDefault(metric, (0, 0));
            items.Add(new { metric, label, used, limit, state = limit is null ? "unlimited" : used > limit ? "over" : "within" });
        }

        return new { measuredAt, items };
    }
}

public static class LicenceEndpoints
{
    public static void Map(IEndpointRouteBuilder api)
    {
        var group = api.MapGroup("/licence").WithTags("Licence");
        group.MapGet("", async (LicenceService licence, CancellationToken ct) => Results.Ok(await licence.ViewAsync(ct)))
            .RequirePermission(CorePermissions.LicenceView);
        group.MapPost("/activate", (HttpContext http, LicenceService licence, CancellationToken ct) => licence.ActivateAsync(http, ct))
            .RequirePermission(CorePermissions.LicenceManage).AllowedWhenReadOnly().DisableAntiforgery();
        group.MapPost("/refresh", async (LicenceService licence, CancellationToken ct) =>
            {
                await licence.RecheckAsync(audit: true, ct);
                await licence.MeterAsync(ct);
                return Results.Ok(await licence.ViewAsync(ct));
            })
            .RequirePermission(CorePermissions.LicenceView).AllowedWhenReadOnly();
        group.MapGet("/usage", async (LicenceService licence, CancellationToken ct) => Results.Ok(await licence.UsageAsync(ct)))
            .RequirePermission(CorePermissions.LicenceView);
    }
}

/// <summary>Daily at 00:10: recomputes the status from the dates and publishes a change (core.md §7).</summary>
public sealed class LicenceCheckJob(LicenceService licence) : IJobHandler
{
    public string Type => "core.licence.check";

    public string Module => ModuleNames.Core;

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct) => new JsonObject { ["status"] = await licence.RecheckAsync(false, ct) };
}

/// <summary>Daily at 01:30 and on refresh: counts every metric into core.licence_usage (core.md §7, §9.5).</summary>
public sealed class LicenceMeterJob(LicenceService licence) : IJobHandler
{
    public string Type => "core.licence.meter";

    public string Module => ModuleNames.Core;

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
    {
        var rows = await licence.MeterAsync(ct);
        return JsonSerializer.SerializeToNode(rows.Select(r => new { metric = r.Metric, used = r.Used, limit = r.Limit }));
    }
}

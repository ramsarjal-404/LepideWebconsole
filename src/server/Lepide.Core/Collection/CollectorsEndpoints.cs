using System.Security.Cryptography;
using System.Text;
using Lepide.Contracts.Platform;
using Lepide.Core.Access;
using Lepide.Core.Collection.DataSources;
using Lepide.Core.Settings;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Configuration;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Hosting;
using Lepide.Infrastructure.Security;
using Lepide.Infrastructure.Tenancy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Npgsql;

namespace Lepide.Core.Collection;

public sealed record CreateEnrolmentTokenRequest(string? Name, Guid? DataSourceId);

public sealed record EnrolmentTokenCreated(Guid Id, Guid CollectorId, string Token, DateTimeOffset ExpiresAt, string InstallerUrl, string InstallerFileName,
    string InstallCommand);

public sealed record CollectorSource(Guid Id, string Kind, string Name);

public sealed record CollectorItem(Guid Id, string Name, string? Machine, string? Version, string LatestVersion, string Status, bool IsCentral,
    DateTimeOffset? LastHeartbeatAt, IReadOnlyList<string> Capabilities, string? OsVersion, long? BufferBytes, long? BufferLimitBytes,
    string UpdateStatus, string? UpdateError, IReadOnlyList<CollectorSource> Sources, int RowVersion);

public sealed record CollectorList(IReadOnlyList<CollectorItem> Items, string? NextCursor, int Total);

public sealed record ConnectionInfo(string? ServerAddress, string? Host, int? Port, string Direction, string Security, string ServerCertificateThumbprint,
    DateTimeOffset ServerCertificateNotAfter);

/// <summary>Collectors and their enrolment (core-collection.md §4.1, §9.2 item 1).</summary>
public static class CollectorsEndpoints
{
    public static readonly TimeSpan TokenLifetime = TimeSpan.FromHours(24);

    public static void Map(IEndpointRouteBuilder api)
    {
        var group = api.MapGroup("/collectors").WithTags("Collectors");
        group.MapGet("", ListAsync).RequirePermission(CorePermissions.CollectorsView).Produces<CollectorList>();
        group.MapGet("/connection-info", ConnectionInfoAsync).RequirePermission(CorePermissions.CollectorsView).Produces<ConnectionInfo>();
        group.MapGet("/installer", InstallerAsync).RequirePermission(CorePermissions.CollectorsManage)
            .Produces<Stream>(StatusCodes.Status200OK, "application/octet-stream").ProducesProblem(StatusCodes.Status404NotFound);
        group.MapGet("/{id:guid}", GetAsync).RequirePermission(CorePermissions.CollectorsView).Produces<CollectorItem>();
        group.MapPost("/{id:guid}/update", UpdateAsync).RequirePermission(CorePermissions.CollectorsManage)
            .Produces<JobAccepted>(StatusCodes.Status202Accepted).ProducesProblem(StatusCodes.Status404NotFound).ProducesProblem(StatusCodes.Status409Conflict);
        group.MapPost("/enrolment-tokens", CreateTokenAsync).RequirePermission(CorePermissions.CollectorsManage)
            .Produces<EnrolmentTokenCreated>(StatusCodes.Status201Created);
        group.MapDelete("/enrolment-tokens/{id:guid}", CancelTokenAsync).RequirePermission(CorePermissions.CollectorsManage)
            .Produces(StatusCodes.Status204NoContent);
    }

    public static string InstallerFileName => Lepide.Packaging.PackageManifest.FileNameOf(ProductVersion.Current);

    /// <summary>The SHA-256 of an enrolment token's text; the only form stored.</summary>
    public static byte[] HashToken(string token) => SHA256.HashData(Encoding.UTF8.GetBytes(token));

    private const string CollectorSelect = """
        select c.id, c.name, c.machine, c.version, c.status, c.is_central, c.last_heartbeat_at, c.capabilities, c.os_version, c.buffer_bytes,
               c.buffer_limit_bytes, c.update_status, c.update_error, c.row_version,
               coalesce((select json_agg(json_build_object('id', s.id, 'kind', s.kind, 'name', s.name) order by s.name)
                         from core.data_sources s where s.collector_id = c.id), '[]')::text
        from core.collectors c
        """;

    private static CollectorItem Read(NpgsqlDataReader r) => new(
        r.GetGuid(0), r.GetString(1), r.IsDBNull(2) ? null : r.GetString(2), r.IsDBNull(3) ? null : r.GetString(3), ProductVersion.Current,
        r.GetString(4), r.GetBoolean(5), r.IsDBNull(6) ? null : r.GetFieldValue<DateTimeOffset>(6), r.GetFieldValue<string[]>(7),
        r.IsDBNull(8) ? null : r.GetString(8), r.IsDBNull(9) ? null : r.GetInt64(9), r.IsDBNull(10) ? null : r.GetInt64(10), r.GetString(11),
        r.IsDBNull(12) ? null : r.GetString(12),
        System.Text.Json.JsonSerializer.Deserialize<List<CollectorSource>>(r.GetString(14), System.Text.Json.JsonSerializerOptions.Web)!, r.GetInt32(13));

    private static async Task<IResult> ListAsync(TenantSession session, CancellationToken ct)
    {
        var items = new List<CollectorItem>();
        await using var command = await session.CommandAsync(CollectorSelect + " where c.status <> 'revoked' or c.revoked_at > now() - interval '30 days' order by c.is_central desc, lower(c.name) limit 1000", ct);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            items.Add(Read(reader));
        }

        return Results.Ok(new CollectorList(items, null, items.Count));
    }

    private static async Task<IResult> GetAsync(Guid id, TenantSession session, CancellationToken ct)
    {
        await using var command = await session.CommandAsync(CollectorSelect + " where c.id = $1", ct, id);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? Results.Ok(Read(reader)) : NotFound();
    }

    private static IResult NotFound() => ApiProblem.Create(StatusCodes.Status404NotFound, "not_found.collector", "Not found", "This collector no longer exists.");

    private static async Task<IResult> ConnectionInfoAsync(ISettings settings, ServerIdentity server, CancellationToken ct)
    {
        var url = await settings.GetAsync<string?>(CoreSettings.ApplicationUrl, ct);
        Uri.TryCreate(url, UriKind.Absolute, out var uri);
        return Results.Ok(new ConnectionInfo(url, uri?.Host, uri?.Port, "outbound", "https_mutual_tls", server.Thumbprint, server.NotAfter));
    }

    /// <summary>The installer of this server's own version. Audited, because it is what puts software on other machines.</summary>
    private static async Task<IResult> InstallerAsync(ServerConfiguration configuration, TenantSession session, Caller caller, CancellationToken ct)
    {
        var path = Path.Combine(configuration.PackagesDirectory, "collector", InstallerFileName);
        FileStream file;
        try
        {
            file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, FileOptions.Asynchronous | FileOptions.SequentialScan);
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            return ApiProblem.Create(StatusCodes.Status404NotFound, "not_found.collector_installer", "Not found",
                $"The collector installer ({InstallerFileName}) is not on this server. Repair the Lepide server installation to put it back.");
        }

        try
        {
            await session.BeginAsync(ct);
            session.Append(new AuditEntry("core.collector.installer_downloaded", $"{caller.DisplayName} downloaded the collector installer {InstallerFileName}",
                TargetKind: "collector_installer", TargetId: ProductVersion.Current, TargetName: InstallerFileName));
            await session.CommitAsync(ct);
        }
        catch
        {
            await file.DisposeAsync();
            throw;
        }

        return Results.File(file, "application/octet-stream", InstallerFileName);
    }

    /// <summary>§4.1: asks an enrolled collector to update itself (§9.5). The outcome is the collector's <c>updateStatus</c>.</summary>
    private static async Task<IResult> UpdateAsync(Guid id, TenantSession session, CollectorUpdates updates, Caller caller, CancellationToken ct)
    {
        await session.BeginAsync(ct);
        var (jobId, refusal) = await updates.RequestAsync(id, caller.DisplayName, ct);
        if (refusal is not null)
        {
            await session.RollbackAsync(ct);
            return refusal.Code.StartsWith("not_found.", StringComparison.Ordinal)
                ? ApiProblem.Create(StatusCodes.Status404NotFound, refusal.Code, "Not found", refusal.Detail)
                : AccessData.Conflict(refusal.Code, refusal.Detail);
        }

        await session.CommitAsync(ct);
        return Results.Json(new JobAccepted(jobId!.Value), statusCode: StatusCodes.Status202Accepted);
    }

    private static async Task<IResult> CreateTokenAsync(CreateEnrolmentTokenRequest body, TenantSession session, TenantContext tenant, ISettings settings,
        ServerIdentity server, Caller caller, TimeProvider time, CancellationToken ct)
    {
        var name = string.IsNullOrWhiteSpace(body.Name) ? "New collector" : body.Name.Trim();
        if (name.Length > 100)
        {
            return AccessData.Validation("name", "Enter a name of up to 100 characters.");
        }

        await session.BeginAsync(ct);
        string? sourceName = null;
        if (body.DataSourceId is { } sourceId)
        {
            sourceName = await session.ScalarAsync<string>("select name from core.data_sources where id = $1 and kind = 'windows_file_server' and removed_at is null for update", ct, sourceId);
            if (sourceName is null)
            {
                await session.RollbackAsync(ct);
                return AccessData.Validation("dataSourceId", "Choose a file server.");
            }

            // An earlier unused token for the same file server is cancelled with its pending collector.
            await session.ExecuteAsync(
                "delete from core.collectors where status = 'pending' and id in (select collector_id from core.collector_enrolment_tokens where data_source_id = $1 and used_at is null)",
                ct, sourceId);
            await session.ExecuteAsync("update core.file_servers set agent_status = 'enrolling', agent_status_detail = null where data_source_id = $1", ct, sourceId);
        }

        var now = time.GetUtcNow();
        var collectorId = Guid.CreateVersion7(now);
        var tokenId = Guid.CreateVersion7(now);
        var token = $"lpe_{tenant.Tenant.ShortId}_{Base64Url(RandomNumberGenerator.GetBytes(32))}";
        var expiresAt = now + TokenLifetime;

        await session.ExecuteAsync("insert into core.collectors (id, name, status, created_at, updated_at) values ($1, $2, 'pending', $3, $3)", ct, collectorId, name, now);
        await session.ExecuteAsync(
            "insert into core.collector_enrolment_tokens (id, token_hash, collector_id, data_source_id, expires_at, created_by, created_at) values ($1, $2, $3, $4, $5, $6, $7)",
            ct, tokenId, HashToken(token), collectorId, body.DataSourceId, expiresAt, caller.UserId, now);
        session.Append(new AuditEntry("core.collector.enrolment_token_created", $"{caller.DisplayName} created an enrolment token for {name}",
            TargetKind: "collector", TargetId: collectorId.ToString(), TargetName: name));
        await session.CommitAsync(ct);

        var url = await settings.GetAsync<string?>(CoreSettings.ApplicationUrl, ct) ?? "";
        var command = $"msiexec /i {InstallerFileName} /qn SERVER_URL={url} SERVER_THUMBPRINT={server.Thumbprint} ENROLMENT_TOKEN={token}" +
                      (sourceName is null ? "" : " FILESERVER=1");
        return Results.Json(new EnrolmentTokenCreated(tokenId, collectorId, token, expiresAt, "/api/v1/collectors/installer", InstallerFileName, command),
            statusCode: StatusCodes.Status201Created);
    }

    private static async Task<IResult> CancelTokenAsync(Guid id, TenantSession session, Caller caller, CancellationToken ct)
    {
        await session.BeginAsync(ct);
        // A file server waiting for this token goes back to "not installed".
        await session.ExecuteAsync(
            """
            update core.file_servers f set agent_status = 'not_installed' from core.collector_enrolment_tokens t
            where t.id = $1 and t.used_at is null and t.data_source_id = f.data_source_id and f.agent_status = 'enrolling'
            """, ct, id);
        var name = await session.ScalarAsync<string>(
            """
            delete from core.collectors c using core.collector_enrolment_tokens t
            where t.id = $1 and t.collector_id = c.id and t.used_at is null and c.status = 'pending'
            returning c.name
            """, ct, id);
        if (name is null)
        {
            await session.RollbackAsync(ct);
            return ApiProblem.Create(StatusCodes.Status404NotFound, "not_found.enrolment_token", "Not found", "This enrolment token was used or no longer exists.");
        }

        session.Append(new AuditEntry("core.collector.enrolment_token_cancelled", $"{caller.DisplayName} cancelled the enrolment token for {name}",
            TargetKind: "collector", TargetName: name));
        await session.CommitAsync(ct);
        return Results.NoContent();
    }

    private static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}

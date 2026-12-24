using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Lepide.Contracts.Platform;
using Lepide.Core.Access;
using Lepide.Core.Collection.Ingestion;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Security;
using Microsoft.AspNetCore.Http;

namespace Lepide.Core.Collection.DataSources;

/// <summary>
/// The <c>windows_file_server</c> kind (core-collection.md §4.2.2, §9.9.1; screen settings-add-data-source-file-server §2.4): local mode
/// (a collector is installed on the server, no account) and remote mode (an existing collector with a domain account in the server's local
/// Administrators group).
/// </summary>
public static partial class DataSourcesEndpoints
{
    public const string WaitingForCollector = "Waiting for the collector to be installed.";

    private static readonly Regex HostName = new(@"^(?=.{1,255}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$",
        RegexOptions.CultureInvariant);

    /// <summary>A host name, a fully qualified name or an IP address, as typed (screen §2.4).</summary>
    public static bool IsHost(string host) => host.Length is > 0 and <= 255 && (IPAddress.TryParse(host, out _) || HostName.IsMatch(host));

    /// <summary>
    /// True when a collector's machine is the file server itself, so it reads it locally and needs no account: the first label of the
    /// host, compared without case, is the machine name (an IP address never matches).
    /// </summary>
    public static bool IsOnHost(string? machine, string host)
    {
        if (string.IsNullOrWhiteSpace(machine) || IPAddress.TryParse(host, out _))
        {
            return false;
        }

        static string First(string name) => name.Split('.')[0];
        return string.Equals(First(machine.Trim()), First(host.Trim()), StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>What is wrong with a remote-mode account (screen §2.4), or null: it must be a domain account, not one of the file server's own.</summary>
    private static string? FileServerAccountError(string account, string host)
    {
        var slash = account.IndexOf('\\');
        if (slash > 0 && DownLevelAccount.IsMatch(account) && IsHost(host) && string.Equals(account[..slash], host.Split('.')[0], StringComparison.OrdinalIgnoreCase))
        {
            return "Use a domain account. A file server in a workgroup needs its own collector.";
        }

        return UpnAccount.IsMatch(account) || DownLevelAccount.IsMatch(account) ? null : "Enter the account as user@domain or DOMAIN\\user.";
    }

    private static async Task<Dictionary<string, string[]>> ValidateFileServerAsync(CreateDataSourceRequest body, TenantSession session, bool forCreate, CancellationToken ct)
    {
        var errors = new Dictionary<string, string[]>();
        var host = body.Host?.Trim().TrimEnd('.').ToLowerInvariant() ?? "";
        if (!IsHost(host))
        {
            errors["host"] = ["Enter the file server's name or IP address."];
        }

        var mode = body.Collector?.Mode;
        if (mode is not ("new" or "existing"))
        {
            errors["collector"] = ["Choose how the file server is read."];
        }
        else if (mode == "existing")
        {
            string? machine = null;
            if (body.Collector!.Id is not { } collectorId
                || await session.ScalarAsync<string>("select status || '|' || coalesce(machine, '') from core.collectors where id = $1", ct, collectorId) is not { } row
                || row.Split('|')[0] is "revoked" or "pending")
            {
                errors["collector"] = ["Choose a collector."];
            }
            else
            {
                machine = row.Split('|', 2)[1];
            }

            if (!errors.ContainsKey("collector") && !IsOnHost(machine, host))
            {
                var account = body.Account?.Trim() ?? "";
                if (FileServerAccountError(account, host) is { } wrong)
                {
                    errors["account"] = [wrong];
                }

                if (string.IsNullOrEmpty(body.Password) || body.Password.Length > 256)
                {
                    errors["password"] = ["Enter the password."];
                }
            }
        }

        if (body.PolicyId is { } policyId && await session.ScalarAsync<bool?>("select true from core.file_audit_policies where id = $1", ct, policyId) is null)
        {
            errors["policyId"] = ["Choose an audit policy."];
        }

        if (forCreate && !errors.ContainsKey("host")
            && await session.ScalarAsync<long>("select count(*) from core.data_sources where kind = 'windows_file_server' and lower(name) = $1 and removed_at is null", ct, host) > 0)
        {
            errors["host"] = ["This file server is already added."];
        }

        return errors;
    }

    /// <summary>What the job needs to reach the server: mode, collector, account. A secret, when there is one, is held as a pending reference.</summary>
    private static async Task<JsonObject> FileServerPayloadAsync(CreateDataSourceRequest body, TenantSession session, ISecretVault vault, CancellationToken ct)
    {
        var host = body.Host!.Trim().TrimEnd('.').ToLowerInvariant();
        var payload = new JsonObject { ["kind"] = "windows_file_server", ["name"] = host, ["host"] = host, ["mode"] = "local", ["collectorId"] = null, ["account"] = null };
        if (body.Collector!.Mode == "existing")
        {
            var collectorId = body.Collector.Id!.Value;
            payload["collectorId"] = collectorId.ToString();
            var machine = await session.ScalarAsync<string>("select machine from core.collectors where id = $1", ct, collectorId);
            if (!IsOnHost(machine, host))
            {
                payload["mode"] = "remote";
                payload["account"] = body.Account!.Trim();
                payload["credentialRef"] = (await vault.StorePendingAsync(CredentialPurpose, Encoding.UTF8.GetBytes(body.Password!), PendingSecretLifetime, ct)).ToString();
            }
        }

        return payload;
    }

    private static async Task<IResult> CreateFileServerAsync(HttpContext http, CreateDataSourceRequest body, TenantSession session, IdempotencyStore idempotency,
        IEntitlements entitlements, ISecretVault vault, IJobScheduler scheduler, Caller caller, CancellationToken ct)
    {
        var errors = await ValidateFileServerAsync(body, session, true, ct);
        if (errors.TryGetValue("host", out var hostErrors) && hostErrors[0] == "This file server is already added.")
        {
            return AccessData.Conflict("conflict.duplicate", "This file server is already added.");
        }

        if (errors.Count > 0)
        {
            return AccessData.Validation(errors);
        }

        var limit = await entitlements.CheckCanAddAsync("windows_file_servers", ct);
        if (!limit.Allowed)
        {
            return ApiProblem.Create(StatusCodes.Status403Forbidden, "forbidden.licence_limit", "Licence limit reached", limit.Detail ?? "Your licence does not cover another file server.");
        }

        await session.BeginAsync(ct);
        switch (await idempotency.BeginAsync(http, body with { Password = null }, ct))
        {
            case IdempotencyCheck.Refused refused:
                await session.RollbackAsync(ct);
                return refused.Answer;
            case IdempotencyCheck.Replay replay:
                await session.RollbackAsync(ct);
                return Results.Json(new JobAccepted(Guid.Parse(replay.ResourceId)), statusCode: StatusCodes.Status202Accepted);
        }

        var payload = await FileServerPayloadAsync(body, session, vault, ct);
        var policyId = body.PolicyId ?? await session.ScalarAsync<Guid>("select id from core.file_audit_policies where built_in_key = 'audit_all'", ct);
        payload["policyId"] = policyId.ToString();
        payload["startNow"] = body.StartNow ?? true;
        payload["actor"] = ActorJson(caller);
        var host = payload["host"]!.GetValue<string>();
        var jobId = await scheduler.EnqueueAsync(DataSourceJobs.CreateType, payload, null, ct);
        session.Append(new AuditEntry("core.data_source.add_requested", $"{caller.DisplayName} asked to add the file server {host}", TargetKind: "data_source",
            TargetName: host, Details: new JsonObject
            {
                ["jobId"] = jobId.ToString(), ["kind"] = "windows_file_server", ["mode"] = payload["mode"]!.DeepClone(), ["collectorId"] = payload["collectorId"]?.DeepClone(),
                ["account"] = payload["account"]?.DeepClone(), ["policyId"] = policyId.ToString(),
            }));
        await idempotency.CompleteAsync("job", jobId.ToString(), ct);
        await session.CommitAsync(ct);
        return Results.Json(new JobAccepted(jobId), statusCode: StatusCodes.Status202Accepted);
    }

    private static async Task<IResult> TestNewFileServerAsync(CreateDataSourceRequest body, TenantSession session, ISecretVault vault, IJobScheduler scheduler, CancellationToken ct)
    {
        var errors = await ValidateFileServerAsync(body, session, false, ct);
        if (errors.Count == 0 && body.Collector?.Mode != "existing")
        {
            errors["collector"] = ["The connection is tested when the collector installed on the file server enrols."];
        }

        if (errors.Count > 0)
        {
            return AccessData.Validation(errors);
        }

        var payload = await FileServerPayloadAsync(body, session, vault, ct);
        payload["pending"] = true;
        var jobId = await scheduler.EnqueueAsync(DataSourceJobs.TestType, payload, null, ct);
        return Results.Json(new JobAccepted(jobId), statusCode: StatusCodes.Status202Accepted);
    }

    // ---- Shares ----

    private static async Task<IResult> SharesAsync(Guid id, TenantSession session, CancellationToken ct)
    {
        if (await RemovedAsync(session, id, ct))
        {
            return SourceNotFound();
        }

        var items = new JsonArray();
        await using var command = await session.CommandAsync(
            """
            select s.name, s.path, s.attributes ->> 'localPath', s.last_seen_at,
                   (select count(*) from core.resources f
                    where f.data_source_id = s.data_source_id and f.kind = 'folder' and f.deleted_at is null and starts_with(lower(f.path), lower(s.path) || '\'))
            from core.resources s
            where s.data_source_id = $1 and s.kind = 'share' and s.deleted_at is null
            order by lower(s.name)
            """, ct, id);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            items.Add(new JsonObject
            {
                ["name"] = reader.GetString(0), ["path"] = reader.GetString(1), ["localPath"] = reader.IsDBNull(2) ? null : reader.GetString(2),
                ["folderCount"] = reader.GetInt64(4), ["lastScannedAt"] = reader.GetFieldValue<DateTimeOffset>(3),
            });
        }

        return Results.Text(new JsonObject { ["items"] = items, ["nextCursor"] = null, ["total"] = items.Count }.ToJsonString(), "application/json");
    }

    // ---- Agent ----

    /// <summary>
    /// Takes the agent away from a file server: an unused install token is cancelled, the source loses its collector, and a collector that
    /// was installed for this server and serves nothing else is revoked (screen §2.3, D-M4-03). Returns false when no collector served it.
    /// </summary>
    public static async Task<bool> ReleaseAgentAsync(TenantSession session, Guid sourceId, Caller caller, DateTimeOffset now, CancellationToken ct)
    {
        await session.ExecuteAsync(
            "delete from core.collectors where status = 'pending' and id in (select collector_id from core.collector_enrolment_tokens where data_source_id = $1 and used_at is null)",
            ct, sourceId);
        var row = await session.ScalarAsync<string>(
            """
            select coalesce(s.collector_id::text, '') || '|' || coalesce(f.installed_collector_id::text, '') from core.data_sources s
            join core.file_servers f on f.data_source_id = s.id where s.id = $1
            """, ct, sourceId);
        if (row is null)
        {
            return false;
        }

        await session.ExecuteAsync("update core.file_servers set agent_status = 'not_installed', agent_status_detail = null, installed_collector_id = null where data_source_id = $1",
            ct, sourceId);
        var parts = row.Split('|');
        if (!Guid.TryParse(parts[0], out var collectorId))
        {
            return false;
        }

        await session.ExecuteAsync("update core.data_sources set collector_id = null, updated_at = $2, version = version + 1 where id = $1", ct, sourceId, now);
        if (parts[1] == parts[0]
            && await session.ScalarAsync<string>(
                """
                select c.name from core.collectors c
                where c.id = $1 and not c.is_central and c.status <> 'revoked'
                  and not exists (select 1 from core.data_sources o where o.collector_id = c.id and o.removed_at is null)
                """, ct, collectorId) is { } name)
        {
            await session.ExecuteAsync(
                "update core.collectors set status = 'revoked', revoked_at = $2, revoked_by = $3, updated_at = $2, row_version = row_version + 1 where id = $1",
                ct, collectorId, now, caller.UserId);
            session.Append(new AuditEntry("core.collector.revoked", $"{caller.DisplayName} revoked the collector {name}", TargetKind: "collector",
                TargetId: collectorId.ToString(), TargetName: name, Details: new JsonObject { ["dataSourceId"] = sourceId.ToString(), ["reason"] = "agent_uninstalled" }));
            session.Publish("core.collector.status_changed.v1", new { collectorId, status = "revoked" }, "collector", collectorId.ToString());
        }

        return true;
    }

    /// <summary>Bulk <c>uninstall_agent</c> for one source: (status, error) as the bulk result reports it.</summary>
    private static async Task<(string Status, string? Error)> UninstallAgentAsync(Guid id, TenantSession session, Caller caller, CollectorConfigService configs, TimeProvider time, CancellationToken ct)
    {
        await session.BeginAsync(ct);
        var row = await session.ScalarAsync<string>(
            "select kind || '|' || status || '|' || coalesce(collector_id::text, '') || '|' || name from core.data_sources where id = $1 and removed_at is null for update", ct, id);
        if (row is null)
        {
            await session.RollbackAsync(ct);
            return ("failed", "not_found.data_source");
        }

        var parts = row.Split('|', 4);
        if (parts[0] != "windows_file_server" || parts[2].Length == 0)
        {
            await session.RollbackAsync(ct);
            return ("skipped", "No agent is installed");
        }

        var now = time.GetUtcNow();
        await ReleaseAgentAsync(session, id, caller, now, ct);
        await session.ExecuteAsync(
            """
            update core.data_sources set status = 'stopped', status_detail = null, stopped_at = coalesce(stopped_at, $2), stopped_by = coalesce(stopped_by, $3),
                updated_at = $2, version = version + 1
            where id = $1
            """, ct, id, now, caller.UserId);
        if (parts[1] != "stopped")
        {
            await new SourceHealth(session, time).ClearAllAsync(id, "stopped_by_user", ct);
            session.Publish("core.data_source.status_changed.v1", new { dataSourceId = id, status = "stopped", previous = parts[1] }, "data_source", id.ToString());
        }

        await configs.RefreshForSourceAsync(id, Guid.Parse(parts[2]), ct);
        session.Append(new AuditEntry("core.data_source.agent_uninstalled", $"{caller.DisplayName} uninstalled the agent from {parts[3]}", TargetKind: "data_source",
            TargetId: id.ToString(), TargetName: parts[3]));
        await session.CommitAsync(ct);
        return ("succeeded", null);
    }
}

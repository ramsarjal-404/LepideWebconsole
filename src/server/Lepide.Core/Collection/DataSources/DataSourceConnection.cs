using System.Text;
using System.Text.Json.Nodes;
using Lepide.Contracts;
using Lepide.Contracts.Platform;
using Lepide.Core.Access;
using Lepide.Core.Collection.Commands;
using Lepide.Core.Collection.Ingestion;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Lepide.Core.Collection.DataSources;

public sealed record ChangeConnectionRequest(string? Account, string? Password, Guid? CollectorId, int? Version);

/// <c>PUT /data-sources/{id}/connection</c> (core-collection.md §4.2): the new details are tested first and saved only if the test passes.
public static partial class DataSourcesEndpoints
{
    private static void MapConnection(RouteGroupBuilder group) =>
        group.MapPut("/{id:guid}/connection", ChangeConnectionAsync).RequirePermission(CorePermissions.DataSourcesManage).Produces<JobAccepted>(StatusCodes.Status202Accepted);

    private static async Task<IResult> ChangeConnectionAsync(Guid id, ChangeConnectionRequest body, TenantSession session, ISecretVault vault, IJobScheduler scheduler, Caller caller,
        CancellationToken ct)
    {
        var errors = new Dictionary<string, string[]>();
        var account = body.Account?.Trim();
        if (body.Version is null)
        {
            errors["version"] = ["Send the version you changed."];
        }

        if (account is not null && !UpnAccount.IsMatch(account) && !DownLevelAccount.IsMatch(account))
        {
            errors["account"] = ["Enter the account as user@domain or DOMAIN\\user."];
        }

        if (body.Password is { Length: 0 or > 256 })
        {
            errors["password"] = ["Enter the account's password."];
        }

        if (body.CollectorId is { } collectorId
            && await session.ScalarAsync<string>("select status from core.collectors where id = $1", ct, collectorId) is null or "revoked" or "pending")
        {
            errors["collectorId"] = ["Select an enrolled collector."];
        }

        if (errors.Count > 0)
        {
            return AccessData.Validation(errors);
        }

        await using var find = await session.CommandAsync(
            """
            select s.kind, s.version, s.secret_ref, s.name, s.collector_id, f.host, f.account_upn, c.machine
            from core.data_sources s left join core.file_servers f on f.data_source_id = s.id left join core.collectors c on c.id = coalesce($2, s.collector_id)
            where s.id = $1 and s.removed_at is null and s.kind in ('active_directory', 'windows_file_server')
            """, ct, id, body.CollectorId);
        await using var reader = await find.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            return SourceNotFound();
        }

        string? Text(int i) => reader.IsDBNull(i) ? null : reader.GetString(i);
        var (kind, version, savedSecret, name, hasCollector) = (reader.GetString(0), reader.GetInt32(1), Text(2), reader.GetString(3), body.CollectorId is not null || !reader.IsDBNull(4));
        var (host, savedAccount, machine) = (Text(5), Text(6), Text(7));
        await reader.DisposeAsync();
        if (version != body.Version)
        {
            return AccessData.VersionConflict();
        }

        var changed = account is not null || body.Password is not null || body.CollectorId is not null;
        if (!changed)
        {
            return AccessData.Validation("account", "Change the account, the password or the collector.");
        }

        // A collector on the file server itself reads it locally and needs no account (§9.9.1); any other needs a domain account.
        var local = kind == "windows_file_server" && IsOnHost(machine, host!);
        if (kind == "windows_file_server" && !hasCollector)
        {
            return AccessData.Validation("collectorId", "Choose a collector.");
        }

        if (kind == "windows_file_server" && !local)
        {
            if (FileServerAccountError(account ?? savedAccount ?? "", host!) is { } wrong)
            {
                errors["account"] = [wrong];
            }
        }

        if (!local && body.Password is null && savedSecret is null)
        {
            errors["password"] = ["Enter the password."];
        }

        if (errors.Count > 0)
        {
            return AccessData.Validation(errors);
        }

        // A password left out keeps the saved secret; a new one is held under a pending reference until the test passes (§9.15).
        var newSecret = !local && body.Password is not null;
        var reference = newSecret ? (await vault.StorePendingAsync(CredentialPurpose, Encoding.UTF8.GetBytes(body.Password!), PendingSecretLifetime, ct)).ToString() : local ? null : savedSecret;
        await session.BeginAsync(ct);
        var jobId = await scheduler.EnqueueAsync(DataSourceConnectionJob.JobType, new JsonObject
        {
            ["dataSourceId"] = id.ToString(), ["account"] = account, ["collectorId"] = body.CollectorId?.ToString(), ["credentialRef"] = reference, ["newSecret"] = newSecret,
            ["version"] = body.Version, ["mode"] = local ? "local" : "remote", ["actor"] = ActorJson(caller),
        }, null, ct);
        session.Append(new AuditEntry("core.data_source.connection_change_requested", $"{caller.DisplayName} asked to change the connection of {name}", TargetKind: "data_source",
            TargetId: id.ToString(), TargetName: name,
            Details: new JsonObject { ["jobId"] = jobId.ToString(), ["account"] = account, ["collectorId"] = body.CollectorId?.ToString(), ["passwordChanged"] = newSecret }));
        await session.CommitAsync(ct);
        return Results.Json(new JobAccepted(jobId), statusCode: StatusCodes.Status202Accepted);
    }
}

public sealed class DataSourceConnectionJob(TenantSession session, CollectorCommandQueue queue, ISecretVault vault, CollectorConfigService configs, SourceHealth health, TimeProvider time) : IJobHandler
{
    public const string JobType = "core.data_source.change_connection";

    public string Type => JobType;

    public string Module => ModuleNames.Core;

    public int MaxAttempts => 1;

    public TimeSpan TimeLimit => TimeSpan.FromMinutes(5);

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
    {
        var payload = context.Payload!;
        var id = Guid.Parse(payload["dataSourceId"]!.GetValue<string>());
        var reference = DataSourceJobs.CredentialRef(payload);
        var newSecret = payload["newSecret"]!.GetValue<bool>();
        try
        {
            await using var command = await session.CommandAsync(
                """
                select s.collector_id, s.secret_ref, s.name, coalesce(d.dns_name, f.host), coalesce(d.account_upn, f.account_upn), s.version, s.kind
                from core.data_sources s left join core.directory_domains d on d.data_source_id = s.id left join core.file_servers f on f.data_source_id = s.id
                where s.id = $1 and s.removed_at is null and (d.data_source_id is not null or f.data_source_id is not null)
                """, ct, id);
            await using var reader = await command.ExecuteReaderAsync(ct);
            if (!await reader.ReadAsync(ct))
            {
                throw new JobFailedException(DataSourceJobs.Problem(404, "not_found.data_source", "Not found", "This data source no longer exists."));
            }

            var currentCollector = reader.IsDBNull(0) ? (Guid?)null : reader.GetGuid(0);
            var (oldSecret, name, address, currentAccount, version) = (reader.IsDBNull(1) ? null : reader.GetString(1), reader.GetString(2), reader.GetString(3),
                reader.IsDBNull(4) ? null : reader.GetString(4), reader.GetInt32(5));
            var fileServer = reader.GetString(6) == "windows_file_server";
            await reader.DisposeAsync();
            var collectorId = payload["collectorId"] is { } c ? Guid.Parse(c.GetValue<string>()) : currentCollector
                ?? throw new JobFailedException(DataSourceJobs.Problem(409, "conflict.state", "No collector", "This data source has no collector. Choose one."));
            var mode = payload["mode"]?.GetValue<string>() ?? "remote";
            var account = fileServer && mode == "local" ? null : payload["account"]?.GetValue<string>() ?? currentAccount;
            var connection = fileServer
                ? new JsonObject { ["sourceKind"] = "windows_file_server", ["host"] = address, ["mode"] = mode, ["account"] = account }
                : new JsonObject { ["sourceKind"] = "active_directory", ["domainName"] = address, ["account"] = account };
            var test = await DataSourceJobs.RunTestAsync(queue, session, collectorId, id, connection, reference, ct);
            if (DataSourceJobs.FailedFields(test) is { } errors)
            {
                throw new JobFailedException(DataSourceJobs.Problem(422, "validation.failed", "Validation failed", "The connection test did not pass.", errors, test));
            }

            if (version != payload["version"]!.GetValue<int>())
            {
                throw new JobFailedException(DataSourceJobs.Problem(409, "conflict.version", "Changed by someone else", "This data source was changed after you opened it. Reload and try again."));
            }

            var now = time.GetUtcNow();
            var actor = payload["actor"] as JsonObject;
            await session.BeginAsync(ct);
            await session.ExecuteAsync(
                """
                update core.data_sources set collector_id = $2, secret_ref = $3, collector_state = null, collector_state_detail = null, unreachable_beats = 0,
                    status_detail = case when status_detail = $5 then null else status_detail end, updated_at = $4, version = version + 1
                where id = $1
                """, ct, id, collectorId, reference?.ToString(), now, DataSourcesEndpoints.WaitingForCollector);
            var stored = account is null ? null : DataSourceJobs.StoredAccount(account, test);
            if (fileServer)
            {
                // An install command that was never run must not take the file server back later.
                await session.ExecuteAsync(
                    "delete from core.collectors where status = 'pending' and id in (select collector_id from core.collector_enrolment_tokens where data_source_id = $1 and used_at is null)", ct, id);
                await session.ExecuteAsync(
                    """
                    update core.file_servers set mode = $2, account_upn = $3, agent_status = 'installed', agent_status_detail = null,
                        installed_collector_id = case when installed_collector_id = $4 then installed_collector_id end
                    where data_source_id = $1
                    """, ct, id, mode, stored, collectorId);
                await DataSourceJobs.RecordFileServerTestAsync(session, health, id, test, now, ct);
            }
            else
            {
                await session.ExecuteAsync("update core.directory_domains set account_upn = $2 where data_source_id = $1", ct, id, stored);
            }

            // §9.12: a connection changed with a passing test ends the condition. The collectors that gain and lose the source are told.
            await health.ClearAsync(id, "credential_failed", ct: ct);
            await configs.RefreshForSourceAsync(id, currentCollector, ct);
            session.Append(new AuditEntry("core.data_source.connection_changed", $"{(string?)actor?["name"] ?? "Someone"} changed the connection of {name}", TargetKind: "data_source",
                TargetId: id.ToString(), TargetName: name,
                Details: new JsonObject { ["account"] = account, ["collectorId"] = collectorId.ToString(), ["passwordChanged"] = newSecret },
                Actor: actor is null ? null : new AuditActor((string?)actor["kind"] ?? "user", Guid.TryParse((string?)actor["id"], out var a) ? a : null, (string?)actor["name"] ?? "Unknown")));
            session.Publish("core.data_source.connection_changed.v1", new { dataSourceId = id }, "data_source", id.ToString());
            if (newSecret && reference is { } promoted)
            {
                await vault.PromoteAsync(promoted, ct);
            }

            await session.CommitAsync(ct);
            if (Guid.TryParse(oldSecret, out var old) && old != reference)
            {
                await vault.DeleteAsync(old, CancellationToken.None);
            }

            return new JsonObject { ["dataSourceId"] = id.ToString(), ["test"] = test };
        }
        catch
        {
            if (session.Transaction is not null)
            {
                await session.RollbackAsync(CancellationToken.None);
            }

            if (newSecret && reference is { } pending)
            {
                await vault.DeleteAsync(pending, CancellationToken.None);
            }

            throw;
        }
    }
}

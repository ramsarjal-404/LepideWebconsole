using System.Text;
using System.Text.Json.Nodes;
using Lepide.Contracts;
using Lepide.Contracts.Platform;
using Lepide.Core.Access;
using Lepide.Core.Collection.Commands;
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

        var row = await session.ScalarAsync<string>(
            "select version || '|' || coalesce(secret_ref, '') || '|' || name from core.data_sources where id = $1 and removed_at is null and kind = 'active_directory'", ct, id);
        if (row is null)
        {
            return SourceNotFound();
        }

        var parts = row.Split('|', 3);
        if (int.Parse(parts[0], System.Globalization.CultureInfo.InvariantCulture) != body.Version)
        {
            return AccessData.VersionConflict();
        }

        var changed = account is not null || body.Password is not null || body.CollectorId is not null;
        if (!changed)
        {
            return AccessData.Validation("account", "Change the account, the password or the collector.");
        }

        // A password left out keeps the saved secret; a new one is held under a pending reference until the test passes (§9.15).
        var newSecret = body.Password is not null;
        var reference = newSecret ? (await vault.StorePendingAsync(CredentialPurpose, Encoding.UTF8.GetBytes(body.Password!), PendingSecretLifetime, ct)).ToString() : parts[1];
        await session.BeginAsync(ct);
        var jobId = await scheduler.EnqueueAsync(DataSourceConnectionJob.JobType, new JsonObject
        {
            ["dataSourceId"] = id.ToString(), ["account"] = account, ["collectorId"] = body.CollectorId?.ToString(), ["credentialRef"] = reference, ["newSecret"] = newSecret,
            ["version"] = body.Version, ["actor"] = ActorJson(caller),
        }, null, ct);
        session.Append(new AuditEntry("core.data_source.connection_change_requested", $"{caller.DisplayName} asked to change the connection of {parts[2]}", TargetKind: "data_source",
            TargetId: id.ToString(), TargetName: parts[2],
            Details: new JsonObject { ["jobId"] = jobId.ToString(), ["account"] = account, ["collectorId"] = body.CollectorId?.ToString(), ["passwordChanged"] = newSecret }));
        await session.CommitAsync(ct);
        return Results.Json(new JobAccepted(jobId), statusCode: StatusCodes.Status202Accepted);
    }
}

public sealed class DataSourceConnectionJob(TenantSession session, CollectorCommandQueue queue, ISecretVault vault, TimeProvider time) : IJobHandler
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
        var reference = Guid.Parse(payload["credentialRef"]!.GetValue<string>());
        var newSecret = payload["newSecret"]!.GetValue<bool>();
        try
        {
            await using var command = await session.CommandAsync(
                """
                select s.collector_id, s.secret_ref, s.name, d.dns_name, d.account_upn, s.version from core.data_sources s join core.directory_domains d on d.data_source_id = s.id
                where s.id = $1 and s.removed_at is null
                """, ct, id);
            await using var reader = await command.ExecuteReaderAsync(ct);
            if (!await reader.ReadAsync(ct))
            {
                throw new JobFailedException(DataSourceJobs.Problem(404, "not_found.data_source", "Not found", "This data source no longer exists."));
            }

            var currentCollector = reader.IsDBNull(0) ? (Guid?)null : reader.GetGuid(0);
            var (oldSecret, name, domain, currentAccount, version) = (reader.IsDBNull(1) ? null : reader.GetString(1), reader.GetString(2), reader.GetString(3), reader.GetString(4), reader.GetInt32(5));
            await reader.DisposeAsync();
            var collectorId = payload["collectorId"] is { } c ? Guid.Parse(c.GetValue<string>()) : currentCollector
                ?? throw new JobFailedException(DataSourceJobs.Problem(409, "conflict.state", "No collector", "This data source has no collector. Choose one."));
            var account = payload["account"]?.GetValue<string>() ?? currentAccount;
            var test = await DataSourceJobs.RunTestAsync(queue, session, collectorId, id, new JsonObject { ["sourceKind"] = "active_directory", ["domainName"] = domain, ["account"] = account },
                reference, ct);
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
                "update core.data_sources set collector_id = $2, secret_ref = $3, updated_at = $4, version = version + 1 where id = $1", ct, id, collectorId, reference.ToString(), now);
            await session.ExecuteAsync("update core.directory_domains set account_upn = $2 where data_source_id = $1", ct, id, DataSourceJobs.StoredAccount(account, test));
            session.Append(new AuditEntry("core.data_source.connection_changed", $"{(string?)actor?["name"] ?? "Someone"} changed the connection of {name}", TargetKind: "data_source",
                TargetId: id.ToString(), TargetName: name,
                Details: new JsonObject { ["account"] = account, ["collectorId"] = collectorId.ToString(), ["passwordChanged"] = newSecret },
                Actor: actor is null ? null : new AuditActor((string?)actor["kind"] ?? "user", Guid.TryParse((string?)actor["id"], out var a) ? a : null, (string?)actor["name"] ?? "Unknown")));
            session.Publish("core.data_source.connection_changed.v1", new { dataSourceId = id }, "data_source", id.ToString());
            if (newSecret)
            {
                await vault.PromoteAsync(reference, ct);
            }

            await session.CommitAsync(ct);
            if (newSecret && Guid.TryParse(oldSecret, out var old))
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

            if (newSecret)
            {
                await vault.DeleteAsync(reference, CancellationToken.None);
            }

            throw;
        }
    }
}

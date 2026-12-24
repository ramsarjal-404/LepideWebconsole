using System.Text.Json.Nodes;
using Lepide.Contracts;
using Lepide.Contracts.Platform;
using Lepide.Core.Collection.Commands;
using Lepide.Infrastructure.Data;

namespace Lepide.Core.Collection.DataSources;

/// <summary>
/// The connection test behind <c>POST /data-sources</c> and the two <c>test-connection</c> endpoints (core-collection.md §4.2, §9.8.6, §9.15).
/// The collector runs the checks; the secret reaches it only through the one-time credential read the command allows.
/// </summary>
public static class DataSourceJobs
{
    public const string CreateType = "core.data_source.create";
    public const string TestType = "core.data_source.test_connection";

    /// <summary>How long a job waits for the collector's answer (§9.8.6 runs five network checks, each with its own time-out).</summary>
    public static TimeSpan TestTimeout { get; set; } = TimeSpan.FromSeconds(120);

    public static JsonObject Problem(int status, string code, string title, string detail, JsonObject? errors = null, JsonNode? test = null)
    {
        var problem = new JsonObject { ["status"] = status, ["code"] = code, ["title"] = title, ["detail"] = detail };
        if (errors is not null)
        {
            problem["errors"] = errors;
        }

        if (test is not null)
        {
            problem["test"] = test.DeepClone();
        }

        return problem;
    }

    /// <summary>Runs <c>connection_test</c> and returns its result, or throws the problem for an offline, silent or refusing collector.</summary>
    public static async Task<JsonObject> RunTestAsync(CollectorCommandQueue queue, TenantSession session, Guid collectorId, Guid? dataSourceId, JsonObject connection,
        Guid? credentialRef, CancellationToken ct)
    {
        var name = await session.ScalarAsync<string>("select name from core.collectors where id = $1", ct, collectorId) ?? "The collector";
        var payload = (JsonObject)connection.DeepClone();
        payload["credentialRef"] = credentialRef?.ToString();
        var outcome = await queue.SendAsync(collectorId, dataSourceId, "connection_test", payload, credentialRef, TestTimeout, ct);
        return outcome.Status switch
        {
            "completed" when outcome.Result is JsonObject result => result,
            "collector_offline" => throw new JobFailedException(Problem(503, "unavailable.collector_offline", "Collector offline",
                $"{name} is not online, so the connection could not be tested. Check that its service is running.")),
            "timed_out" or "expired" => throw new JobFailedException(Problem(504, "unavailable.collector_timed_out", "No answer from the collector",
                $"{name} did not answer within {TestTimeout.TotalSeconds:N0} seconds. Check that its service is running and try again.")),
            _ => throw new JobFailedException(Problem(502, "unavailable.collector_failed", "The test could not run",
                $"{name} could not run the connection test" + (outcome.Result?["reason"] is { } reason ? $" ({reason})." : "."))),
        };
    }

    /// <summary>The <c>errors</c> map of a failed test: each blocking check that did not pass, under its field.</summary>
    public static JsonObject? FailedFields(JsonObject test)
    {
        if (test["passed"]?.GetValue<bool>() == true)
        {
            return null;
        }

        var errors = new JsonObject();
        foreach (var check in test["checks"]?.AsArray() ?? [])
        {
            if (check?["status"]?.GetValue<string>() == "failed")
            {
                var field = check["field"]?.GetValue<string>() ?? "connection";
                if (!errors.ContainsKey(field))
                {
                    errors[field] = new JsonArray(check["message"]?.GetValue<string>() ?? "The check failed.");
                }
            }
        }

        if (errors.Count == 0)
        {
            errors["connection"] = new JsonArray("The connection test did not pass.");
        }

        return errors;
    }

    /// <summary>
    /// §9.8.8: the account is stored as <c>user@domain</c>. The collector converts <c>DOMAIN\user</c> during the test and returns it; a
    /// <c>user@domain</c> value is kept as typed with its domain part in lower case.
    /// </summary>
    public static string StoredAccount(string typed, JsonObject test)
    {
        if (test["account"]?.GetValueKind() == System.Text.Json.JsonValueKind.String)
        {
            return test["account"]!.GetValue<string>();
        }

        var at = typed.LastIndexOf('@');
        return at > 0 ? typed[..at] + "@" + typed[(at + 1)..].ToLowerInvariant() : typed;
    }

    /// <summary>What the collector's <c>connection_test</c> is told: the domain and account, or a file server's host, mode and account (§9.9.6).</summary>
    public static JsonObject Connection(JsonNode payload) => payload["kind"]!.GetValue<string>() == "windows_file_server"
        ? new JsonObject
        {
            ["sourceKind"] = "windows_file_server",
            ["host"] = payload["host"]!.GetValue<string>(),
            ["mode"] = payload["mode"]!.GetValue<string>(),
            ["account"] = payload["account"]?.GetValue<string>(),
        }
        : new JsonObject
        {
            ["sourceKind"] = payload["kind"]!.GetValue<string>(),
            ["domainName"] = payload["domainName"]!.GetValue<string>(),
            ["account"] = payload["account"]!.GetValue<string>(),
        };

    /// <summary>The event of a saved file server whose connection test failed; it stays open until a test passes (D-M4-35).</summary>
    public const string TestFailedEvent = "core_connection_test_failed";

    /// <summary>
    /// What a test of a saved file server leaves behind: on a pass what the server said about itself and its native auditing, and any earlier
    /// failure cleared; on a failure the first check's message as an open event, which makes the source <c>failed</c>.
    /// </summary>
    public static async Task RecordFileServerTestAsync(TenantSession session, Ingestion.SourceHealth health, Guid id, JsonObject test, DateTimeOffset now, CancellationToken ct)
    {
        if (FailedFields(test) is { } errors)
        {
            await health.RaiseAsync(id, TestFailedEvent, "error", errors.First().Value![0]!.GetValue<string>(), "server", ct: ct);
            return;
        }

        await health.ClearAsync(id, TestFailedEvent, ct: ct);
        var auditing = (string?)test["nativeAuditing"] is "enabled" or "not_enabled" ? (string)test["nativeAuditing"]! : null;
        await session.ExecuteAsync(
            """
            update core.file_servers set os_version = coalesce($2, os_version), domain_or_workgroup = coalesce($3, domain_or_workgroup),
                native_auditing = coalesce($4, native_auditing), native_auditing_detail = case when $4 is null then native_auditing_detail else $5::jsonb end,
                native_auditing_checked_at = $6
            where data_source_id = $1
            """, ct, id, (string?)test["server"]?["osVersion"], (string?)test["server"]?["domainOrWorkgroup"], auditing, test["nativeAuditingDetail"]?.ToJsonString(), now);
    }

    public static Guid? CredentialRef(JsonNode payload) => Guid.TryParse(payload["credentialRef"]?.GetValue<string>(), out var reference) ? reference : null;

    public static AuditActor? Actor(JsonNode payload) => payload["actor"] is JsonObject actor
        ? new AuditActor((string?)actor["kind"] ?? "user", Guid.TryParse((string?)actor["id"], out var id) ? id : null, (string?)actor["name"] ?? "Unknown")
        : null;
}

/// <summary><c>core.data_source.create</c>: tests the connection, then stores the secret, the source and its domain row in one transaction.</summary>
public sealed class CreateDataSourceJob(TenantSession session, CollectorCommandQueue queue, ISecretVault vault, CollectorConfigService configs, TimeProvider time) : IJobHandler
{
    public string Type => DataSourceJobs.CreateType;

    public string Module => ModuleNames.Core;

    public int MaxAttempts => 1;

    public TimeSpan TimeLimit => TimeSpan.FromMinutes(5);

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
    {
        var payload = context.Payload!;
        if (payload["kind"]?.GetValue<string>() == "windows_file_server")
        {
            return await CreateFileServerAsync(payload, ct);
        }

        var reference = Guid.Parse(payload["credentialRef"]!.GetValue<string>());
        var collectorId = Guid.Parse(payload["collectorId"]!.GetValue<string>());
        var name = payload["name"]!.GetValue<string>();
        try
        {
            var test = await DataSourceJobs.RunTestAsync(queue, session, collectorId, null, DataSourceJobs.Connection(payload), reference, ct);
            if (DataSourceJobs.FailedFields(test) is { } errors)
            {
                throw new JobFailedException(DataSourceJobs.Problem(422, "validation.failed", "Validation failed", "The connection test did not pass.", errors, test));
            }

            var id = Guid.CreateVersion7();
            var now = time.GetUtcNow();
            var domain = test["domain"] as JsonObject;
            var actor = payload["actor"] as JsonObject;
            Guid? actorId = Guid.TryParse(actor?["id"]?.GetValue<string>(), out var parsed) ? parsed : null;
            await session.BeginAsync(ct);
            try
            {
                await session.ExecuteAsync(
                    """
                    insert into core.data_sources (id, kind, name, collector_id, secret_ref, status, audit_options, created_by, created_at, updated_at)
                    values ($1, 'active_directory', $2, $3, $4, $5, $6::jsonb, $7, $8, $8)
                    """, ct, id, name, collectorId, reference.ToString(), payload["startNow"]!.GetValue<bool>() ? "configuring" : "stopped",
                    payload["auditOptions"]!.ToJsonString(), actor?["kind"]?.GetValue<string>() == "user" ? actorId : null, now);
                await session.ExecuteAsync(
                    """
                    insert into core.directory_domains (data_source_id, dns_name, netbios_name, domain_sid, forest, account_upn, native_auditing, native_auditing_checked_at,
                        upn_suffixes)
                    values ($1, $2, $3, $4, $5, $6, $7, $8, array[$2])
                    """, ct, id, (string?)domain?["dnsName"] ?? name, (string?)domain?["netbiosName"], (string?)domain?["domainSid"], (string?)domain?["forest"],
                    DataSourceJobs.StoredAccount(payload["account"]!.GetValue<string>(), test),
                    (string?)test["nativeAuditing"] == "enabled" ? "enabled" : "unknown", now);
            }
            catch (Npgsql.PostgresException e) when (e.SqlState == Npgsql.PostgresErrorCodes.UniqueViolation)
            {
                await session.RollbackAsync(ct);
                throw new JobFailedException(DataSourceJobs.Problem(409, "conflict.duplicate", "Conflict", "This domain is already a data source."));
            }

            await configs.RefreshForSourceAsync(id, null, ct);
            session.Append(new AuditEntry("core.data_source.created", $"{(string?)actor?["name"] ?? "Someone"} added the data source {name}", TargetKind: "data_source",
                TargetId: id.ToString(), TargetName: name,
                Details: new JsonObject { ["kind"] = "active_directory", ["account"] = payload["account"]!.DeepClone(), ["collectorId"] = collectorId.ToString() },
                Actor: actor is null ? null : new AuditActor((string?)actor["kind"] ?? "user", actorId, (string?)actor["name"] ?? "Unknown")));
            session.Publish("core.data_source.created.v1", new { dataSourceId = id, kind = "active_directory", name }, "data_source", id.ToString());
            // Promoted just before the commit that makes the source point at it; a failed commit deletes it below.
            await vault.PromoteAsync(reference, ct);
            await session.CommitAsync(ct);
            return new JsonObject { ["dataSourceId"] = id.ToString(), ["test"] = test };
        }
        catch (Exception e)
        {
            // §9.15 item 4: a failed test or job deletes the pending secret at once.
            await vault.DeleteAsync(reference, CancellationToken.None);
            if (session.Transaction is not null)
            {
                await session.RollbackAsync(CancellationToken.None);
            }

            if (e is JobFailedException failed)
            {
                var actor = payload["actor"] as JsonObject;
                session.Append(new AuditEntry("core.data_source.created", $"{(string?)actor?["name"] ?? "Someone"} could not add the data source {name}", Outcome: "failure",
                    TargetKind: "data_source", TargetName: name, Details: new JsonObject { ["code"] = failed.Problem["code"]?.DeepClone(), ["errors"] = failed.Problem["errors"]?.DeepClone() },
                    Actor: actor is null ? null : new AuditActor((string?)actor["kind"] ?? "user", Guid.TryParse((string?)actor["id"], out var a) ? a : null, (string?)actor["name"] ?? "Unknown")));
                await session.CommitAsync(CancellationToken.None);
            }

            throw;
        }
    }

    /// <summary>
    /// A file server (§9.9.1, §9.9.6). Local mode with no collector yet is stored at once, waiting for the collector, and tested when it enrols;
    /// with a collector the test runs first and only a pass stores the source, its detail row and (remote mode) the promoted secret.
    /// </summary>
    private async Task<JsonNode?> CreateFileServerAsync(JsonNode payload, CancellationToken ct)
    {
        var reference = DataSourceJobs.CredentialRef(payload);
        var collectorId = Guid.TryParse(payload["collectorId"]?.GetValue<string>(), out var parsedCollector) ? parsedCollector : (Guid?)null;
        var name = payload["name"]!.GetValue<string>();
        var actor = DataSourceJobs.Actor(payload);
        try
        {
            JsonObject? test = null;
            if (collectorId is { } testedBy)
            {
                test = await DataSourceJobs.RunTestAsync(queue, session, testedBy, null, DataSourceJobs.Connection(payload), reference, ct);
                if (DataSourceJobs.FailedFields(test) is { } errors)
                {
                    throw new JobFailedException(DataSourceJobs.Problem(422, "validation.failed", "Validation failed", "The connection test did not pass.", errors, test));
                }
            }

            var id = Guid.CreateVersion7();
            var now = time.GetUtcNow();
            var start = payload["startNow"]!.GetValue<bool>();
            var mode = payload["mode"]!.GetValue<string>();
            var account = payload["account"]?.GetValue<string>() is { } typed && test is not null ? DataSourceJobs.StoredAccount(typed, test) : null;
            await session.BeginAsync(ct);
            try
            {
                await session.ExecuteAsync(
                    """
                    insert into core.data_sources (id, kind, name, collector_id, secret_ref, status, status_detail, created_by, created_at, updated_at)
                    values ($1, 'windows_file_server', $2, $3, $4, $5, $6, $7, $8, $8)
                    """, ct, id, name, collectorId, reference?.ToString(), start ? "configuring" : "stopped",
                    start && collectorId is null ? DataSourcesEndpoints.WaitingForCollector : null, actor?.Kind == "user" ? actor.Id : null, now);
                await session.ExecuteAsync(
                    """
                    insert into core.file_servers (data_source_id, host, mode, domain_or_workgroup, account_upn, agent_status, policy_id, native_auditing,
                        native_auditing_checked_at, os_version)
                    values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                    """, ct, id, payload["host"]!.GetValue<string>(), mode, (string?)test?["server"]?["domainOrWorkgroup"], account,
                    collectorId is null ? "not_installed" : "installed", Guid.Parse(payload["policyId"]!.GetValue<string>()),
                    (string?)test?["nativeAuditing"] is "enabled" or "not_enabled" ? (string)test!["nativeAuditing"]! : "unknown", test is null ? null : now,
                    (string?)test?["server"]?["osVersion"]);
            }
            catch (Npgsql.PostgresException e) when (e.SqlState == Npgsql.PostgresErrorCodes.UniqueViolation)
            {
                await session.RollbackAsync(ct);
                throw new JobFailedException(DataSourceJobs.Problem(409, "conflict.duplicate", "Conflict", "This file server is already added."));
            }

            await configs.RefreshForSourceAsync(id, null, ct);
            session.Append(new AuditEntry("core.data_source.created", $"{actor?.Name ?? "Someone"} added the file server {name}", TargetKind: "data_source",
                TargetId: id.ToString(), TargetName: name,
                Details: new JsonObject { ["kind"] = "windows_file_server", ["mode"] = mode, ["account"] = account, ["collectorId"] = collectorId?.ToString(), ["policyId"] = payload["policyId"]!.DeepClone() },
                Actor: actor));
            session.Publish("core.data_source.created.v1", new { dataSourceId = id, kind = "windows_file_server", name }, "data_source", id.ToString());
            if (reference is { } promoted)
            {
                await vault.PromoteAsync(promoted, ct);
            }

            await session.CommitAsync(ct);
            return new JsonObject { ["dataSourceId"] = id.ToString(), ["test"] = test };
        }
        catch (Exception e)
        {
            if (reference is { } pending)
            {
                await vault.DeleteAsync(pending, CancellationToken.None);
            }

            if (session.Transaction is not null)
            {
                await session.RollbackAsync(CancellationToken.None);
            }

            if (e is JobFailedException failed)
            {
                session.Append(new AuditEntry("core.data_source.created", $"{actor?.Name ?? "Someone"} could not add the file server {name}", Outcome: "failure",
                    TargetKind: "data_source", TargetName: name, Details: new JsonObject { ["code"] = failed.Problem["code"]?.DeepClone(), ["errors"] = failed.Problem["errors"]?.DeepClone() },
                    Actor: actor));
                await session.CommitAsync(CancellationToken.None);
            }

            throw;
        }
    }
}

/// <summary><c>core.data_source.test_connection</c>: details not yet saved (a pending secret, deleted when the job ends) or a saved source.</summary>
public sealed class TestDataSourceConnectionJob(TenantSession session, CollectorCommandQueue queue, ISecretVault vault, Ingestion.SourceHealth health, TimeProvider time) : IJobHandler
{
    public string Type => DataSourceJobs.TestType;

    public string Module => ModuleNames.Core;

    public int MaxAttempts => 1;

    public TimeSpan TimeLimit => TimeSpan.FromMinutes(5);

    public async Task<JsonNode?> RunAsync(IJobContext context, CancellationToken ct)
    {
        var payload = context.Payload!;
        if (payload["dataSourceId"] is { } sourceNode)
        {
            var id = Guid.Parse(sourceNode.GetValue<string>());
            await using var command = await session.CommandAsync(
                """
                select s.collector_id, s.secret_ref, s.kind, d.dns_name, coalesce(d.account_upn, f.account_upn), f.host, f.mode
                from core.data_sources s left join core.directory_domains d on d.data_source_id = s.id left join core.file_servers f on f.data_source_id = s.id
                where s.id = $1 and s.removed_at is null and (d.data_source_id is not null or f.data_source_id is not null)
                """, ct, id);
            await using var reader = await command.ExecuteReaderAsync(ct);
            if (!await reader.ReadAsync(ct))
            {
                throw new JobFailedException(DataSourceJobs.Problem(404, "not_found.data_source", "Not found", "This data source no longer exists."));
            }

            if (reader.IsDBNull(0))
            {
                throw new JobFailedException(DataSourceJobs.Problem(409, "conflict.state", "Conflict", "No collector reads this data source yet, so the connection cannot be tested."));
            }

            var collectorId = reader.GetGuid(0);
            Guid? secretRef = reader.IsDBNull(1) ? null : Guid.Parse(reader.GetString(1));
            var kind = reader.GetString(2);
            var connection = kind == "windows_file_server"
                ? new JsonObject { ["sourceKind"] = kind, ["host"] = reader.GetString(5), ["mode"] = reader.GetString(6), ["account"] = reader.IsDBNull(4) ? null : reader.GetString(4) }
                : new JsonObject { ["sourceKind"] = kind, ["domainName"] = reader.GetString(3), ["account"] = reader.GetString(4) };
            await reader.DisposeAsync();
            var test = await DataSourceJobs.RunTestAsync(queue, session, collectorId, id, connection, secretRef, ct);
            if (kind == "windows_file_server")
            {
                await session.BeginAsync(ct);
                await DataSourceJobs.RecordFileServerTestAsync(session, health, id, test, time.GetUtcNow(), ct);
                await session.CommitAsync(ct);
            }

            return test;
        }

        var reference = DataSourceJobs.CredentialRef(payload);
        try
        {
            return await DataSourceJobs.RunTestAsync(queue, session, Guid.Parse(payload["collectorId"]!.GetValue<string>()), null,
                DataSourceJobs.Connection(payload), reference, ct);
        }
        finally
        {
            if (reference is { } pending)
            {
                await vault.DeleteAsync(pending, CancellationToken.None);
            }
        }
    }
}

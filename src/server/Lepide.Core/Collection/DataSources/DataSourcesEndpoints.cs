using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Lepide.Contracts.Platform;
using Lepide.Core.Access;
using Lepide.Core.Collection.Ingestion;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

namespace Lepide.Core.Collection.DataSources;

public sealed record AuditOptions(bool? DirectoryChanges, bool? GroupPolicyChanges, bool? FailedLogons, bool? LogonsAndLogoffs);

/// <summary>How a file server is read (§4.2.2): <c>new</c> installs a collector on it; <c>existing</c> uses an enrolled collector.</summary>
public sealed record CollectorChoice(string? Mode, Guid? Id);

/// <summary>The create body of §4.2.2: <c>active_directory</c> fills the first fields, <c>windows_file_server</c> uses host, collector and policy.</summary>
public sealed record CreateDataSourceRequest(string? Kind, string? DomainName, string? Account, string? Password, Guid? CollectorId, AuditOptions? AuditOptions,
    bool? StartNow, string? Host = null, CollectorChoice? Collector = null, Guid? PolicyId = null);

public sealed record UpdateDataSourceRequest(string? Name, AuditOptions? AuditOptions, int? Version, Guid? PolicyId = null);

public sealed record UpdateControllerRequest(bool? Included, bool? Preferred, string? IpOverride, int? Version);

public sealed record JobAccepted(Guid JobId);

/// <summary>Data sources (core-collection.md §4.2). Active Directory in M2; the other kinds join with their connectors.</summary>
public static partial class DataSourcesEndpoints
{
    public const string CredentialPurpose = "data_source_credential";
    public static readonly TimeSpan PendingSecretLifetime = TimeSpan.FromHours(1);

    private static readonly Regex DnsName = new(@"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$", RegexOptions.CultureInvariant);
    private static readonly Regex UpnAccount = new(@"^[^@\\\s""/\[\]:;|=,+*?<>]{1,104}@[A-Za-z0-9.-]{1,253}$", RegexOptions.CultureInvariant);
    private static readonly Regex DownLevelAccount = new(@"^[A-Za-z0-9][A-Za-z0-9.-]{0,14}\\[^@\\\s""/\[\]:;|=,+*?<>]{1,104}$", RegexOptions.CultureInvariant);

    public static void Map(IEndpointRouteBuilder api)
    {
        var group = api.MapGroup("/data-sources").WithTags("Data sources");
        group.MapGet("/summary", SummaryAsync).RequirePermission(CorePermissions.DataSourcesView);
        group.MapGet("", ListAsync).RequirePermission(CorePermissions.DataSourcesView);
        group.MapGet("/{id:guid}", GetAsync).RequirePermission(CorePermissions.DataSourcesView);
        group.MapPost("", CreateAsync).RequirePermission(CorePermissions.DataSourcesManage)
            .Produces<JobAccepted>(StatusCodes.Status202Accepted);
        group.MapPost("/test-connection", TestNewAsync).RequirePermission(CorePermissions.DataSourcesManage).NoAuditEntry("changes nothing (core.md 9.11)").Produces<JobAccepted>(StatusCodes.Status202Accepted);
        group.MapPatch("/{id:guid}", UpdateAsync).RequirePermission(CorePermissions.DataSourcesManage);
        group.MapDelete("/{id:guid}", RemoveAsync).RequirePermission(CorePermissions.DataSourcesManage).Produces(StatusCodes.Status204NoContent);
        group.MapPost("/{id:guid}/test-connection", TestSavedAsync).RequirePermission(CorePermissions.DataSourcesManage).NoAuditEntry("changes nothing (core.md 9.11)").Produces<JobAccepted>(StatusCodes.Status202Accepted);
        group.MapPost("/{id:guid}/start", (Guid id, TenantSession session, Caller caller, CollectorConfigService configs, TimeProvider time, CancellationToken ct) => StartStopAsync(id, true, session, caller, configs, time, ct))
            .RequirePermission(CorePermissions.DataSourcesManage);
        group.MapPost("/{id:guid}/stop", (Guid id, TenantSession session, Caller caller, CollectorConfigService configs, TimeProvider time, CancellationToken ct) => StartStopAsync(id, false, session, caller, configs, time, ct))
            .RequirePermission(CorePermissions.DataSourcesManage);
        group.MapGet("/{id:guid}/domain-controllers", ControllersAsync).RequirePermission(CorePermissions.DataSourcesView);
        group.MapGet("/{id:guid}/shares", SharesAsync).RequirePermission(CorePermissions.DataSourcesView);
        group.MapPatch("/{id:guid}/domain-controllers/{controllerId:guid}", UpdateControllerAsync).RequirePermission(CorePermissions.DataSourcesManage);
        MapOperations(group);
    }

    private static IResult SourceNotFound() => AccessData.NotFound("not_found.data_source", "This data source no longer exists.");

    // ---- Reading ----

    private static async Task<IResult> SummaryAsync(TenantSession session, IEntitlements entitlements, CancellationToken ct)
    {
        var counts = new Dictionary<string, (long Configured, long Failed, long Degraded)>();
        await using (var command = await session.CommandAsync(
            """
            select kind, count(*), count(*) filter (where status = 'failed'), count(*) filter (where status = 'degraded')
            from core.data_sources where removed_at is null group by kind
            """, ct))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                counts[reader.GetString(0)] = (reader.GetInt64(1), reader.GetInt64(2), reader.GetInt64(3));
            }
        }

        var kinds = new JsonArray();
        foreach (var (kind, metric, available) in Kinds)
        {
            counts.TryGetValue(kind, out var c);
            var licensed = (await entitlements.CheckCanAddAsync(metric, ct)).Allowed || c.Configured > 0;
            kinds.Add(new JsonObject
            {
                ["kind"] = kind, ["available"] = available, ["licensed"] = licensed, ["configured"] = c.Configured, ["failed"] = c.Failed, ["degraded"] = c.Degraded,
            });
        }

        return Results.Text(new JsonObject { ["kinds"] = kinds }.ToJsonString(), "application/json");
    }

    /// <summary>The four kinds, their licence metric, and whether their connector is built yet.</summary>
    public static readonly (string Kind, string Metric, bool Available)[] Kinds =
    [
        ("active_directory", "active_directory_domains", true),
        ("windows_file_server", "windows_file_servers", true),
        ("entra_id", "entra_id_tenants", false),
        ("microsoft_365", "microsoft_365_tenants", false),
    ];

    private static async Task<IResult> ListAsync(TenantSession session, [FromQuery(Name = "filter[kind]")] string? kind,
        [FromQuery(Name = "filter[kind][in]")] string? kinds, [FromQuery(Name = "filter[status]")] string? status,
        [FromQuery(Name = "filter[collectorId]")] Guid? collectorId, CancellationToken ct)
    {
        string[]? kindList = null;
        if (!string.IsNullOrWhiteSpace(kinds))
        {
            kindList = kinds.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (kindList.FirstOrDefault(k => !Kinds.Any(x => x.Kind == k)) is { } unknown)
            {
                return ApiProblem.Create(StatusCodes.Status400BadRequest, "request.filter_value_invalid", "Bad request", $"There is no data source kind {unknown}.");
            }
        }

        var items = await DataSourceViews.ListAsync(session,
            " where s.removed_at is null and ($1::text is null or s.kind = $1) and ($2::text is null or s.status = $2) and ($3::uuid is null or s.collector_id = $3)"
            + " and ($4::text[] is null or s.kind = any($4))",
            [kind, status, collectorId, kindList], ct);
        var list = new JsonObject { ["items"] = new JsonArray(items.Cast<JsonNode>().ToArray()), ["nextCursor"] = null, ["total"] = items.Count };
        return Results.Text(list.ToJsonString(), "application/json");
    }

    private static async Task<IResult> GetAsync(Guid id, TenantSession session, CancellationToken ct) =>
        await DataSourceViews.GetAsync(session, id, ct) is { } source && !await RemovedAsync(session, id, ct)
            ? Results.Text(source.ToJsonString(), "application/json")
            : SourceNotFound();

    private static async Task<bool> RemovedAsync(TenantSession session, Guid id, CancellationToken ct) =>
        await session.ScalarAsync<bool?>("select removed_at is not null from core.data_sources where id = $1", ct, id) ?? true;

    // ---- Adding and testing ----

    /// <summary>The checks the server makes on an Active Directory body before anything is stored (the screen applies the same).</summary>
    private static async Task<Dictionary<string, string[]>> ValidateAsync(CreateDataSourceRequest body, TenantSession session, bool forCreate, CancellationToken ct)
    {
        if (body.Kind == "windows_file_server")
        {
            return await ValidateFileServerAsync(body, session, forCreate, ct);
        }

        var errors = new Dictionary<string, string[]>();
        if (body.Kind != "active_directory")
        {
            errors["kind"] = [body.Kind is "entra_id" or "microsoft_365"
                ? "This kind of data source is not available in this version yet."
                : "Choose a kind of data source."];
            return errors;
        }

        var domain = body.DomainName?.Trim().ToLowerInvariant() ?? "";
        if (!DnsName.IsMatch(domain))
        {
            errors["domainName"] = ["Enter the domain's DNS name, for example corp.example.com."];
        }

        var account = body.Account?.Trim() ?? "";
        if (!UpnAccount.IsMatch(account) && !DownLevelAccount.IsMatch(account))
        {
            errors["account"] = ["Enter the account as user@domain or DOMAIN\\user."];
        }

        if (string.IsNullOrEmpty(body.Password) || body.Password.Length > 256)
        {
            errors["password"] = ["Enter the account's password."];
        }

        if (body.CollectorId is not { } collectorId
            || await session.ScalarAsync<string>("select status from core.collectors where id = $1", ct, collectorId) is null or "revoked" or "pending")
        {
            errors["collectorId"] = ["Select an enrolled collector."];
        }

        if (forCreate && errors.Count == 0
            && await session.ScalarAsync<long>("select count(*) from core.data_sources where kind = 'active_directory' and lower(name) = $1 and removed_at is null", ct, domain) > 0)
        {
            errors["domainName"] = ["This domain is already a data source."];
        }

        return errors;
    }

    private static JsonObject OptionsJson(AuditOptions? options) => new()
    {
        ["directoryChanges"] = options?.DirectoryChanges ?? true,
        ["groupPolicyChanges"] = options?.GroupPolicyChanges ?? true,
        ["failedLogons"] = options?.FailedLogons ?? true,
        ["logonsAndLogoffs"] = options?.LogonsAndLogoffs ?? false,
    };

    private static JsonObject ActorJson(Caller caller)
    {
        var actor = caller.AsAuditActor();
        return new JsonObject { ["kind"] = actor.Kind, ["id"] = actor.Id?.ToString(), ["name"] = actor.Name };
    }

    private static async Task<IResult> CreateAsync(HttpContext http, CreateDataSourceRequest body, TenantSession session, IdempotencyStore idempotency, IEntitlements entitlements,
        ISecretVault vault, IJobScheduler scheduler, Caller caller, CancellationToken ct)
    {
        if (body.Kind == "windows_file_server")
        {
            return await CreateFileServerAsync(http, body, session, idempotency, entitlements, vault, scheduler, caller, ct);
        }

        var errors = await ValidateAsync(body, session, true, ct);
        if (errors.TryGetValue("domainName", out var domainErrors) && domainErrors[0].StartsWith("This domain is already", StringComparison.Ordinal))
        {
            return AccessData.Conflict("conflict.duplicate", "This domain is already a data source.");
        }

        if (errors.Count > 0)
        {
            return AccessData.Validation(errors);
        }

        var limit = await entitlements.CheckCanAddAsync("active_directory_domains", ct);
        if (!limit.Allowed)
        {
            return ApiProblem.Create(StatusCodes.Status403Forbidden, "forbidden.licence_limit", "Licence limit reached", limit.Detail ?? "Your licence does not cover another domain.");
        }

        await session.BeginAsync(ct);
        // The idempotency record is keyed on the body without its password (§9.15: the record never carries the secret).
        switch (await idempotency.BeginAsync(http, body with { Password = null }, ct))
        {
            case IdempotencyCheck.Refused refused:
                await session.RollbackAsync(ct);
                return refused.Answer;
            case IdempotencyCheck.Replay replay:
                await session.RollbackAsync(ct);
                return Results.Json(new JobAccepted(Guid.Parse(replay.ResourceId)), statusCode: StatusCodes.Status202Accepted);
        }

        var reference = await vault.StorePendingAsync(CredentialPurpose, Encoding.UTF8.GetBytes(body.Password!), PendingSecretLifetime, ct);
        var domain = body.DomainName!.Trim().ToLowerInvariant();
        var payload = new JsonObject
        {
            ["kind"] = "active_directory",
            ["name"] = domain,
            ["domainName"] = domain,
            ["account"] = body.Account!.Trim(),
            ["collectorId"] = body.CollectorId!.Value.ToString(),
            ["auditOptions"] = OptionsJson(body.AuditOptions),
            ["startNow"] = body.StartNow ?? true,
            ["credentialRef"] = reference.ToString(),
            ["actor"] = ActorJson(caller),
        };
        var jobId = await scheduler.EnqueueAsync(DataSourceJobs.CreateType, payload, null, ct);
        // The request is audited here (core.md §9.11: nothing but connection tests is exempt); the job audits the outcome as core.data_source.created.
        session.Append(new AuditEntry("core.data_source.add_requested", $"{caller.DisplayName} asked to add the data source {domain}", TargetKind: "data_source",
            TargetName: domain, Details: new JsonObject { ["jobId"] = jobId.ToString(), ["collectorId"] = body.CollectorId!.Value.ToString(), ["account"] = body.Account!.Trim() }));
        await idempotency.CompleteAsync("job", jobId.ToString(), ct);
        await session.CommitAsync(ct);
        return Results.Json(new JobAccepted(jobId), statusCode: StatusCodes.Status202Accepted);
    }

    private static async Task<IResult> TestNewAsync(CreateDataSourceRequest body, TenantSession session, ISecretVault vault, IJobScheduler scheduler, CancellationToken ct)
    {
        if (body.Kind == "windows_file_server")
        {
            return await TestNewFileServerAsync(body, session, vault, scheduler, ct);
        }

        var errors = await ValidateAsync(body, session, false, ct);
        if (errors.Count > 0)
        {
            return AccessData.Validation(errors);
        }

        var reference = await vault.StorePendingAsync(CredentialPurpose, Encoding.UTF8.GetBytes(body.Password!), PendingSecretLifetime, ct);
        var jobId = await scheduler.EnqueueAsync(DataSourceJobs.TestType, new JsonObject
        {
            ["kind"] = "active_directory",
            ["domainName"] = body.DomainName!.Trim().ToLowerInvariant(),
            ["account"] = body.Account!.Trim(),
            ["collectorId"] = body.CollectorId!.Value.ToString(),
            ["credentialRef"] = reference.ToString(),
            ["pending"] = true,
        }, null, ct);
        return Results.Json(new JobAccepted(jobId), statusCode: StatusCodes.Status202Accepted);
    }

    private static async Task<IResult> TestSavedAsync(Guid id, TenantSession session, IJobScheduler scheduler, CancellationToken ct)
    {
        if (await RemovedAsync(session, id, ct))
        {
            return SourceNotFound();
        }

        var jobId = await scheduler.EnqueueAsync(DataSourceJobs.TestType, new JsonObject { ["dataSourceId"] = id.ToString() }, $"test:{id}", ct);
        return Results.Json(new JobAccepted(jobId), statusCode: StatusCodes.Status202Accepted);
    }

    // ---- Changing ----

    private static async Task<IResult> UpdateAsync(Guid id, UpdateDataSourceRequest body, TenantSession session, CollectorConfigService configs, Caller caller, TimeProvider time,
        CancellationToken ct)
    {
        var name = body.Name?.Trim();
        if (name is { Length: 0 or > 255 })
        {
            return AccessData.Validation("name", "Enter a name of 1 to 255 characters.");
        }

        if (body.Version is null)
        {
            return AccessData.Validation("version", "Send the version you changed.");
        }

        await session.BeginAsync(ct);
        var current = await session.ScalarAsync<string>("select kind || ':' || version || ':' || name from core.data_sources where id = $1 and removed_at is null for update", ct, id);
        if (current is null)
        {
            await session.RollbackAsync(ct);
            return SourceNotFound();
        }

        var parts = current.Split(':', 3);
        if (body.PolicyId is { } policyId)
        {
            if (parts[0] != "windows_file_server")
            {
                await session.RollbackAsync(ct);
                return AccessData.Validation("policyId", "Only a file server has an audit policy.");
            }

            if (await session.ScalarAsync<bool?>("select true from core.file_audit_policies where id = $1", ct, policyId) is null)
            {
                await session.RollbackAsync(ct);
                return AccessData.Validation("policyId", "Choose an audit policy.");
            }
        }

        if (int.Parse(parts[1], System.Globalization.CultureInfo.InvariantCulture) != body.Version)
        {
            await session.RollbackAsync(ct);
            return AccessData.VersionConflict();
        }

        if (body.PolicyId is { } newPolicy)
        {
            await session.ExecuteAsync("update core.file_servers set policy_id = $2 where data_source_id = $1", ct, id, newPolicy);
        }

        try
        {
            await session.ExecuteAsync(
                """
                update core.data_sources set name = coalesce($2, name), audit_options = coalesce($3::jsonb, audit_options), updated_at = $4, version = version + 1
                where id = $1
                """, ct, id, name, body.AuditOptions is null ? null : OptionsJson(body.AuditOptions).ToJsonString(), time.GetUtcNow());
        }
        catch (Npgsql.PostgresException e) when (e.SqlState == Npgsql.PostgresErrorCodes.UniqueViolation)
        {
            await session.RollbackAsync(ct);
            return AccessData.Conflict("conflict.duplicate", "Another data source of this kind has this name.");
        }

        // §9.10 "Taking effect": the collector's next heartbeat sees a new entity tag and fetches the new filters and audit options.
        await configs.RefreshForSourceAsync(id, null, ct);

        var shown = name ?? parts[2];
        session.Append(new AuditEntry("core.data_source.updated", $"{caller.DisplayName} changed the data source {shown}", TargetKind: "data_source",
            TargetId: id.ToString(), TargetName: shown,
            Details: new JsonObject { ["name"] = name, ["auditOptions"] = body.AuditOptions is null ? null : OptionsJson(body.AuditOptions), ["policyId"] = body.PolicyId?.ToString() }));
        session.Publish("core.data_source.updated.v1", new { dataSourceId = id }, "data_source", id.ToString());
        await session.CommitAsync(ct);
        return await GetAsync(id, session, ct);
    }

    private static async Task<IResult> StartStopAsync(Guid id, bool start, TenantSession session, Caller caller, CollectorConfigService configs, TimeProvider time, CancellationToken ct)
    {
        await session.BeginAsync(ct);
        var row = await session.ScalarAsync<string>("select status || ':' || name from core.data_sources where id = $1 and removed_at is null for update", ct, id);
        if (row is null)
        {
            await session.RollbackAsync(ct);
            return SourceNotFound();
        }

        var (status, name) = (row[..row.IndexOf(':')], row[(row.IndexOf(':') + 1)..]);
        if (start == (status != "stopped"))
        {
            await session.RollbackAsync(ct);
            return AccessData.Conflict("conflict.state", start ? "This data source is already started." : "This data source is already stopped.");
        }

        var now = time.GetUtcNow();
        await session.ExecuteAsync(
            """
            update core.data_sources set status = $2, status_detail = null, stopped_at = case when $3 then null else $4 end,
                stopped_by = case when $3 then null else $5 end, updated_at = $4, version = version + 1
            where id = $1
            """, ct, id, start ? "configuring" : "stopped", start, now, caller.UserId);
        if (!start)
        {
            await new SourceHealth(session, time).ClearAllAsync(id, "stopped_by_user", ct);
        }

        await configs.RefreshForSourceAsync(id, null, ct);
        session.Append(new AuditEntry(start ? "core.data_source.started" : "core.data_source.stopped",
            $"{caller.DisplayName} {(start ? "started" : "stopped")} collection from {name}", TargetKind: "data_source", TargetId: id.ToString(), TargetName: name));
        session.Publish("core.data_source.status_changed.v1", new { dataSourceId = id, status = start ? "configuring" : "stopped", previous = status }, "data_source", id.ToString());
        await session.CommitAsync(ct);
        return await GetAsync(id, session, ct);
    }

    /// <summary>
    /// §4.2 <c>DELETE</c>: collection stops, the secret, checkpoints and detail rows go, the source's identities and resources are marked
    /// deleted and their edges closed. The row stays (marked removed) because they keep pointing at it; audit events stay until retention.
    /// </summary>
    private static async Task<IResult> RemoveAsync(Guid id, TenantSession session, ISecretVault vault, Caller caller, CollectorConfigService configs, TimeProvider time, CancellationToken ct)
    {
        await session.BeginAsync(ct);
        var row = await session.ScalarAsync<string>("select coalesce(secret_ref, '') || '|' || coalesce(collector_id::text, '') || '|' || name from core.data_sources where id = $1 and removed_at is null for update", ct, id);
        if (row is null)
        {
            await session.RollbackAsync(ct);
            return SourceNotFound();
        }

        var parts = row.Split('|', 3);
        var (secret, name) = (parts[0], parts[2]);
        Guid? collectorId = Guid.TryParse(parts[1], out var assigned) ? assigned : null;
        var now = time.GetUtcNow();
        // A collector installed for a removed file server is revoked; an unused install token is cancelled.
        await ReleaseAgentAsync(session, id, caller, now, ct);
        var identities = new List<Guid>();
        await using (var command = await session.CommandAsync("select id from core.identities where data_source_id = $1 and deleted_at is null", ct, id))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                identities.Add(reader.GetGuid(0));
            }
        }

        await Closure.RemoveIdentitiesAsync(session, identities, now, ct);
        await session.ExecuteAsync("update core.identities set deleted_at = $2 where data_source_id = $1 and deleted_at is null", ct, id, now);
        await session.ExecuteAsync("update core.resources set deleted_at = $2 where data_source_id = $1 and deleted_at is null", ct, id, now);
        await session.ExecuteAsync(
            """
            update core.edges set valid_to = $2 where valid_to is null
              and (from_id in (select id from core.identities where data_source_id = $1) or to_id in (select id from core.identities where data_source_id = $1)
                   or from_id in (select id from core.resources where data_source_id = $1) or to_id in (select id from core.resources where data_source_id = $1))
            """, ct, id, now);
        await session.ExecuteAsync("delete from core.collection_checkpoints where data_source_id = $1", ct, id);
        await session.ExecuteAsync("delete from core.domain_controllers where data_source_id = $1", ct, id);
        await session.ExecuteAsync("delete from core.directory_domains where data_source_id = $1", ct, id);
        await session.ExecuteAsync("delete from core.file_servers where data_source_id = $1", ct, id);
        await session.ExecuteAsync(
            """
            update core.data_sources set removed_at = $2, status = 'stopped', stopped_at = $2, stopped_by = $3, collector_id = null, secret_ref = null,
                updated_at = $2, version = version + 1
            where id = $1
            """, ct, id, now, caller.UserId);
        await configs.RefreshForSourceAsync(id, collectorId, ct);
        session.Append(new AuditEntry("core.data_source.removed", $"{caller.DisplayName} removed the data source {name}", TargetKind: "data_source",
            TargetId: id.ToString(), TargetName: name));
        session.Publish("core.data_source.removed.v1", new { dataSourceId = id }, "data_source", id.ToString());
        await session.CommitAsync(ct);

        if (Guid.TryParse(secret, out var reference))
        {
            await vault.DeleteAsync(reference, ct);
        }

        return Results.NoContent();
    }

    // ---- Domain controllers ----

    private static async Task<IResult> ControllersAsync(Guid id, TenantSession session, CancellationToken ct)
    {
        if (await RemovedAsync(session, id, ct))
        {
            return SourceNotFound();
        }

        var items = new JsonArray();
        await using var command = await session.CommandAsync(
            """
            select id, name, coalesce(ip_override, ip), ip_override is not null, site, collection_status, status_detail, preferred, included, is_pdc, read_only,
                   last_checked_at, version
            from core.domain_controllers where data_source_id = $1 order by lower(name)
            """, ct, id);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            items.Add(new JsonObject
            {
                ["id"] = reader.GetGuid(0).ToString(), ["name"] = reader.GetString(1), ["ip"] = reader.IsDBNull(2) ? null : reader.GetString(2),
                ["ipOverridden"] = reader.GetBoolean(3), ["site"] = reader.IsDBNull(4) ? null : reader.GetString(4), ["collectionStatus"] = reader.GetString(5),
                ["statusDetail"] = reader.IsDBNull(6) ? null : reader.GetString(6), ["preferred"] = reader.GetBoolean(7), ["included"] = reader.GetBoolean(8),
                ["isPdc"] = reader.GetBoolean(9), ["readOnly"] = reader.GetBoolean(10),
                ["lastCheckedAt"] = reader.IsDBNull(11) ? null : reader.GetFieldValue<DateTimeOffset>(11), ["version"] = reader.GetInt32(12),
            });
        }

        return Results.Text(new JsonObject { ["items"] = items, ["nextCursor"] = null, ["total"] = items.Count }.ToJsonString(), "application/json");
    }

    private static async Task<IResult> UpdateControllerAsync(Guid id, Guid controllerId, HttpContext http, TenantSession session, Caller caller, CollectorConfigService configs, TimeProvider time, CancellationToken ct)
    {
        // ipOverride distinguishes "absent" from null, so the body is read as JSON.
        JsonObject? body;
        try
        {
            body = await JsonNode.ParseAsync(http.Request.Body, cancellationToken: ct) as JsonObject;
        }
        catch (JsonException)
        {
            body = null;
        }

        if (body?["version"] is not JsonValue versionValue || !versionValue.TryGetValue<int>(out var version))
        {
            return AccessData.Validation("version", "Send the version you changed.");
        }

        if (body.ContainsKey("preferred") && body["preferred"]?.GetValueKind() != JsonValueKind.True)
        {
            return AccessData.Validation("preferred", "Preferred can only be set; choose another controller to move it.");
        }

        string? ipOverride = null;
        if (body.TryGetPropertyValue("ipOverride", out var ipNode) && ipNode is not null
            && (ipNode.GetValueKind() != JsonValueKind.String || !System.Net.IPAddress.TryParse(ipOverride = ipNode.GetValue<string>().Trim(), out _)))
        {
            return AccessData.Validation("ipOverride", "Enter an IPv4 or IPv6 address.");
        }

        await session.BeginAsync(ct);
        var row = await session.ScalarAsync<string>(
            "select c.version || '|' || c.name || '|' || s.name from core.domain_controllers c join core.data_sources s on s.id = c.data_source_id where c.id = $1 and c.data_source_id = $2 and s.removed_at is null for update of c",
            ct, controllerId, id);
        if (row is null)
        {
            await session.RollbackAsync(ct);
            return AccessData.NotFound("not_found.domain_controller", "This domain controller is no longer listed.");
        }

        var parts = row.Split('|', 3);
        if (int.Parse(parts[0], System.Globalization.CultureInfo.InvariantCulture) != version)
        {
            await session.RollbackAsync(ct);
            return AccessData.VersionConflict();
        }

        var now = time.GetUtcNow();
        if (body["included"]?.GetValueKind() is JsonValueKind.False
            && await session.ScalarAsync<long>("select count(*) from core.domain_controllers where data_source_id = $1 and included and id <> $2", ct, id, controllerId) == 0)
        {
            await session.RollbackAsync(ct);
            return AccessData.Conflict("conflict.last_controller", "A domain needs at least one included domain controller.");
        }

        if (body.ContainsKey("preferred"))
        {
            await session.ExecuteAsync("update core.domain_controllers set preferred = false, updated_at = $3, version = version + 1 where data_source_id = $1 and preferred and id <> $2",
                ct, id, controllerId, now);
        }

        await session.ExecuteAsync(
            """
            update core.domain_controllers set included = coalesce($3, included), preferred = preferred or $4, ip_override = case when $5 then $6 else ip_override end,
                collection_status = case when coalesce($3, included) then (case when collection_status = 'excluded' then 'unknown' else collection_status end) else 'excluded' end,
                updated_at = $7, version = version + 1
            where id = $1 and data_source_id = $2
            """, ct, controllerId, id, body["included"]?.GetValueKind() switch { JsonValueKind.True => true, JsonValueKind.False => false, _ => (bool?)null },
            body.ContainsKey("preferred"), body.ContainsKey("ipOverride"), ipOverride, now);
        await session.ExecuteAsync("update core.data_sources set updated_at = $2 where id = $1", ct, id, now);
        await configs.RefreshForSourceAsync(id, null, ct);
        session.Append(new AuditEntry("core.domain_controller.updated", $"{caller.DisplayName} changed the domain controller {parts[1]} of {parts[2]}",
            TargetKind: "domain_controller", TargetId: controllerId.ToString(), TargetName: parts[1], Details: body.DeepClone().AsObject()));
        await session.CommitAsync(ct);
        return await ControllersAsync(id, session, ct);
    }
}

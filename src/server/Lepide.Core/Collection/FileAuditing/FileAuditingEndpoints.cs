using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Core.Access;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Lepide.Core.Collection.FileAuditing;

public sealed record FileAuditPolicyRequest(string? Name, string? Description, Guid[]? FileServerIds, int? Version);

public sealed record FileAuditRuleRequest(string? Name, Guid? PolicyId, string? Action, string[]? Paths, string[]? FileTypes, string[]? Operations, string[]? Processes,
    string? UsersMode, Guid[]? UserGroupIds, bool? Enabled, int? Version);

public sealed record FileAuditUserGroupRequest(string? Name, string? Description, Guid[]? MemberIdentityIds, int? Version);

/// <summary>
/// File-server audit policies, rules and user groups (core-collection.md §4.3, §9.10). Every save changes the configuration entity tag of the
/// collectors whose file servers the change concerns, so they fetch the new filters at their next heartbeat.
/// </summary>
public static class FileAuditingEndpoints
{
    public const int MaxRuleUsers = 5_000;
    public static readonly string[] Operations = ["read", "create", "modify", "delete", "rename", "move", "permission_change", "owner_change"];

    public static void Map(IEndpointRouteBuilder api)
    {
        var policies = api.MapGroup("/file-audit-policies").WithTags("File auditing");
        policies.MapGet("", ListPoliciesAsync).RequirePermission(CorePermissions.FileAuditingView);
        policies.MapPost("", CreatePolicyAsync).RequirePermission(CorePermissions.FileAuditingManage);
        policies.MapGet("/{id:guid}", GetPolicyAsync).RequirePermission(CorePermissions.FileAuditingView);
        policies.MapPut("/{id:guid}", UpdatePolicyAsync).RequirePermission(CorePermissions.FileAuditingManage);
        policies.MapDelete("/{id:guid}", DeletePolicyAsync).RequirePermission(CorePermissions.FileAuditingManage).Produces(StatusCodes.Status204NoContent);

        var rules = api.MapGroup("/file-audit-rules").WithTags("File auditing");
        rules.MapGet("", ListRulesAsync).RequirePermission(CorePermissions.FileAuditingView);
        rules.MapPost("", CreateRuleAsync).RequirePermission(CorePermissions.FileAuditingManage);
        rules.MapGet("/{id:guid}", GetRuleAsync).RequirePermission(CorePermissions.FileAuditingView);
        rules.MapPut("/{id:guid}", UpdateRuleAsync).RequirePermission(CorePermissions.FileAuditingManage);
        rules.MapDelete("/{id:guid}", DeleteRuleAsync).RequirePermission(CorePermissions.FileAuditingManage).Produces(StatusCodes.Status204NoContent);
        rules.MapPost("/{id:guid}/enable", (Guid id, TenantSession session, CollectorConfigService configs, Caller caller, TimeProvider time, CancellationToken ct) =>
            SwitchRuleAsync(id, true, session, configs, caller, time, ct)).RequirePermission(CorePermissions.FileAuditingManage);
        rules.MapPost("/{id:guid}/disable", (Guid id, TenantSession session, CollectorConfigService configs, Caller caller, TimeProvider time, CancellationToken ct) =>
            SwitchRuleAsync(id, false, session, configs, caller, time, ct)).RequirePermission(CorePermissions.FileAuditingManage);

        var groups = api.MapGroup("/file-audit-user-groups").WithTags("File auditing");
        groups.MapGet("", ListGroupsAsync).RequirePermission(CorePermissions.FileAuditingView);
        groups.MapPost("", CreateGroupAsync).RequirePermission(CorePermissions.FileAuditingManage);
        groups.MapGet("/{id:guid}", GetGroupAsync).RequirePermission(CorePermissions.FileAuditingView);
        groups.MapPut("/{id:guid}", UpdateGroupAsync).RequirePermission(CorePermissions.FileAuditingManage);
        groups.MapDelete("/{id:guid}", DeleteGroupAsync).RequirePermission(CorePermissions.FileAuditingManage).Produces(StatusCodes.Status204NoContent);
    }

    private static IResult Json(JsonNode node, int status = StatusCodes.Status200OK) => Results.Text(node.ToJsonString(), "application/json", Encoding.UTF8, status);

    private static IResult List(List<JsonObject> items) =>
        Json(new JsonObject { ["items"] = new JsonArray(items.Cast<JsonNode>().ToArray()), ["nextCursor"] = null, ["total"] = items.Count });

    private static IResult PolicyNotFound() => AccessData.NotFound("not_found.file_audit_policy", "This policy no longer exists.");

    private static IResult RuleNotFound() => AccessData.NotFound("not_found.file_audit_rule", "This rule no longer exists.");

    private static IResult GroupNotFound() => AccessData.NotFound("not_found.file_audit_user_group", "This user group no longer exists.");

    private static string? Name(string? value, string message, Dictionary<string, string[]> errors)
    {
        var name = value?.Trim() ?? "";
        if (name.Length is 0 or > 100)
        {
            errors["name"] = [message];
            return null;
        }

        return name;
    }

    private static string? Description(string? value, Dictionary<string, string[]> errors)
    {
        var description = string.IsNullOrWhiteSpace(value) ? null : value.Trim();
        if (description is { Length: > 500 })
        {
            errors["description"] = ["Enter up to 500 characters."];
        }

        return description;
    }

    /// <summary>The policies of the file servers a user group's rules belong to, or a rule's or policy's own.</summary>
    private static async Task<Guid[]> PoliciesOfGroupAsync(TenantSession session, Guid groupId, CancellationToken ct) =>
        await IdsAsync(session, "select distinct r.policy_id from core.file_audit_rules r join core.file_audit_rule_user_groups g on g.rule_id = r.id where g.group_id = $1", ct, groupId);

    private static async Task<Guid[]> IdsAsync(TenantSession session, string sql, CancellationToken ct, params object?[] values)
    {
        var ids = new List<Guid>();
        await using var command = await session.CommandAsync(sql, ct, values);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            ids.Add(reader.GetGuid(0));
        }

        return [.. ids];
    }

    // ---- Policies ----

    private const string PolicySelect = """
        select p.id, p.name, p.description, p.built_in_key is not null, p.version,
               (select count(*) from core.file_audit_rules r where r.policy_id = p.id),
               coalesce((select json_agg(json_build_object('id', s.id, 'name', s.name) order by lower(s.name)) from core.file_servers f
                         join core.data_sources s on s.id = f.data_source_id where f.policy_id = p.id and s.removed_at is null), '[]')::text
        from core.file_audit_policies p
        """;

    private static async Task<List<JsonObject>> PoliciesAsync(TenantSession session, string where, object?[] values, CancellationToken ct)
    {
        var items = new List<JsonObject>();
        await using var command = await session.CommandAsync(PolicySelect + where + " order by p.built_in_key is null, lower(p.name)", ct, values);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            items.Add(new JsonObject
            {
                ["id"] = reader.GetGuid(0).ToString(), ["name"] = reader.GetString(1), ["description"] = reader.IsDBNull(2) ? null : reader.GetString(2),
                ["builtIn"] = reader.GetBoolean(3), ["ruleCount"] = reader.GetInt64(5), ["fileServers"] = JsonNode.Parse(reader.GetString(6)), ["version"] = reader.GetInt32(4),
            });
        }

        return items;
    }

    private static async Task<IResult> ListPoliciesAsync(TenantSession session, CancellationToken ct) => List(await PoliciesAsync(session, "", [], ct));

    private static async Task<IResult> GetPolicyAsync(Guid id, TenantSession session, CancellationToken ct) =>
        (await PoliciesAsync(session, " where p.id = $1", [id], ct)).SingleOrDefault() is { } item ? Json(item) : PolicyNotFound();

    private static async Task<(string? Name, string? Description, Guid[] Servers, Dictionary<string, string[]> Errors)> ValidatePolicyAsync(FileAuditPolicyRequest body,
        TenantSession session, Guid? self, CancellationToken ct)
    {
        var errors = new Dictionary<string, string[]>();
        var name = Name(body.Name, "Enter a name for the policy.", errors);
        var description = Description(body.Description, errors);
        var servers = (body.FileServerIds ?? []).Distinct().ToArray();
        if (servers.Length > 0 && await session.ScalarAsync<long>(
                "select count(*) from core.data_sources where id = any($1) and kind = 'windows_file_server' and removed_at is null", ct, servers) != servers.Length)
        {
            errors["fileServerIds"] = ["Choose file servers from the list."];
        }

        if (name is not null && await session.ScalarAsync<bool?>("select true from core.file_audit_policies where lower(name) = lower($1) and id <> $2", ct, name, self ?? Guid.Empty) is true)
        {
            errors["name"] = ["A policy with this name already exists."];
        }

        return (name, description, servers, errors);
    }

    private static IResult Refused(Dictionary<string, string[]> errors, string duplicate) =>
        errors.TryGetValue("name", out var nameErrors) && nameErrors[0] == duplicate
            ? AccessData.Conflict("conflict.duplicate", duplicate)
            : AccessData.Validation(errors);

    private static async Task<IResult> CreatePolicyAsync(FileAuditPolicyRequest body, TenantSession session, CollectorConfigService configs, Caller caller, TimeProvider time,
        CancellationToken ct)
    {
        await session.BeginAsync(ct);
        var (name, description, servers, errors) = await ValidatePolicyAsync(body, session, null, ct);
        if (errors.Count > 0)
        {
            await session.RollbackAsync(ct);
            return Refused(errors, "A policy with this name already exists.");
        }

        var now = time.GetUtcNow();
        var id = Guid.CreateVersion7(now);
        var previous = await IdsAsync(session, "select distinct policy_id from core.file_servers where data_source_id = any($1)", ct, servers);
        await session.ExecuteAsync("insert into core.file_audit_policies (id, name, description, created_at, updated_at) values ($1, $2, $3, $4, $4)", ct, id, name, description, now);
        await session.ExecuteAsync("update core.file_servers set policy_id = $2 where data_source_id = any($1)", ct, servers, id);
        session.Append(new AuditEntry("core.file_audit_policy.created", $"{caller.DisplayName} added the file audit policy {name}", TargetKind: "file_audit_policy",
            TargetId: id.ToString(), TargetName: name, Details: new JsonObject { ["fileServerIds"] = new JsonArray(servers.Select(s => (JsonNode)s.ToString()).ToArray()) }));
        await configs.RefreshForPoliciesAsync([id, .. previous], ct);
        await session.CommitAsync(ct);
        return Json((await PoliciesAsync(session, " where p.id = $1", [id], ct))[0], StatusCodes.Status201Created);
    }

    private static async Task<IResult> UpdatePolicyAsync(Guid id, FileAuditPolicyRequest body, TenantSession session, CollectorConfigService configs, Caller caller,
        TimeProvider time, CancellationToken ct)
    {
        await session.BeginAsync(ct);
        var row = await session.ScalarAsync<string>("select (built_in_key is not null)::text || '|' || version from core.file_audit_policies where id = $1 for update", ct, id);
        if (row is null)
        {
            await session.RollbackAsync(ct);
            return PolicyNotFound();
        }

        if (row.StartsWith("true", StringComparison.Ordinal))
        {
            await session.RollbackAsync(ct);
            return AccessData.Conflict("conflict.built_in", "The built-in policy cannot be changed.");
        }

        if (body.Version is null || int.Parse(row.Split('|')[1], CultureInfo.InvariantCulture) != body.Version)
        {
            await session.RollbackAsync(ct);
            return AccessData.VersionConflict();
        }

        var (name, description, servers, errors) = await ValidatePolicyAsync(body, session, id, ct);
        if (errors.Count > 0)
        {
            await session.RollbackAsync(ct);
            return Refused(errors, "A policy with this name already exists.");
        }

        var now = time.GetUtcNow();
        var previous = await IdsAsync(session, "select distinct policy_id from core.file_servers where data_source_id = any($1)", ct, servers);
        // A file server taken out of the list returns to "Audit all" (screen §2.2).
        await session.ExecuteAsync(
            """
            update core.file_servers set policy_id = (select id from core.file_audit_policies where built_in_key = 'audit_all')
            where policy_id = $1 and not (data_source_id = any($2))
            """, ct, id, servers);
        await session.ExecuteAsync("update core.file_servers set policy_id = $2 where data_source_id = any($1)", ct, servers, id);
        await session.ExecuteAsync("update core.file_audit_policies set name = $2, description = $3, updated_at = $4, version = version + 1 where id = $1", ct, id, name, description, now);
        session.Append(new AuditEntry("core.file_audit_policy.updated", $"{caller.DisplayName} changed the file audit policy {name}", TargetKind: "file_audit_policy",
            TargetId: id.ToString(), TargetName: name, Details: new JsonObject { ["fileServerIds"] = new JsonArray(servers.Select(s => (JsonNode)s.ToString()).ToArray()) }));
        var auditAll = await session.ScalarAsync<Guid>("select id from core.file_audit_policies where built_in_key = 'audit_all'", ct);
        await configs.RefreshForPoliciesAsync([id, auditAll, .. previous], ct);
        await session.CommitAsync(ct);
        return Json((await PoliciesAsync(session, " where p.id = $1", [id], ct))[0]);
    }

    private static async Task<IResult> DeletePolicyAsync(Guid id, TenantSession session, Caller caller, CancellationToken ct)
    {
        await session.BeginAsync(ct);
        var row = await session.ScalarAsync<string>("select (built_in_key is not null)::text || '|' || name from core.file_audit_policies where id = $1 for update", ct, id);
        if (row is null)
        {
            await session.RollbackAsync(ct);
            return PolicyNotFound();
        }

        if (row.StartsWith("true", StringComparison.Ordinal))
        {
            await session.RollbackAsync(ct);
            return AccessData.Conflict("conflict.built_in", "The built-in policy cannot be removed.");
        }

        if (await session.ScalarAsync<bool?>(
                "select true from core.file_servers f join core.data_sources s on s.id = f.data_source_id where f.policy_id = $1 and s.removed_at is null limit 1", ct, id) is true)
        {
            await session.RollbackAsync(ct);
            return AccessData.Conflict("conflict.policy_in_use", "Assign its file servers to another policy first.");
        }

        var name = row.Split('|', 2)[1];
        // A removed file server still points at its policy; it goes to "Audit all" so the policy can go.
        await session.ExecuteAsync("update core.file_servers set policy_id = (select id from core.file_audit_policies where built_in_key = 'audit_all') where policy_id = $1", ct, id);
        var rules = await session.ScalarAsync<long>("select count(*) from core.file_audit_rules where policy_id = $1", ct, id);
        await session.ExecuteAsync("delete from core.file_audit_policies where id = $1", ct, id);
        session.Append(new AuditEntry("core.file_audit_policy.removed", $"{caller.DisplayName} removed the file audit policy {name} and its {rules} rules",
            TargetKind: "file_audit_policy", TargetId: id.ToString(), TargetName: name, Details: new JsonObject { ["ruleCount"] = rules }));
        await session.CommitAsync(ct);
        return Results.NoContent();
    }

    // ---- Rules ----

    private const string RuleSelect = """
        select r.id, r.name, r.action, r.paths, r.file_types, r.operations, r.processes, r.users_mode, r.enabled, r.built_in_key is not null, r.version, p.id, p.name,
               coalesce((select json_agg(json_build_object('id', g.id, 'name', g.name) order by lower(g.name)) from core.file_audit_rule_user_groups x
                         join core.file_audit_user_groups g on g.id = x.group_id where x.rule_id = r.id), '[]')::text
        from core.file_audit_rules r join core.file_audit_policies p on p.id = r.policy_id
        """;

    /// <summary>§9.10 rule summary: action · paths · file types · operations [· processes], cut to 200 characters.</summary>
    public static string Summary(string action, string[] paths, string[] fileTypes, string[] operations, string[] processes)
    {
        static string Part(string[] values, string all) => values.Length == 0 ? all : string.Join(", ", values);
        var summary = $"{(action == "include" ? "Include" : "Exclude")} · {Part(paths, "All paths")} · {Part(fileTypes, "All file types")} · {Part(operations, "All operations")}";
        if (processes.Length > 0)
        {
            summary += " · " + string.Join(", ", processes);
        }

        return summary.Length <= 200 ? summary : summary[..199] + "…";
    }

    private static async Task<List<JsonObject>> RulesAsync(TenantSession session, string where, object?[] values, CancellationToken ct)
    {
        var items = new List<JsonObject>();
        await using var command = await session.CommandAsync(RuleSelect + where + " order by r.built_in_key is null, lower(r.name)", ct, values);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            var (action, paths, fileTypes, operations, processes) =
                (reader.GetString(2), reader.GetFieldValue<string[]>(3), reader.GetFieldValue<string[]>(4), reader.GetFieldValue<string[]>(5), reader.GetFieldValue<string[]>(6));
            static JsonArray Array(string[] values) => new(values.Select(v => (JsonNode)v).ToArray());
            items.Add(new JsonObject
            {
                ["id"] = reader.GetGuid(0).ToString(), ["name"] = reader.GetString(1), ["summary"] = Summary(action, paths, fileTypes, operations, processes),
                ["policy"] = new JsonObject { ["id"] = reader.GetGuid(11).ToString(), ["name"] = reader.GetString(12) }, ["action"] = action,
                ["paths"] = Array(paths), ["fileTypes"] = Array(fileTypes), ["operations"] = Array(operations), ["processes"] = Array(processes),
                ["usersMode"] = reader.GetString(7), ["userGroups"] = JsonNode.Parse(reader.GetString(13)), ["enabled"] = reader.GetBoolean(8),
                ["builtIn"] = reader.GetBoolean(9), ["version"] = reader.GetInt32(10),
            });
        }

        return items;
    }

    private static async Task<IResult> ListRulesAsync(TenantSession session, CancellationToken ct) => List(await RulesAsync(session, "", [], ct));

    private static async Task<IResult> GetRuleAsync(Guid id, TenantSession session, CancellationToken ct) =>
        (await RulesAsync(session, " where r.id = $1", [id], ct)).SingleOrDefault() is { } item ? Json(item) : RuleNotFound();

    private static string[] Clean(string[]? values) => (values ?? []).Select(v => v?.Trim() ?? "").Where(v => v.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

    private sealed record ValidRule(string Name, Guid PolicyId, string Action, string[] Paths, string[] FileTypes, string[] Operations, string[] Processes, string UsersMode,
        Guid[] Groups, bool Enabled);

    /// <summary>The rule rules of screen §2.1 and §9.10. A built-in target policy answers 409; a duplicate name answers 409.</summary>
    private static async Task<(ValidRule? Rule, IResult? Refusal)> ValidateRuleAsync(FileAuditRuleRequest body, TenantSession session, Guid? self, CancellationToken ct)
    {
        var errors = new Dictionary<string, string[]>();
        var name = Name(body.Name, "Enter a name for the rule.", errors);
        string? builtIn = null;
        if (body.PolicyId is not { } policyId
            || (builtIn = await session.ScalarAsync<string>("select (built_in_key is not null)::text from core.file_audit_policies where id = $1", ct, policyId)) is null)
        {
            errors["policyId"] = ["Choose a policy."];
        }

        var action = body.Action;
        if (action is not ("include" or "exclude"))
        {
            errors["action"] = ["Choose include or exclude."];
        }

        var paths = Clean(body.Paths);
        if (paths.Length > 100 || paths.Any(p => !p.StartsWith(@"\\", StringComparison.Ordinal) || p.Length > 1024))
        {
            errors["paths"] = [@"Each path must start with \\, for example \\fs01\Finance\*."];
        }

        var fileTypes = Clean(body.FileTypes);
        if (fileTypes.Length > 50 || fileTypes.Any(p => p.Length > 100 || p.IndexOfAny(['\\', '/']) >= 0))
        {
            errors["fileTypes"] = ["Enter file name patterns such as *.tmp, separated by commas."];
        }

        var processes = Clean(body.Processes);
        if (processes.Length > 50 || processes.Any(p => p.Length > 100 || p.IndexOfAny(['\\', '/', ':']) >= 0))
        {
            errors["processes"] = ["Enter program file names such as backup.exe, separated by commas."];
        }

        var operations = Clean(body.Operations).Select(o => o.ToLowerInvariant()).ToArray();
        if (operations.Any(o => !Operations.Contains(o)))
        {
            errors["operations"] = ["Choose read, create, modify, delete, rename, move, permission_change or owner_change."];
        }
        else
        {
            operations = [.. Operations.Where(operations.Contains)];
        }

        var usersMode = body.UsersMode ?? "all";
        var groups = (body.UserGroupIds ?? []).Distinct().ToArray();
        if (usersMode is not ("all" or "selected"))
        {
            errors["usersMode"] = ["Choose all users or selected user groups."];
        }
        else if (usersMode == "all")
        {
            groups = [];
        }
        else if (groups.Length == 0)
        {
            errors["userGroupIds"] = ["Choose at least one user group."];
        }
        else if (await session.ScalarAsync<long>("select count(*) from core.file_audit_user_groups where id = any($1)", ct, groups) != groups.Length)
        {
            errors["userGroupIds"] = ["Choose user groups from the list."];
        }

        if (action == "exclude" && paths.Length == 0 && fileTypes.Length == 0 && processes.Length == 0 && operations.Length == 0 && usersMode == "all" && !errors.ContainsKey("paths"))
        {
            errors["paths"] = ["An exclude rule needs at least one path, file type, process, operation or user group. Without one it would stop all auditing."];
        }

        if (!errors.ContainsKey("userGroupIds") && groups.Length > 0 && await CollectorConfigService.CountUsersAsync(session, groups, ct) > MaxRuleUsers)
        {
            errors["userGroupIds"] = ["This rule would cover more than 5,000 users. Use 'All users' or smaller groups."];
        }

        if (errors.Count > 0)
        {
            return (null, AccessData.Validation(errors));
        }

        if (builtIn == "true")
        {
            return (null, AccessData.Conflict("conflict.built_in", "Rules cannot be added to the built-in policy."));
        }

        if (await session.ScalarAsync<bool?>("select true from core.file_audit_rules where lower(name) = lower($1) and id <> $2", ct, name, self ?? Guid.Empty) is true)
        {
            return (null, AccessData.Conflict("conflict.duplicate", "A rule with this name already exists."));
        }

        return (new ValidRule(name!, body.PolicyId!.Value, action!, paths, fileTypes, operations, processes, usersMode, groups, body.Enabled ?? true), null);
    }

    private static JsonObject RuleDetails(ValidRule rule) => new()
    {
        ["policyId"] = rule.PolicyId.ToString(), ["action"] = rule.Action, ["paths"] = new JsonArray(rule.Paths.Select(p => (JsonNode)p).ToArray()),
        ["fileTypes"] = new JsonArray(rule.FileTypes.Select(p => (JsonNode)p).ToArray()), ["operations"] = new JsonArray(rule.Operations.Select(p => (JsonNode)p).ToArray()),
        ["processes"] = new JsonArray(rule.Processes.Select(p => (JsonNode)p).ToArray()), ["usersMode"] = rule.UsersMode,
        ["userGroupIds"] = new JsonArray(rule.Groups.Select(g => (JsonNode)g.ToString()).ToArray()), ["enabled"] = rule.Enabled,
    };

    private static async Task WriteGroupsAsync(TenantSession session, Guid ruleId, Guid[] groups, CancellationToken ct)
    {
        await session.ExecuteAsync("delete from core.file_audit_rule_user_groups where rule_id = $1", ct, ruleId);
        await session.ExecuteAsync("insert into core.file_audit_rule_user_groups (rule_id, group_id) select $1, unnest($2::uuid[])", ct, ruleId, groups);
    }

    private static async Task<IResult> CreateRuleAsync(FileAuditRuleRequest body, TenantSession session, CollectorConfigService configs, Caller caller, TimeProvider time,
        CancellationToken ct)
    {
        await session.BeginAsync(ct);
        var (rule, refusal) = await ValidateRuleAsync(body, session, null, ct);
        if (rule is null)
        {
            await session.RollbackAsync(ct);
            return refusal!;
        }

        var now = time.GetUtcNow();
        var id = Guid.CreateVersion7(now);
        await session.ExecuteAsync(
            """
            insert into core.file_audit_rules (id, policy_id, name, action, paths, file_types, operations, processes, users_mode, enabled, created_at, updated_at)
            values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11)
            """, ct, id, rule.PolicyId, rule.Name, rule.Action, rule.Paths, rule.FileTypes, rule.Operations, rule.Processes, rule.UsersMode, rule.Enabled, now);
        await WriteGroupsAsync(session, id, rule.Groups, ct);
        session.Append(new AuditEntry("core.file_audit_rule.created", $"{caller.DisplayName} added the file audit rule {rule.Name}", TargetKind: "file_audit_rule",
            TargetId: id.ToString(), TargetName: rule.Name, Details: RuleDetails(rule)));
        await configs.RefreshForPoliciesAsync([rule.PolicyId], ct);
        await session.CommitAsync(ct);
        return Json((await RulesAsync(session, " where r.id = $1", [id], ct))[0], StatusCodes.Status201Created);
    }

    private static async Task<IResult> UpdateRuleAsync(Guid id, FileAuditRuleRequest body, TenantSession session, CollectorConfigService configs, Caller caller,
        TimeProvider time, CancellationToken ct)
    {
        await session.BeginAsync(ct);
        var row = await session.ScalarAsync<string>("select (built_in_key is not null)::text || '|' || version || '|' || policy_id from core.file_audit_rules where id = $1 for update", ct, id);
        if (row is null)
        {
            await session.RollbackAsync(ct);
            return RuleNotFound();
        }

        var parts = row.Split('|');
        if (parts[0] == "true")
        {
            await session.RollbackAsync(ct);
            return AccessData.Conflict("conflict.built_in", "A built-in rule can be enabled or disabled only.");
        }

        if (body.Version is null || int.Parse(parts[1], CultureInfo.InvariantCulture) != body.Version)
        {
            await session.RollbackAsync(ct);
            return AccessData.VersionConflict();
        }

        var (rule, refusal) = await ValidateRuleAsync(body, session, id, ct);
        if (rule is null)
        {
            await session.RollbackAsync(ct);
            return refusal!;
        }

        await session.ExecuteAsync(
            """
            update core.file_audit_rules set policy_id = $2, name = $3, action = $4, paths = $5, file_types = $6, operations = $7, processes = $8, users_mode = $9,
                enabled = $10, updated_at = $11, version = version + 1
            where id = $1
            """, ct, id, rule.PolicyId, rule.Name, rule.Action, rule.Paths, rule.FileTypes, rule.Operations, rule.Processes, rule.UsersMode, rule.Enabled, time.GetUtcNow());
        await WriteGroupsAsync(session, id, rule.Groups, ct);
        session.Append(new AuditEntry("core.file_audit_rule.updated", $"{caller.DisplayName} changed the file audit rule {rule.Name}", TargetKind: "file_audit_rule",
            TargetId: id.ToString(), TargetName: rule.Name, Details: RuleDetails(rule)));
        await configs.RefreshForPoliciesAsync([rule.PolicyId, Guid.Parse(parts[2])], ct);
        await session.CommitAsync(ct);
        return Json((await RulesAsync(session, " where r.id = $1", [id], ct))[0]);
    }

    private static async Task<IResult> DeleteRuleAsync(Guid id, TenantSession session, CollectorConfigService configs, Caller caller, CancellationToken ct)
    {
        await session.BeginAsync(ct);
        var row = await session.ScalarAsync<string>("select (built_in_key is not null)::text || '|' || policy_id || '|' || name from core.file_audit_rules where id = $1 for update", ct, id);
        if (row is null)
        {
            await session.RollbackAsync(ct);
            return RuleNotFound();
        }

        var parts = row.Split('|', 3);
        if (parts[0] == "true")
        {
            await session.RollbackAsync(ct);
            return AccessData.Conflict("conflict.built_in", "A built-in rule can be enabled or disabled only.");
        }

        await session.ExecuteAsync("delete from core.file_audit_rules where id = $1", ct, id);
        session.Append(new AuditEntry("core.file_audit_rule.removed", $"{caller.DisplayName} removed the file audit rule {parts[2]}", TargetKind: "file_audit_rule",
            TargetId: id.ToString(), TargetName: parts[2]));
        await configs.RefreshForPoliciesAsync([Guid.Parse(parts[1])], ct);
        await session.CommitAsync(ct);
        return Results.NoContent();
    }

    private static async Task<IResult> SwitchRuleAsync(Guid id, bool enable, TenantSession session, CollectorConfigService configs, Caller caller, TimeProvider time,
        CancellationToken ct)
    {
        await session.BeginAsync(ct);
        var row = await session.ScalarAsync<string>("select policy_id || '|' || name from core.file_audit_rules where id = $1 for update", ct, id);
        if (row is null)
        {
            await session.RollbackAsync(ct);
            return RuleNotFound();
        }

        var parts = row.Split('|', 2);
        await session.ExecuteAsync("update core.file_audit_rules set enabled = $2, updated_at = $3, version = version + 1 where id = $1 and enabled <> $2", ct, id, enable, time.GetUtcNow());
        session.Append(new AuditEntry(enable ? "core.file_audit_rule.enabled" : "core.file_audit_rule.disabled",
            $"{caller.DisplayName} {(enable ? "enabled" : "disabled")} the file audit rule {parts[1]}", TargetKind: "file_audit_rule", TargetId: id.ToString(), TargetName: parts[1]));
        await configs.RefreshForPoliciesAsync([Guid.Parse(parts[0])], ct);
        await session.CommitAsync(ct);
        return Json((await RulesAsync(session, " where r.id = $1", [id], ct))[0]);
    }

    // ---- User groups ----

    private const string GroupSelect = """
        select g.id, g.name, g.description, g.version,
               coalesce((select json_agg(json_build_object('id', r.id, 'name', r.name) order by lower(r.name)) from core.file_audit_rule_user_groups x
                         join core.file_audit_rules r on r.id = x.rule_id where x.group_id = g.id), '[]')::text,
               coalesce((select json_agg(json_build_object(
                                   'identityId', i.id, 'name', i.name, 'displayName', i.display_name,
                                   'account', coalesce(case when f.host is not null then upper(split_part(f.host, '.', 1))
                                                            when d.dns_name is not null then coalesce(d.netbios_name, upper(split_part(d.dns_name, '.', 1))) end
                                                       || '\', '') || i.name,
                                   'origin', coalesce(f.host, d.dns_name, s.name, 'Built-in'),
                                   'userType', case when i.kind = 'group' then case when f.host is not null then 'local_group' else 'domain_group' end
                                                    when f.host is not null or coalesce((i.attributes ->> 'local')::bool, false) then 'local_user'
                                                    else 'domain_user' end,
                                   'deleted', i.deleted_at is not null) order by lower(coalesce(i.display_name, i.name)))
                         from core.file_audit_user_group_members m join core.identities i on i.id = m.identity_id
                         left join core.data_sources s on s.id = i.data_source_id
                         left join core.directory_domains d on d.data_source_id = i.data_source_id
                         left join core.file_servers f on f.data_source_id = i.data_source_id
                         where m.group_id = g.id), '[]')::text
        from core.file_audit_user_groups g
        """;

    private static async Task<List<JsonObject>> GroupsAsync(TenantSession session, string where, object?[] values, CancellationToken ct)
    {
        var items = new List<JsonObject>();
        await using var command = await session.CommandAsync(GroupSelect + where + " order by lower(g.name)", ct, values);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            items.Add(new JsonObject
            {
                ["id"] = reader.GetGuid(0).ToString(), ["name"] = reader.GetString(1), ["description"] = reader.IsDBNull(2) ? null : reader.GetString(2),
                ["usedByRules"] = JsonNode.Parse(reader.GetString(4)), ["members"] = JsonNode.Parse(reader.GetString(5)), ["version"] = reader.GetInt32(3),
            });
        }

        return items;
    }

    private static async Task<IResult> ListGroupsAsync(TenantSession session, CancellationToken ct) => List(await GroupsAsync(session, "", [], ct));

    private static async Task<IResult> GetGroupAsync(Guid id, TenantSession session, CancellationToken ct) =>
        (await GroupsAsync(session, " where g.id = $1", [id], ct)).SingleOrDefault() is { } item ? Json(item) : GroupNotFound();

    private static async Task<(string? Name, string? Description, Guid[] Members, Dictionary<string, string[]> Errors)> ValidateGroupAsync(FileAuditUserGroupRequest body,
        TenantSession session, Guid? self, CancellationToken ct)
    {
        var errors = new Dictionary<string, string[]>();
        var name = Name(body.Name, "Enter a name for the group.", errors);
        var description = Description(body.Description, errors);
        var members = (body.MemberIdentityIds ?? []).Distinct().ToArray();
        if (members.Length == 0)
        {
            errors["memberIdentityIds"] = ["Add at least one user."];
        }
        else if (members.Length > 1_000)
        {
            errors["memberIdentityIds"] = ["A group can hold up to 1,000 users."];
        }
        else
        {
            var known = (await IdsAsync(session, "select id from core.identities where id = any($1) and deleted_at is null", ct, members)).ToHashSet();
            if (members.FirstOrDefault(m => !known.Contains(m)) is var unknown && unknown != Guid.Empty)
            {
                errors["memberIdentityIds"] = [$"This user is not known: {unknown}."];
            }
        }

        if (name is not null && await session.ScalarAsync<bool?>("select true from core.file_audit_user_groups where lower(name) = lower($1) and id <> $2", ct, name, self ?? Guid.Empty) is true)
        {
            errors["name"] = ["A user group with this name already exists."];
        }

        return (name, description, members, errors);
    }

    private static async Task WriteMembersAsync(TenantSession session, Guid groupId, Guid[] members, CancellationToken ct)
    {
        await session.ExecuteAsync("delete from core.file_audit_user_group_members where group_id = $1 and not (identity_id = any($2))", ct, groupId, members);
        await session.ExecuteAsync(
            "insert into core.file_audit_user_group_members (group_id, identity_id) select $1, unnest($2::uuid[]) on conflict do nothing", ct, groupId, members);
    }

    private static async Task<IResult> CreateGroupAsync(FileAuditUserGroupRequest body, TenantSession session, Caller caller, TimeProvider time, CancellationToken ct)
    {
        await session.BeginAsync(ct);
        var (name, description, members, errors) = await ValidateGroupAsync(body, session, null, ct);
        if (errors.Count > 0)
        {
            await session.RollbackAsync(ct);
            return Refused(errors, "A user group with this name already exists.");
        }

        var now = time.GetUtcNow();
        var id = Guid.CreateVersion7(now);
        await session.ExecuteAsync("insert into core.file_audit_user_groups (id, name, description, created_at, updated_at) values ($1, $2, $3, $4, $4)", ct, id, name, description, now);
        await WriteMembersAsync(session, id, members, ct);
        session.Append(new AuditEntry("core.file_audit_user_group.created", $"{caller.DisplayName} added the user group {name} with {members.Length} users",
            TargetKind: "file_audit_user_group", TargetId: id.ToString(), TargetName: name,
            Details: new JsonObject { ["memberIdentityIds"] = new JsonArray(members.Select(m => (JsonNode)m.ToString()).ToArray()) }));
        await session.CommitAsync(ct);
        return Json((await GroupsAsync(session, " where g.id = $1", [id], ct))[0], StatusCodes.Status201Created);
    }

    private static async Task<IResult> UpdateGroupAsync(Guid id, FileAuditUserGroupRequest body, TenantSession session, CollectorConfigService configs, Caller caller,
        TimeProvider time, CancellationToken ct)
    {
        await session.BeginAsync(ct);
        var version = await session.ScalarAsync<int?>("select version from core.file_audit_user_groups where id = $1 for update", ct, id);
        if (version is null)
        {
            await session.RollbackAsync(ct);
            return GroupNotFound();
        }

        if (body.Version != version)
        {
            await session.RollbackAsync(ct);
            return AccessData.VersionConflict();
        }

        var (name, description, members, errors) = await ValidateGroupAsync(body, session, id, ct);
        if (errors.Count > 0)
        {
            await session.RollbackAsync(ct);
            return Refused(errors, "A user group with this name already exists.");
        }

        var now = time.GetUtcNow();
        await session.ExecuteAsync("update core.file_audit_user_groups set name = $2, description = $3, updated_at = $4, version = version + 1 where id = $1", ct, id, name, description, now);
        await WriteMembersAsync(session, id, members, ct);
        session.Append(new AuditEntry("core.file_audit_user_group.updated", $"{caller.DisplayName} changed the user group {name}", TargetKind: "file_audit_user_group",
            TargetId: id.ToString(), TargetName: name, Details: new JsonObject { ["memberIdentityIds"] = new JsonArray(members.Select(m => (JsonNode)m.ToString()).ToArray()) }));
        await configs.RefreshForPoliciesAsync(await PoliciesOfGroupAsync(session, id, ct), ct);
        await session.CommitAsync(ct);
        return Json((await GroupsAsync(session, " where g.id = $1", [id], ct))[0]);
    }

    private static async Task<IResult> DeleteGroupAsync(Guid id, TenantSession session, Caller caller, CancellationToken ct)
    {
        await session.BeginAsync(ct);
        var name = await session.ScalarAsync<string>("select name from core.file_audit_user_groups where id = $1 for update", ct, id);
        if (name is null)
        {
            await session.RollbackAsync(ct);
            return GroupNotFound();
        }

        var rules = new List<string>();
        await using (var command = await session.CommandAsync(
            "select r.name from core.file_audit_rule_user_groups x join core.file_audit_rules r on r.id = x.rule_id where x.group_id = $1 order by lower(r.name)", ct, id))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                rules.Add(reader.GetString(0));
            }
        }

        if (rules.Count > 0)
        {
            await session.RollbackAsync(ct);
            return AccessData.Conflict("conflict.group_in_use", $"{name} is used by {string.Join(", ", rules)}. Remove it from those rules first.");
        }

        await session.ExecuteAsync("delete from core.file_audit_user_groups where id = $1", ct, id);
        session.Append(new AuditEntry("core.file_audit_user_group.removed", $"{caller.DisplayName} removed the user group {name}", TargetKind: "file_audit_user_group",
            TargetId: id.ToString(), TargetName: name));
        await session.CommitAsync(ct);
        return Results.NoContent();
    }
}

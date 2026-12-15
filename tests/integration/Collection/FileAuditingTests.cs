using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Core.Collection.DataSources;
using Lepide.Infrastructure.Jobs;
using Lepide.Infrastructure.Testing;
using Lepide.Tests.Integration.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Tests.Integration.Collection;

/// <summary>
/// File-server audit policies, rules and user groups (core-collection.md §4.3, §9.10; screens settings-add-data-source-file-server-rules
/// and -users): built-in content, validation, conflicts, the 5,000-user cap, and the compiled filters a collector receives with a changed
/// entity tag. TC-SETTINGS-ADD-DATA-SOURCE-FILE-SERVER-RULES-05, 06, 07, 08, 11, 13 and -USERS-06, 07, 08, 13.
/// </summary>
[Collection(DatabaseCollection.Name)]
public sealed class FileAuditingTests : IClassFixture<ServerFixture>
{
    private const string Password = "Long-Enough-Password-2026";
    private static int _address = 160;
    private readonly ServerFixture _server;

    public FileAuditingTests(ServerFixture server)
    {
        _server = server;
        server.Factory.Services.GetRequiredService<IEntitlementOverrides>()
            .Set(server.TenantA.Id, new EntitlementOverride(null, null, new Dictionary<string, long?> { ["active_directory_domains"] = 1000, ["windows_file_servers"] = 1000 }));
    }

    private async Task<AuthClient> AdminAsync()
    {
        var email = $"fa{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        await TestUsers.AddLocalUserAsync(_server, _server.TenantA, email, Password);
        var admin = new AuthClient(_server, ServerFixture.HostA, $"203.0.113.{Interlocked.Increment(ref _address) % 250 + 1}");
        await admin.SignInAsync(email, Password);
        return admin;
    }

    private Task<T> ScalarAsync<T>(string sql, params object[] values) => TestUsers.Scalar<T>(_server, _server.TenantA, sql, values);

    private static string Unique(string prefix) => $"{prefix} {Guid.NewGuid():N}"[..(prefix.Length + 9)];

    private async Task<Guid> PolicyAsync(AuthClient admin, string? name = null, Guid[]? fileServers = null) =>
        (await admin.JsonAsync(HttpMethod.Post, "/api/v1/file-audit-policies", new { name = name ?? Unique("Policy"), description = "Lab policy", fileServerIds = fileServers ?? [] },
            HttpStatusCode.Created)).GetProperty("id").GetGuid();

    private static object Rule(string name, Guid policyId, string action = "include", string[]? paths = null, string[]? fileTypes = null, string[]? operations = null,
        string[]? processes = null, string usersMode = "all", Guid[]? userGroupIds = null, bool enabled = true) => new
    {
        name, policyId, action, paths = paths ?? [], fileTypes = fileTypes ?? [], operations = operations ?? [], processes = processes ?? [], usersMode,
        userGroupIds = userGroupIds ?? [], enabled,
    };

    /// <summary>Domain users with SIDs, under one AD source; returns their identity IDs.</summary>
    private async Task<Guid[]> UsersAsync(int count)
    {
        var source = await CollectionSetup.NewSourceAsync(_server, _server.TenantA, null);
        await TestUsers.ExecOn(_server, _server.TenantA,
            """
            insert into core.identities (id, data_source_id, source_key, kind, sid, name, display_name, first_seen_at, last_seen_at)
            select gen_random_uuid(), $1, 'u' || i, 'user', 'S-1-5-21-1000-2000-3000-' || (10000 + i), 'user' || i || '@lab.lepide.test', 'User ' || i, now(), now()
            from generate_series(1, $2) i
            """, source, count);
        var ids = new List<Guid>();
        foreach (var i in Enumerable.Range(1, Math.Min(count, 3)))
        {
            ids.Add(await ScalarAsync<Guid>("select id from core.identities where data_source_id = $1 and source_key = $2", source, "u" + i));
        }

        return [.. ids];
    }

    /// <summary>A domain group whose closure holds <paramref name="members"/> users; returns the group's identity ID.</summary>
    private async Task<Guid> GroupWithMembersAsync(int members)
    {
        var source = await CollectionSetup.NewSourceAsync(_server, _server.TenantA, null);
        var group = Guid.NewGuid();
        await TestUsers.ExecOn(_server, _server.TenantA,
            "insert into core.identities (id, data_source_id, source_key, kind, sid, name, first_seen_at, last_seen_at) values ($1, $2, 'g', 'group', 'S-1-5-21-1000-2000-3000-9999', 'Big group', now(), now())",
            group, source);
        await TestUsers.ExecOn(_server, _server.TenantA,
            """
            with u as (
                insert into core.identities (id, data_source_id, source_key, kind, sid, name, first_seen_at, last_seen_at)
                select gen_random_uuid(), $1, 'm' || i, 'user', 'S-1-5-21-1000-2000-4000-' || i, 'member' || i, now(), now() from generate_series(1, $2) i
                returning id)
            insert into core.nested_membership (group_id, member_id, depth) select $3, id, 1 from u
            """, source, members, group);
        return group;
    }

    private async Task<Guid> UserGroupAsync(AuthClient admin, Guid[] members, string? name = null) =>
        (await admin.JsonAsync(HttpMethod.Post, "/api/v1/file-audit-user-groups", new { name = name ?? Unique("Team"), description = "Lab team", memberIdentityIds = members },
            HttpStatusCode.Created)).GetProperty("id").GetGuid();

    private async Task<Guid> FileServerAsync(AuthClient admin)
    {
        await admin.JsonAsync(HttpMethod.Post, "/api/v1/data-sources",
            new { kind = "windows_file_server", host = $"fs{Guid.NewGuid():N}"[..10] + ".lab.lepide.test", collector = new { mode = "new" }, startNow = true },
            HttpStatusCode.Accepted);
        var outcome = Assert.Single(await _server.Factory.Services.GetRequiredService<JobEngine>().RunDueAsync(_server.TenantA, _ => true, DataSourceJobs.CreateType, default));
        return Guid.Parse(outcome.Result!["dataSourceId"]!.GetValue<string>());
    }

    /// <summary>A file server with its own enrolled collector, which therefore receives the server's compiled filters.</summary>
    private async Task<(Guid Source, FakeCollector Collector)> InstalledFileServerAsync(AuthClient admin)
    {
        var source = await FileServerAsync(admin);
        var token = (await admin.JsonAsync(HttpMethod.Post, "/api/v1/collectors/enrolment-tokens", new { dataSourceId = source }, HttpStatusCode.Created)).GetProperty("token").GetString()!;
        var collector = new FakeCollector(_server);
        Assert.Equal(HttpStatusCode.OK, (await collector.EnrolAsync(token)).StatusCode);
        await collector.HeartbeatAsync();
        return (source, collector);
    }

    private static async Task<JsonNode> FiltersAsync(FakeCollector collector, Guid source)
    {
        var config = JsonNode.Parse(await (await collector.SendAsync(HttpMethod.Get, "/config")).Content.ReadAsStringAsync())!;
        return config["sources"]!.AsArray().Single(s => s!["dataSourceId"]!.GetValue<string>() == source.ToString())!["options"]!["filters"]!;
    }

    private static async Task<string?> HeartbeatEtagAsync(FakeCollector collector) =>
        JsonNode.Parse(await (await collector.HeartbeatAsync()).Content.ReadAsStringAsync())!["configEtag"]?.GetValue<string>();

    private static async Task<JsonNode> ErrorsAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
        return JsonNode.Parse(await response.Content.ReadAsStringAsync())!["errors"]!;
    }

    // ---- Built-in content ----

    [Fact]
    public async Task The_built_in_policy_and_rule_are_listed_and_can_only_be_switched_on_and_off()
    {
        var admin = await AdminAsync();

        var policies = await admin.JsonAsync(HttpMethod.Get, "/api/v1/file-audit-policies");
        var auditAll = policies.GetProperty("items").EnumerateArray().Single(p => p.GetProperty("builtIn").GetBoolean());
        Assert.Equal("Audit all", auditAll.GetProperty("name").GetString());
        Assert.True(auditAll.GetProperty("ruleCount").GetInt32() >= 1);

        var rules = await admin.JsonAsync(HttpMethod.Get, "/api/v1/file-audit-rules");
        var builtIn = rules.GetProperty("items").EnumerateArray().Single(r => r.GetProperty("builtIn").GetBoolean());
        Assert.Equal("Temporary and system files", builtIn.GetProperty("name").GetString());
        Assert.Equal("Exclude · All paths · ~$*, *.tmp, *.lnk, Thumbs.db, desktop.ini, .DS_Store · All operations", builtIn.GetProperty("summary").GetString());
        Assert.Equal("all", builtIn.GetProperty("usersMode").GetString());
        var id = builtIn.GetProperty("id").GetGuid();
        var version = builtIn.GetProperty("version").GetInt32();
        var auditAllId = auditAll.GetProperty("id").GetGuid();

        Assert.Equal("conflict.built_in", await AuthClient.CodeOf(await admin.PutAsync($"/api/v1/file-audit-rules/{id}", new { name = "x", policyId = auditAllId, action = "exclude", version })));
        Assert.Equal("conflict.built_in", await AuthClient.CodeOf(await admin.DeleteAsync($"/api/v1/file-audit-rules/{id}")));
        Assert.Equal("conflict.built_in", await AuthClient.CodeOf(await admin.PutAsync($"/api/v1/file-audit-policies/{auditAllId}",
            new { name = "Everything", version = auditAll.GetProperty("version").GetInt32() })));
        Assert.Equal("conflict.built_in", await AuthClient.CodeOf(await admin.DeleteAsync($"/api/v1/file-audit-policies/{auditAllId}")));
        Assert.Equal("conflict.built_in", await AuthClient.CodeOf(await admin.PostAsync("/api/v1/file-audit-rules", Rule(Unique("Into built-in"), auditAllId))));

        var disabled = await admin.JsonAsync(HttpMethod.Post, $"/api/v1/file-audit-rules/{id}/disable");
        Assert.False(disabled.GetProperty("enabled").GetBoolean());
        var enabled = await admin.JsonAsync(HttpMethod.Post, $"/api/v1/file-audit-rules/{id}/enable");
        Assert.True(enabled.GetProperty("enabled").GetBoolean());
        Assert.Equal(2L, await ScalarAsync<long>("select count(*) from core.audit_log where target_id = $1 and action in ('core.file_audit_rule.enabled', 'core.file_audit_rule.disabled')", id.ToString()));
    }

    // ---- Policies ----

    [Fact]
    public async Task A_policy_takes_file_servers_from_their_old_policy_and_edit_returns_dropped_ones_to_audit_all()
    {
        var admin = await AdminAsync();
        var a = await FileServerAsync(admin);
        var b = await FileServerAsync(admin);
        var name = Unique("Finance");

        var id = await PolicyAsync(admin, name, [a, b]);

        var item = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/file-audit-policies/{id}");
        Assert.Equal(name, item.GetProperty("name").GetString());
        Assert.False(item.GetProperty("builtIn").GetBoolean());
        Assert.Equal(0, item.GetProperty("ruleCount").GetInt32());
        Assert.Equal(new[] { a, b }.Order(), item.GetProperty("fileServers").EnumerateArray().Select(f => f.GetProperty("id").GetGuid()).Order());
        Assert.Equal(name, (await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{a}")).GetProperty("fileServer").GetProperty("policy").GetProperty("name").GetString());

        var edited = await admin.JsonAsync(HttpMethod.Put, $"/api/v1/file-audit-policies/{id}",
            new { name, description = "Only one now", fileServerIds = new[] { a }, version = item.GetProperty("version").GetInt32() });
        Assert.Single(edited.GetProperty("fileServers").EnumerateArray());
        Assert.Equal("Audit all", (await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{b}")).GetProperty("fileServer").GetProperty("policy").GetProperty("name").GetString());

        var stale = await admin.PutAsync($"/api/v1/file-audit-policies/{id}", new { name, fileServerIds = new[] { a }, version = item.GetProperty("version").GetInt32() });
        Assert.Equal("conflict.version", await AuthClient.CodeOf(stale));
    }

    [Fact]
    public async Task Policy_names_are_required_unique_and_file_servers_must_exist()
    {
        var admin = await AdminAsync();
        var name = Unique("Payroll");
        await PolicyAsync(admin, name);

        Assert.Equal("Enter a name for the policy.", (await ErrorsAsync(await admin.PostAsync("/api/v1/file-audit-policies", new { name = " " })))["name"]![0]!.GetValue<string>());
        Assert.Equal("Enter up to 500 characters.",
            (await ErrorsAsync(await admin.PostAsync("/api/v1/file-audit-policies", new { name = Unique("Long"), description = new string('x', 501) })))["description"]![0]!.GetValue<string>());
        Assert.Equal("Choose file servers from the list.",
            (await ErrorsAsync(await admin.PostAsync("/api/v1/file-audit-policies", new { name = Unique("Ghost"), fileServerIds = new[] { Guid.NewGuid() } })))["fileServerIds"]![0]!.GetValue<string>());
        Assert.Equal("conflict.duplicate", await AuthClient.CodeOf(await admin.PostAsync("/api/v1/file-audit-policies", new { name = name.ToUpperInvariant() })));
    }

    [Fact]
    public async Task TC_RULES_07_a_policy_in_use_cannot_be_deleted_until_its_servers_move_then_its_rules_go_with_it()
    {
        var admin = await AdminAsync();
        var server = await FileServerAsync(admin);
        var policy = await PolicyAsync(admin, fileServers: [server]);
        var rule = (await admin.JsonAsync(HttpMethod.Post, "/api/v1/file-audit-rules", Rule(Unique("Finance only"), policy, paths: [@"\\fs01\Finance\*"]), HttpStatusCode.Created))
            .GetProperty("id").GetGuid();

        var inUse = await admin.DeleteAsync($"/api/v1/file-audit-policies/{policy}");
        Assert.Equal(HttpStatusCode.Conflict, inUse.StatusCode);
        Assert.Equal("conflict.policy_in_use", await AuthClient.CodeOf(inUse));

        var auditAll = await ScalarAsync<Guid>("select id from core.file_audit_policies where built_in_key = 'audit_all'");
        var version = (await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{server}")).GetProperty("version").GetInt32();
        await admin.JsonAsync(HttpMethod.Patch, $"/api/v1/data-sources/{server}", new { policyId = auditAll, version });

        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync($"/api/v1/file-audit-policies/{policy}")).StatusCode);
        Assert.Equal(0L, await ScalarAsync<long>("select count(*) from core.file_audit_rules where id = $1", rule));
        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync($"/api/v1/file-audit-rules/{rule}")).StatusCode);
    }

    // ---- Rules ----

    [Fact]
    public async Task TC_RULES_03_and_13_a_rule_is_stored_with_its_summary()
    {
        var admin = await AdminAsync();
        var policy = await PolicyAsync(admin);
        var name = Unique("Finance");

        var rule = await admin.JsonAsync(HttpMethod.Post, "/api/v1/file-audit-rules", Rule(name, policy, paths: [@"\\fs01\Finance\*"]), HttpStatusCode.Created);

        Assert.Equal(@"Include · \\fs01\Finance\* · All file types · All operations", rule.GetProperty("summary").GetString());
        Assert.Equal(policy, rule.GetProperty("policy").GetProperty("id").GetGuid());
        Assert.True(rule.GetProperty("enabled").GetBoolean());
        Assert.False(rule.GetProperty("builtIn").GetBoolean());
        Assert.Equal(1L, await ScalarAsync<long>("select count(*) from core.audit_log where action = 'core.file_audit_rule.created' and target_id = $1", rule.GetProperty("id").GetString()!));

        var backup = await admin.JsonAsync(HttpMethod.Post, "/api/v1/file-audit-rules",
            Rule(Unique("Backup"), policy, action: "exclude", processes: ["backup*.exe", "MsMpEng.exe"], operations: ["modify", "delete"]), HttpStatusCode.Created);
        Assert.Equal("Exclude · All paths · All file types · modify, delete · backup*.exe, MsMpEng.exe", backup.GetProperty("summary").GetString());

        var longPaths = Enumerable.Range(1, 20).Select(i => $@"\\fs01\Department-{i:00}\Archive\*").ToArray();
        var cut = await admin.JsonAsync(HttpMethod.Post, "/api/v1/file-audit-rules", Rule(Unique("Archive"), policy, action: "exclude", paths: longPaths), HttpStatusCode.Created);
        Assert.Equal(200, cut.GetProperty("summary").GetString()!.Length);
    }

    [Fact]
    public async Task TC_RULES_05_a_duplicate_name_in_another_case_is_a_conflict_even_in_another_policy()
    {
        var admin = await AdminAsync();
        var name = Unique("Shared name");
        await admin.JsonAsync(HttpMethod.Post, "/api/v1/file-audit-rules", Rule(name, await PolicyAsync(admin)), HttpStatusCode.Created);

        var again = await admin.PostAsync("/api/v1/file-audit-rules", Rule(name.ToUpperInvariant(), await PolicyAsync(admin)));

        Assert.Equal(HttpStatusCode.Conflict, again.StatusCode);
        Assert.Equal("conflict.duplicate", await AuthClient.CodeOf(again));
    }

    [Fact]
    public async Task A_rule_the_screen_would_refuse_is_refused_with_the_screens_words()
    {
        var admin = await AdminAsync();
        var policy = await PolicyAsync(admin);

        async Task<string> RefusedAsync(object body, string field) =>
            (await ErrorsAsync(await admin.PostAsync("/api/v1/file-audit-rules", body)))[field]![0]!.GetValue<string>();

        Assert.Equal("Enter a name for the rule.", await RefusedAsync(Rule(" ", policy), "name"));
        Assert.Equal("Choose a policy.", await RefusedAsync(Rule(Unique("R"), Guid.NewGuid()), "policyId"));
        Assert.Equal(@"Each path must start with \\, for example \\fs01\Finance\*.", await RefusedAsync(Rule(Unique("R"), policy, paths: [@"C:\Data"]), "paths"));
        Assert.Equal("Enter file name patterns such as *.tmp, separated by commas.", await RefusedAsync(Rule(Unique("R"), policy, fileTypes: ["a/b"]), "fileTypes"));
        Assert.Equal("Enter program file names such as backup.exe, separated by commas.",
            await RefusedAsync(Rule(Unique("R"), policy, processes: [@"C:\Tools\backup.exe"]), "processes"));
        Assert.Equal("Enter program file names such as backup.exe, separated by commas.",
            await RefusedAsync(Rule(Unique("R"), policy, processes: [.. Enumerable.Range(1, 51).Select(i => $"p{i}.exe")]), "processes"));
        Assert.Equal("Choose read, create, modify, delete, rename, move, permission_change or owner_change.",
            await RefusedAsync(Rule(Unique("R"), policy, operations: ["explode"]), "operations"));
        Assert.Equal("Choose at least one user group.", await RefusedAsync(Rule(Unique("R"), policy, usersMode: "selected"), "userGroupIds"));
        Assert.Equal("An exclude rule needs at least one path, file type, process, operation or user group. Without one it would stop all auditing.",
            await RefusedAsync(Rule(Unique("R"), policy, action: "exclude"), "paths"));
    }

    [Fact]
    public async Task TC_RULES_08_a_rule_whose_groups_expand_past_5000_users_is_refused()
    {
        var admin = await AdminAsync();
        var policy = await PolicyAsync(admin);
        var big = await UserGroupAsync(admin, [await GroupWithMembersAsync(5_001)]);
        var small = await UserGroupAsync(admin, [await GroupWithMembersAsync(4_999)]);

        var refused = await ErrorsAsync(await admin.PostAsync("/api/v1/file-audit-rules", Rule(Unique("Too many"), policy, usersMode: "selected", userGroupIds: [big])));
        Assert.Equal("This rule would cover more than 5,000 users. Use 'All users' or smaller groups.", refused["userGroupIds"]![0]!.GetValue<string>());

        await admin.JsonAsync(HttpMethod.Post, "/api/v1/file-audit-rules", Rule(Unique("Just enough"), policy, usersMode: "selected", userGroupIds: [small]), HttpStatusCode.Created);
    }

    [Fact]
    public async Task Two_saves_of_one_rule_the_second_gets_a_version_conflict()
    {
        var admin = await AdminAsync();
        var policy = await PolicyAsync(admin);
        var other = await PolicyAsync(admin);
        var name = Unique("Moving");
        var rule = await admin.JsonAsync(HttpMethod.Post, "/api/v1/file-audit-rules", Rule(name, policy, paths: [@"\\fs01\A\*"]), HttpStatusCode.Created);
        var id = rule.GetProperty("id").GetGuid();
        var version = rule.GetProperty("version").GetInt32();

        var moved = await admin.JsonAsync(HttpMethod.Put, $"/api/v1/file-audit-rules/{id}", new
        {
            name, policyId = other, action = "include", paths = new[] { @"\\fs01\B\*" }, fileTypes = Array.Empty<string>(), operations = Array.Empty<string>(),
            processes = Array.Empty<string>(), usersMode = "all", userGroupIds = Array.Empty<Guid>(), enabled = true, version,
        });
        Assert.Equal(other, moved.GetProperty("policy").GetProperty("id").GetGuid());

        var second = await admin.PutAsync($"/api/v1/file-audit-rules/{id}", new
        {
            name, policyId = policy, action = "include", paths = Array.Empty<string>(), fileTypes = Array.Empty<string>(), operations = Array.Empty<string>(),
            processes = Array.Empty<string>(), usersMode = "all", userGroupIds = Array.Empty<Guid>(), enabled = true, version,
        });
        Assert.Equal("conflict.version", await AuthClient.CodeOf(second));

        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync($"/api/v1/file-audit-rules/{id}")).StatusCode);
    }

    // ---- User groups ----

    [Fact]
    public async Task TC_USERS_06_a_user_group_needs_a_unique_name_and_1_to_1000_known_members()
    {
        var admin = await AdminAsync();
        var users = await UsersAsync(3);
        var name = Unique("Finance team");
        var id = await UserGroupAsync(admin, users, name);

        var group = await admin.JsonAsync(HttpMethod.Get, $"/api/v1/file-audit-user-groups/{id}");
        Assert.Equal(3, group.GetProperty("members").GetArrayLength());
        var member = group.GetProperty("members").EnumerateArray().First();
        Assert.Equal("domain_user", member.GetProperty("userType").GetString());
        Assert.False(string.IsNullOrEmpty(member.GetProperty("origin").GetString()));
        Assert.Empty(group.GetProperty("usedByRules").EnumerateArray());

        Assert.Equal("conflict.duplicate", await AuthClient.CodeOf(await admin.PostAsync("/api/v1/file-audit-user-groups", new { name = name.ToUpperInvariant(), memberIdentityIds = users })));
        Assert.Equal("Add at least one user.",
            (await ErrorsAsync(await admin.PostAsync("/api/v1/file-audit-user-groups", new { name = Unique("Empty"), memberIdentityIds = Array.Empty<Guid>() })))["memberIdentityIds"]![0]!.GetValue<string>());
        Assert.Equal("A group can hold up to 1,000 users.",
            (await ErrorsAsync(await admin.PostAsync("/api/v1/file-audit-user-groups", new { name = Unique("Huge"), memberIdentityIds = Enumerable.Range(0, 1001).Select(_ => Guid.NewGuid()) })))["memberIdentityIds"]![0]!.GetValue<string>());
        var unknown = Guid.NewGuid();
        var refused = await ErrorsAsync(await admin.PostAsync("/api/v1/file-audit-user-groups", new { name = Unique("Ghost"), memberIdentityIds = new[] { unknown } }));
        Assert.Contains(unknown.ToString(), refused["memberIdentityIds"]![0]!.GetValue<string>(), StringComparison.Ordinal);
        Assert.Equal("Enter a name for the group.",
            (await ErrorsAsync(await admin.PostAsync("/api/v1/file-audit-user-groups", new { name = "", memberIdentityIds = users })))["name"]![0]!.GetValue<string>());
    }

    [Fact]
    public async Task TC_USERS_07_a_group_used_by_a_rule_cannot_be_deleted_until_the_rule_lets_go()
    {
        var admin = await AdminAsync();
        var group = await UserGroupAsync(admin, await UsersAsync(2));
        var policy = await PolicyAsync(admin);
        var ruleName = Unique("Team reads");
        var rule = await admin.JsonAsync(HttpMethod.Post, "/api/v1/file-audit-rules", Rule(ruleName, policy, usersMode: "selected", userGroupIds: [group]), HttpStatusCode.Created);

        var inUse = await admin.DeleteAsync($"/api/v1/file-audit-user-groups/{group}");
        Assert.Equal(HttpStatusCode.Conflict, inUse.StatusCode);
        var body = await inUse.Content.ReadAsStringAsync();
        Assert.Contains("conflict.group_in_use", body, StringComparison.Ordinal);
        Assert.Contains(ruleName, body, StringComparison.Ordinal);
        Assert.Equal(ruleName, (await admin.JsonAsync(HttpMethod.Get, $"/api/v1/file-audit-user-groups/{group}")).GetProperty("usedByRules")[0].GetProperty("name").GetString());

        await admin.JsonAsync(HttpMethod.Put, $"/api/v1/file-audit-rules/{rule.GetProperty("id").GetGuid()}", new
        {
            name = ruleName, policyId = policy, action = "include", paths = Array.Empty<string>(), fileTypes = Array.Empty<string>(), operations = Array.Empty<string>(),
            processes = Array.Empty<string>(), usersMode = "all", userGroupIds = Array.Empty<Guid>(), enabled = true, version = rule.GetProperty("version").GetInt32(),
        });

        Assert.Equal(HttpStatusCode.NoContent, (await admin.DeleteAsync($"/api/v1/file-audit-user-groups/{group}")).StatusCode);
    }

    // ---- What the collector receives ----

    [Fact]
    public async Task TC_RULES_06_and_USERS_08_the_collector_gets_compiled_filters_and_each_change_moves_the_etag()
    {
        var admin = await AdminAsync();
        var (source, collector) = await InstalledFileServerAsync(admin);
        using var _ = collector;
        var users = await UsersAsync(3);
        var group = await UserGroupAsync(admin, [users[0]]);
        var policy = await PolicyAsync(admin, fileServers: [source]);
        var rule = await admin.JsonAsync(HttpMethod.Post, "/api/v1/file-audit-rules",
            Rule(Unique("Payroll team"), policy, paths: [@"\\fs01\Finance\Payroll\*"], processes: ["backup*.exe"], usersMode: "selected", userGroupIds: [group]), HttpStatusCode.Created);
        var ruleId = rule.GetProperty("id").GetGuid();

        var filters = await FiltersAsync(collector, source);
        Assert.Equal(policy.ToString(), filters["policyId"]!.GetValue<string>());
        var compiled = Assert.Single(filters["rules"]!.AsArray())!;
        Assert.Equal("include", compiled["action"]!.GetValue<string>());
        Assert.Equal(@"\\fs01\Finance\Payroll\*", compiled["paths"]![0]!.GetValue<string>());
        Assert.Equal("backup*.exe", compiled["processes"]![0]!.GetValue<string>());
        var sids = compiled["users"]!.AsArray().Select(s => s!.GetValue<string>()).ToList();
        Assert.Single(sids);
        var before = await HeartbeatEtagAsync(collector);

        // A user added to the group reaches the compiled list, and the heartbeat's entity tag moves without a configuration fetch.
        var groupVersion = (await admin.JsonAsync(HttpMethod.Get, $"/api/v1/file-audit-user-groups/{group}")).GetProperty("version").GetInt32();
        await admin.JsonAsync(HttpMethod.Put, $"/api/v1/file-audit-user-groups/{group}", new { name = Unique("Payroll"), memberIdentityIds = new[] { users[0], users[1] }, version = groupVersion });
        var afterMember = await HeartbeatEtagAsync(collector);
        Assert.NotEqual(before, afterMember);
        Assert.Equal(2, (await FiltersAsync(collector, source))["rules"]![0]!["users"]!.AsArray().Count);

        // A disabled rule leaves the compiled filters.
        await admin.JsonAsync(HttpMethod.Post, $"/api/v1/file-audit-rules/{ruleId}/disable");
        Assert.NotEqual(afterMember, await HeartbeatEtagAsync(collector));
        Assert.Empty((await FiltersAsync(collector, source))["rules"]!.AsArray());

        // Back to "Audit all": its built-in rule, all users.
        var auditAll = await ScalarAsync<Guid>("select id from core.file_audit_policies where built_in_key = 'audit_all'");
        var version = (await admin.JsonAsync(HttpMethod.Get, $"/api/v1/data-sources/{source}")).GetProperty("version").GetInt32();
        var beforeMove = await HeartbeatEtagAsync(collector);
        await admin.JsonAsync(HttpMethod.Patch, $"/api/v1/data-sources/{source}", new { policyId = auditAll, version });
        Assert.NotEqual(beforeMove, await HeartbeatEtagAsync(collector));
        var builtIn = Assert.Single((await FiltersAsync(collector, source))["rules"]!.AsArray())!;
        Assert.Equal("exclude", builtIn["action"]!.GetValue<string>());
        Assert.Null(builtIn["users"]);
    }

    // ---- Permissions and tenants ----

    [Fact]
    public async Task Changes_need_file_auditing_manage_and_reads_need_view()
    {
        var auditor = await AuditorAsync();
        Assert.Equal(HttpStatusCode.OK, (await auditor.GetAsync("/api/v1/file-audit-rules")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await auditor.GetAsync("/api/v1/file-audit-policies")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await auditor.GetAsync("/api/v1/file-audit-user-groups")).StatusCode);
        Assert.Equal("forbidden.permission", await AuthClient.CodeOf(await auditor.PostAsync("/api/v1/file-audit-policies", new { name = Unique("Nope") })));
    }

    private async Task<AuthClient> AuditorAsync()
    {
        var email = $"au{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        await TestUsers.AddLocalUserAsync(_server, _server.TenantA, email, Password, builtInRole: "auditor");
        var client = new AuthClient(_server, ServerFixture.HostA, $"203.0.113.{Interlocked.Increment(ref _address) % 250 + 1}");
        await client.SignInAsync(email, Password);
        return client;
    }

    [Fact]
    public async Task TC_RULES_11_and_USERS_13_another_tenants_ids_are_not_found()
    {
        var admin = await AdminAsync();
        var policy = Guid.NewGuid();
        var rule = Guid.NewGuid();
        var group = Guid.NewGuid();
        await TestUsers.ExecOn(_server, _server.TenantB, "insert into core.file_audit_policies (id, name) values ($1, $2)", policy, $"B {policy:N}");
        await TestUsers.ExecOn(_server, _server.TenantB, "insert into core.file_audit_rules (id, policy_id, name, action, paths) values ($1, $2, $3, 'include', array['\\\\b\\x'])", rule, policy, $"B {rule:N}");
        await TestUsers.ExecOn(_server, _server.TenantB, "insert into core.file_audit_user_groups (id, name) values ($1, $2)", group, $"B {group:N}");

        foreach (var path in new[] { $"/api/v1/file-audit-policies/{policy}", $"/api/v1/file-audit-rules/{rule}", $"/api/v1/file-audit-user-groups/{group}" })
        {
            Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync(path)).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await admin.PutAsync(path, new { name = "x", version = 1 })).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await admin.DeleteAsync(path)).StatusCode);
        }

        Assert.Equal(HttpStatusCode.NotFound, (await admin.PostAsync($"/api/v1/file-audit-rules/{rule}/enable")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.PostAsync($"/api/v1/file-audit-rules/{rule}/disable")).StatusCode);
        Assert.Equal("Choose a policy.", (await ErrorsAsync(await admin.PostAsync("/api/v1/file-audit-rules", Rule(Unique("Cross"), policy))))["policyId"]![0]!.GetValue<string>());
        Assert.Equal(1L, await TestUsers.Scalar<long>(_server, _server.TenantB, "select count(*) from core.file_audit_rules where id = $1", rule));
    }
}

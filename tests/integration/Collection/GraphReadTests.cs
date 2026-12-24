using System.Net;
using System.Text.Json;
using Lepide.Tests.Integration.Infrastructure;
using static Lepide.Tests.Integration.Collection.CollectionSetup;

namespace Lepide.Tests.Integration.Collection;

/// <summary>
/// The graph's read side (core-collection.md §4.5, §9.14.6) over the worked examples of §9.14.4: effective access, who can access with
/// broad rows and the owner's rights added at read time, resource grants as granted, access paths, nested members, group memberships, the
/// blast radius and reachable roots.
/// </summary>
[Collection(DatabaseCollection.Name)]
public sealed class GraphReadTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private const string Password = "Long-Enough-Password-2026";
    private static int _address = 40;

    /// <summary>A signed-in Analyst, or with <paramref name="withoutGraph"/> a user whose only role lacks <c>core.graph.query</c>.</summary>
    private async Task<AuthClient> AnalystAsync(bool withoutGraph = false)
    {
        var email = $"g{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        var user = await TestUsers.AddLocalUserAsync(server, server.TenantA, email, Password, "analyst");
        if (withoutGraph)
        {
            await TestUsers.AssignRoleAsync(server, server.TenantA, user, await TestUsers.AddCustomRoleAsync(server, server.TenantA, $"No graph {Guid.NewGuid():N}"));
        }

        var client = new AuthClient(server, ServerFixture.HostA, $"198.51.100.{Interlocked.Increment(ref _address) % 250 + 1}");
        await client.SignInAsync(email, Password);
        return client;
    }

    private Task<Guid> IdentityAsync(GraphLab lab, string name) => TestUsers.Scalar<Guid>(server, server.TenantA,
        "select id from core.identities where data_source_id = $1 and source_key = $2", lab.Directory, "guid-" + name);

    private Task<Guid> ResourceAsync(GraphLab lab, string key) => TestUsers.Scalar<Guid>(server, server.TenantA,
        "select id from core.resources where data_source_id = $1 and source_key = $2", lab.Files, key);

    private static string Rights(JsonElement item) => string.Join(',', item.GetProperty("rights").EnumerateArray().Select(r => r.GetString()));

    private static IEnumerable<JsonElement> Items(JsonElement list) => list.GetProperty("items").EnumerateArray();

    [Fact]
    public async Task Who_can_access_lists_named_identities_signature_rows_and_the_asked_resource_s_owner()
    {
        var lab = await GraphLab.BuildAsync(server);
        using var _ = lab.Collector;
        var client = await AnalystAsync();
        var ann = await IdentityAsync(lab, "ann");
        var okafor = await IdentityAsync(lab, "okafor");
        var dsilva = await IdentityAsync(lab, "dsilva");
        var finance = await ResourceAsync(lab, "v:1");
        var payroll = await ResourceAsync(lab, "v:2");

        // Finance: ann's own row, and one signature row covering the other two domain users.
        var who = await client.JsonAsync(HttpMethod.Get, $"/api/v1/graph/who-can-access?resourceId={finance}");
        var rows = Items(who).ToList();
        Assert.Equal(2, rows.Count);
        var annRow = rows.Single(r => !r.GetProperty("broad").GetBoolean());
        Assert.Equal(ann, annRow.GetProperty("identity").GetProperty("id").GetGuid());
        Assert.Equal("modify", Rights(annRow));
        var broadRow = rows.Single(r => r.GetProperty("broad").GetBoolean());
        Assert.Equal("read", Rights(broadRow));
        Assert.Equal(2, broadRow.GetProperty("memberCount").GetInt32());
        Assert.Equal(2, broadRow.GetProperty("principals").GetArrayLength());

        // expandBroad: the signature row becomes its members.
        var expanded = Items(await client.JsonAsync(HttpMethod.Get, $"/api/v1/graph/who-can-access?resourceId={finance}&expandBroad=true")).ToList();
        Assert.Equal(new[] { ann, dsilva, okafor }.Order(), expanded.Select(r => r.GetProperty("identity").GetProperty("id").GetGuid()).Order());
        Assert.Equal("read", Rights(expanded.Single(r => r.GetProperty("identity").GetProperty("id").GetGuid() == dsilva)));

        // Payroll: ann owns it, so change_permissions is added to her modify, through the owner; the deny does not touch owner rights.
        var payrollRows = Items(await client.JsonAsync(HttpMethod.Get, $"/api/v1/graph/who-can-access?resourceId={payroll}")).ToList();
        var owner = payrollRows.Single(r => r.GetProperty("identity").GetProperty("id").GetGuid() == ann);
        Assert.Equal("modify,change_permissions", Rights(owner));
        Assert.Equal("owner", owner.GetProperty("via").GetString());
        Assert.Equal("delete,read,execute", Rights(payrollRows.Single(r => r.GetProperty("identity").GetProperty("id").GetGuid() == okafor)));
    }

    [Fact]
    public async Task Effective_access_reads_an_identity_s_own_rows_first_then_its_class_and_adds_what_it_owns()
    {
        var lab = await GraphLab.BuildAsync(server);
        using var _ = lab.Collector;
        var client = await AnalystAsync();
        string Paths(JsonElement list) => string.Join('|', Items(list).Select(i => i.GetProperty("resource").GetProperty("name").GetString() + ":" + Rights(i)).Order());

        var dsilva = await client.JsonAsync(HttpMethod.Get, $"/api/v1/graph/effective-access?identityId={await IdentityAsync(lab, "dsilva")}&filter[dataSourceId]={lab.Files}");
        Assert.Equal("Finance:read|Notices:delete,read,execute|Public:modify", Paths(dsilva));
        Assert.All(Items(dsilva), i => Assert.Equal(JsonValueKind.Array, i.GetProperty("broadVia").ValueKind));

        // okafor's zero-rights row on Public hides the signature row there.
        var okafor = await client.JsonAsync(HttpMethod.Get, $"/api/v1/graph/effective-access?identityId={await IdentityAsync(lab, "okafor")}&filter[dataSourceId]={lab.Files}");
        Assert.Equal("Finance:read|Notices:delete,read,execute|Payroll:delete,read,execute", Paths(okafor));

        // ann: her own rows, with the owner's rights merged into Payroll.
        var ann = await client.JsonAsync(HttpMethod.Get, $"/api/v1/graph/effective-access?identityId={await IdentityAsync(lab, "ann")}&filter[dataSourceId]={lab.Files}");
        Assert.Equal("Finance:modify|Notices:delete,read,execute|Payroll:modify,change_permissions|Public:modify", Paths(ann));

        var computer = await client.JsonAsync(HttpMethod.Get, $"/api/v1/graph/effective-access?identityId={await IdentityAsync(lab, "comp1")}&filter[right]=write&filter[dataSourceId]={lab.Files}");
        Assert.Equal("Notices:modify", Paths(computer));
    }

    [Fact]
    public async Task Effective_access_counts_owner_rights_entries_ownership_through_a_group_and_pages_in_the_database()
    {
        var lab = await GraphLab.BuildAsync(server);
        using var _ = lab.Collector;
        var client = await AnalystAsync();
        var at = server.Time.GetUtcNow().AddMinutes(-5);
        object Entry(int ordinal, string sid, long mask) => new
        {
            ordinal, entryKey = $"{sid}:A:{mask:x}:3:0:E", trustee = new { sid }, rights = Array.Empty<string>(), rawMask = mask,
            inheritanceFlags = 3, propagationFlags = 0, allow = true, inherited = false, appliesTo = new[] { "this_folder", "subfolders", "files" },
        };

        // Payroll and Public now belong to Payroll-Team (ann, okafor). Payroll's Owner Rights entry leaves its owner Read alone.
        object Owned(string key, params object[] entries) => new
        {
            op = "replace", resourceKey = key, source = "acl", @protected = true, ownerSid = $"{lab.Domain}-2002", permissionRoot = true, entries, observedAt = at,
        };
        await StageAsync(lab.Collector, lab.Files, "permissions", 2,
            [Owned("v:2", Entry(0, "S-1-3-4", 0x120089)), Owned("v:3", Entry(0, $"{lab.Domain}-1103", 0x1301BF))]);
        await StateAsync(server, lab.Files);
        await RunLaneAsync(server, GraphLab.RefreshJob, lab.Files);

        var url = $"/api/v1/graph/effective-access?identityId={await IdentityAsync(lab, "okafor")}&filter[dataSourceId]={lab.Files}";
        var all = await client.JsonAsync(HttpMethod.Get, url);
        Assert.Equal("Finance:read:|Notices:delete,read,execute:|Payroll:read:owner|Public:change_permissions:owner", string.Join('|', Items(all)
            .Select(i => i.GetProperty("resource").GetProperty("name").GetString() + ":" + Rights(i) + ":" + i.GetProperty("via").GetString()).Order()));

        // A page past the end is empty and still tells the total; the minimum level is applied before counting.
        var beyond = await client.JsonAsync(HttpMethod.Get, url + "&page=2&pageSize=10");
        Assert.Empty(Items(beyond));
        Assert.Equal(4, beyond.GetProperty("total").GetInt64());
        var full = await client.JsonAsync(HttpMethod.Get, url + "&filter[right]=full");
        Assert.Equal(1, full.GetProperty("total").GetInt64());
        Assert.Equal("Public", Items(full).Single().GetProperty("resource").GetProperty("name").GetString());
    }

    [Fact]
    public async Task Resource_grants_show_the_entries_as_granted_and_access_path_explains_each_way_in()
    {
        var lab = await GraphLab.BuildAsync(server);
        using var _ = lab.Collector;
        var client = await AnalystAsync();
        var payroll = await ResourceAsync(lab, "v:2");
        var finance = await ResourceAsync(lab, "v:1");
        var ann = await IdentityAsync(lab, "ann");
        var financeAll = await IdentityAsync(lab, "Finance-All");

        var grants = await client.JsonAsync(HttpMethod.Get, $"/api/v1/graph/resource-grants?resourceId={payroll}");
        var entries = grants.GetProperty("entries").EnumerateArray().ToList();
        Assert.Equal([0, 1], entries.Select(e => e.GetProperty("ordinal").GetInt32()));
        Assert.False(entries[0].GetProperty("allow").GetBoolean());
        Assert.Equal("identity", entries[1].GetProperty("principalKind").GetString());
        Assert.Equal(2, entries[1].GetProperty("memberCount").GetInt32());
        Assert.Equal("modify", Rights(entries[1]));
        Assert.Equal(0x1301BF, entries[1].GetProperty("rawMask").GetInt64());
        Assert.True(grants.GetProperty("inheritanceBroken").GetBoolean());
        Assert.True(grants.GetProperty("isPermissionRoot").GetBoolean());
        Assert.Equal(ann, grants.GetProperty("owners")[0].GetProperty("id").GetGuid());
        Assert.Equal("broad_principal", grants.GetProperty("shareEntries")[0].GetProperty("principalKind").GetString());

        var paths = (await client.JsonAsync(HttpMethod.Get, $"/api/v1/graph/access-path?identityId={ann}&resourceId={finance}")).GetProperty("paths")
            .EnumerateArray().ToList();
        Assert.Equal(2, paths.Count);
        var viaGroup = paths.Single(p => p.GetProperty("entry").GetProperty("trusteeId").GetGuid() == financeAll);
        Assert.Equal([financeAll, ann], viaGroup.GetProperty("groups").EnumerateArray().Select(g => g.GetGuid()));
        Assert.Equal("full_control", Rights(viaGroup.GetProperty("share")));
    }

    [Fact]
    public async Task Nested_members_group_memberships_blast_radius_and_reachable_roots_answer_from_the_same_graph()
    {
        var lab = await GraphLab.BuildAsync(server);
        using var _ = lab.Collector;
        var client = await AnalystAsync();
        var payrollTeam = await IdentityAsync(lab, "Payroll-Team");
        var ann = await IdentityAsync(lab, "ann");
        var dsilva = await IdentityAsync(lab, "dsilva");

        var members = Items(await client.JsonAsync(HttpMethod.Get, $"/api/v1/graph/nested-members?groupId={payrollTeam}"))
            .Select(m => m.GetProperty("identity").GetProperty("name").GetString()).Order();
        Assert.Equal(["ann", "okafor"], members);

        var groups = Items(await client.JsonAsync(HttpMethod.Get, $"/api/v1/graph/group-memberships?identityId={ann}"))
            .Select(m => m.GetProperty("group").GetProperty("name").GetString()).Order();
        Assert.Equal(["Domain Users", "Finance-All", "Payroll-Team"], groups);

        // The tenant holds the other tests' labs too, and dsilva's class (Everyone, Authenticated Users, this lab's Domain Users) also reaches
        // their Notices through Authenticated Users. Totals are checked for consistency; this lab's roots by its source's count.
        var blast = await client.JsonAsync(HttpMethod.Get, $"/api/v1/graph/blast-radius?identityId={dsilva}");
        var total = blast.GetProperty("reachableRoots").GetInt32();
        Assert.Equal(3, blast.GetProperty("byDataSource").EnumerateArray().Single(d => d.GetProperty("id").GetGuid() == lab.Files).GetProperty("roots").GetInt32());
        Assert.Equal(total, blast.GetProperty("byDataSource").EnumerateArray().Sum(d => d.GetProperty("roots").GetInt32()));
        Assert.Equal(total, blast.GetProperty("viaBroadOnly").GetInt32());
        Assert.Equal(0, blast.GetProperty("directEntries").GetInt32());
        var byRight = blast.GetProperty("byRight");
        Assert.Equal(total, byRight.GetProperty("read").GetInt32() + byRight.GetProperty("write").GetInt32() + byRight.GetProperty("full").GetInt32());
        Assert.Equal(1, blast.GetProperty("groups").GetProperty("direct").GetInt32());
        var dsilvaRoots = Items(await client.JsonAsync(HttpMethod.Get, $"/api/v1/graph/reachable-roots?identityId={dsilva}&filter[dataSourceId]={lab.Files}")).ToList();
        Assert.Equal(["read", "write", "write"], dsilvaRoots.Select(r => r.GetProperty("level").GetString()).Order());
        Assert.Equal(JsonValueKind.Null, blast.GetProperty("bySensitivity").ValueKind);

        var roots = Items(await client.JsonAsync(HttpMethod.Get, $"/api/v1/graph/reachable-roots?identityId={ann}&directOnly=true&filter[dataSourceId]={lab.Files}")).ToList();
        Assert.Empty(roots);
        var all = Items(await client.JsonAsync(HttpMethod.Get, $"/api/v1/graph/reachable-roots?identityId={ann}&filter[dataSourceId]={lab.Files}")).ToList();
        Assert.Equal(4, all.Count);
        Assert.Equal(all.Select(r => r.GetProperty("path").GetString()).Order(StringComparer.Ordinal), all.Select(r => r.GetProperty("path").GetString()));
    }

    [Fact]
    public async Task The_graph_endpoints_need_core_graph_query()
    {
        var client = await AnalystAsync(withoutGraph: true);
        var response = await client.GetAsync($"/api/v1/graph/effective-access?identityId={Guid.NewGuid()}");
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }
}

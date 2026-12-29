using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Contracts.Auditing;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Tenancy;
using Lepide.Infrastructure.Testing;
using Lepide.Tests.Integration.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Tests.Integration.Auditor;

/// <summary>Reading audit events (auditor.md §4.2, §4.3): what the "All file and folder activity" report is drawn from.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class EventsApiTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private const string Password = "Long-Enough-Password-2026";
    private static int _address = 120;

    private DateTimeOffset Now => server.Time.GetUtcNow();

    private async Task<AuthClient> SignedInAsync(string host = ServerFixture.HostA, string role = "auditor")
    {
        var tenant = host == ServerFixture.HostA ? server.TenantA : server.TenantB;
        server.Factory.Services.GetRequiredService<IEntitlementOverrides>().Set(tenant.Id, new EntitlementOverride(["auditor"], null, null));
        var email = $"ev{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        await TestUsers.AddLocalUserAsync(server, tenant, email, Password, role);
        var client = new AuthClient(server, host, $"192.0.2.{Interlocked.Increment(ref _address) % 250 + 1}");
        await client.SignInAsync(email, Password);
        return client;
    }

    private async Task<Guid> FileServerAsync()
    {
        var id = Guid.NewGuid();
        await TestUsers.ExecOn(server, server.TenantA, "insert into core.data_sources (id, kind, name, status) values ($1, 'windows_file_server', $2, 'healthy')",
            id, $"fs{id:N}"[..12] + ".lab.lepide.test");
        return id;
    }

    private AuditEventRecord File(Guid source, int minutesAgo, string operation, string path, string who = "sam.roe", string outcome = "success") => new()
    {
        DataSourceId = source,
        OccurredAt = Now.AddMinutes(-minutesAgo),
        Category = "file_activity",
        Operation = operation,
        Outcome = outcome,
        DedupeKey = Guid.NewGuid().ToString("N"),
        ActorName = who,
        TargetKind = "file",
        TargetPath = @"\\fs01.lab.lepide.test\Finance\" + path,
        Extra = new JsonObject { ["process"] = "excel.exe", ["raw"] = new JsonObject { ["accessMask"] = "0x1" } },
        SourceRecords = ["501", "502"],
        WhereHost = "fs01.lab.lepide.test",
        FromIp = "192.0.2.14",
    };

    private async Task StoreAsync(params AuditEventRecord[] records)
    {
        await using var scope = server.Factory.Services.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantContext>().Set(server.TenantA);
        var session = scope.ServiceProvider.GetRequiredService<TenantSession>();
        await session.BeginAsync(CancellationToken.None);
        Assert.All(await scope.ServiceProvider.GetRequiredService<IAuditEventSink>().AppendAsync(records, CancellationToken.None), o => Assert.Equal("stored", o.Status));
        await session.CommitAsync(CancellationToken.None);
    }

    private string List(Guid source, string more = "", int days = 7) =>
        $"/api/v1/auditor/events?filter[occurredAt][gte]={Now.AddDays(-days):yyyy-MM-ddTHH:mm:ssZ}&filter[occurredAt][lte]={Now.AddMinutes(1):yyyy-MM-ddTHH:mm:ssZ}&filter[dataSourceId]={source}{more}";

    private static string[] Paths(JsonElement page) => page.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("target").GetProperty("name").GetString()!).ToArray();

    [Fact]
    public async Task TC_AUD_P_13_file_events_are_listed_newest_first_and_every_filter_narrows_them()
    {
        var (source, other) = (await FileServerAsync(), await FileServerAsync());
        await StoreAsync(File(source, 30, "read", "a.xlsx"), File(source, 20, "delete", "b_100%.xlsx", "ann.lee"), File(source, 10, "read", "c.xlsx", outcome: "failure"));
        await StoreAsync(File(other, 5, "read", "elsewhere.xlsx"));
        var user = await SignedInAsync();

        var all = await user.JsonAsync(HttpMethod.Get, List(source));
        Assert.Equal(["c.xlsx", "b_100%.xlsx", "a.xlsx"], Paths(all));
        Assert.Equal(3, all.GetProperty("total").GetInt64());
        Assert.False(all.GetProperty("totalIsEstimate").GetBoolean());
        var first = all.GetProperty("items")[0];
        Assert.Equal("sam.roe tried to read the file c.xlsx.", first.GetProperty("statement").GetString());
        Assert.EndsWith(".lab.lepide.test", first.GetProperty("dataSource").GetProperty("name").GetString());

        Assert.Equal(["a.xlsx", "b_100%.xlsx", "c.xlsx"], Paths(await user.JsonAsync(HttpMethod.Get, List(source, "&sort=occurredAt"))));
        Assert.Equal(["b_100%.xlsx"], Paths(await user.JsonAsync(HttpMethod.Get, List(source, "&filter[operation]=delete"))));
        Assert.Equal(["c.xlsx"], Paths(await user.JsonAsync(HttpMethod.Get, List(source, "&filter[outcome]=failure"))));
        Assert.Equal(["b_100%.xlsx"], Paths(await user.JsonAsync(HttpMethod.Get, List(source, "&filter[actorName][contains]=ANN"))));
        Assert.Empty(Paths(await user.JsonAsync(HttpMethod.Get, List(source, "&filter[category][in]=permission_change,logon"))));
        Assert.Equal(3, Paths(await user.JsonAsync(HttpMethod.Get, List(source, "&filter[category][in]=permission_change,file_activity&filter[sourceKind]=windows_file_server"))).Length);

        // The path search is a plain "contains": case does not matter and % and _ are ordinary characters.
        Assert.Equal(["b_100%.xlsx"], Paths(await user.JsonAsync(HttpMethod.Get, List(source, "&q=" + Uri.EscapeDataString("FINANCE\\B_100%")))));
        Assert.Empty(Paths(await user.JsonAsync(HttpMethod.Get, List(source, "&q=" + Uri.EscapeDataString("a_xlsx")))));
    }

    [Fact]
    public async Task TC_AUD_P_14_pages_do_not_overlap_and_a_row_opens_with_its_detail()
    {
        var source = await FileServerAsync();
        var at = Now.AddMinutes(-15);
        // Events of the same instant: only the row's own ID keeps the pages apart.
        await StoreAsync([.. Enumerable.Range(0, 23).Select(i => File(source, 15, "read", $"f{i:00}.xlsx") with { OccurredAt = at })]);
        var user = await SignedInAsync();

        var pages = new List<string>();
        for (var page = 1; page <= 3; page++)
        {
            pages.AddRange(Paths(await user.JsonAsync(HttpMethod.Get, List(source, $"&page={page}&pageSize=10"))));
        }

        Assert.Equal(23, pages.Count);
        Assert.Equal(23, pages.Distinct().Count());

        var row = (await user.JsonAsync(HttpMethod.Get, List(source, "&pageSize=10"))).GetProperty("items")[0];
        var address = $"/api/v1/auditor/events/{row.GetProperty("id").GetString()}";
        foreach (var url in new[] { address, address + "?occurredAt=" + Uri.EscapeDataString(row.GetProperty("occurredAt").GetString()!) })
        {
            var detail = await user.JsonAsync(HttpMethod.Get, url);
            Assert.Equal(row.GetProperty("id").GetString(), detail.GetProperty("event").GetProperty("id").GetString());
            Assert.Equal("excel.exe", detail.GetProperty("process").GetString());
            Assert.Equal("0x1", detail.GetProperty("raw").GetProperty("accessMask").GetString());
            Assert.Equal(["501", "502"], detail.GetProperty("sourceRecords").EnumerateArray().Select(s => s.GetString()));
        }

        var missing = await user.JsonAsync(HttpMethod.Get, $"/api/v1/auditor/events/{Guid.NewGuid()}", expected: HttpStatusCode.NotFound);
        Assert.Equal("not_found.event", missing.GetProperty("code").GetString());
    }

    [Fact]
    public async Task TC_AUD_P_13_ranges_and_searches_outside_the_rules_are_refused_with_their_text()
    {
        var source = await FileServerAsync();
        var user = await SignedInAsync();

        async Task Refused(string url, string field, string text)
        {
            var problem = await user.JsonAsync(HttpMethod.Get, url, expected: HttpStatusCode.UnprocessableEntity);
            Assert.Equal(text, problem.GetProperty("errors").GetProperty(field)[0].GetString());
        }

        await Refused(List(source, days: 367), "occurredAt", "Choose a range of 366 days or less.");
        await Refused(List(source, "&q=ab"), "q", "Enter at least 3 characters.");
        await Refused(List(source, "&q=abc", days: 32), "q", "Choose a range of 31 days or less to search paths.");
        await user.JsonAsync(HttpMethod.Get, "/api/v1/auditor/events", expected: HttpStatusCode.BadRequest);
        await user.JsonAsync(HttpMethod.Get, List(source, "&filter[what]=x"), expected: HttpStatusCode.BadRequest);
        await user.JsonAsync(HttpMethod.Get, List(source, "&page=201&pageSize=50"), expected: HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Sources_show_what_has_been_collected_and_leave_removed_ones_out()
    {
        var (quiet, active, removed) = (await FileServerAsync(), await FileServerAsync(), await FileServerAsync());
        await StoreAsync(File(active, 12, "read", "a.xlsx"));
        await TestUsers.ExecOn(server, server.TenantA, "update core.data_sources set removed_at = now() where id = $1", removed);
        await TestUsers.ExecOn(server, server.TenantA,
            """update auditor.source_coverage set gaps = '[{"from":"2026-10-01T08:00:00Z","to":"2026-10-01T09:00:00Z","reason":"events_missed"}]' where data_source_id = $1""", active);
        var user = await SignedInAsync();

        var items = (await user.JsonAsync(HttpMethod.Get, "/api/v1/auditor/sources")).GetProperty("items").EnumerateArray()
            .ToDictionary(i => i.GetProperty("dataSourceId").GetGuid());
        Assert.False(items[quiet].GetProperty("audited").GetBoolean());
        Assert.Equal(JsonValueKind.Null, items[quiet].GetProperty("lastEventAt").ValueKind);
        Assert.True(items[active].GetProperty("audited").GetBoolean());
        Assert.Equal(Now.AddMinutes(-12), items[active].GetProperty("lastEventAt").GetDateTimeOffset(), TimeSpan.FromSeconds(1));
        Assert.Equal("events_missed", items[active].GetProperty("gaps")[0].GetProperty("reason").GetString());
        Assert.DoesNotContain(removed, items.Keys);
    }

    [Fact]
    public async Task Events_need_the_permission_and_the_licence_and_never_leave_their_tenant()
    {
        var source = await FileServerAsync();
        await StoreAsync(File(source, 9, "read", "a.xlsx"));
        var user = await SignedInAsync();
        var id = (await user.JsonAsync(HttpMethod.Get, List(source))).GetProperty("items")[0].GetProperty("id").GetString();

        var stranger = await SignedInAsync(ServerFixture.HostB);
        Assert.Equal(0, (await stranger.JsonAsync(HttpMethod.Get, List(source))).GetProperty("total").GetInt64());
        await stranger.JsonAsync(HttpMethod.Get, $"/api/v1/auditor/events/{id}", expected: HttpStatusCode.NotFound);

        var email = $"no{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        var userId = await TestUsers.AddLocalUserAsync(server, server.TenantA, email, Password, "analyst");
        await TestUsers.AssignRoleAsync(server, server.TenantA, userId, await TestUsers.AddCustomRoleAsync(server, server.TenantA, $"r{userId:N}", "core.home.view"));
        var without = new AuthClient(server, ServerFixture.HostA, "192.0.2.251");
        await without.SignInAsync(email, Password);
        await without.JsonAsync(HttpMethod.Get, List(source), expected: HttpStatusCode.Forbidden);

        server.Factory.Services.GetRequiredService<IEntitlementOverrides>().Set(server.TenantA.Id, new EntitlementOverride([], null, null));
        var refused = await user.JsonAsync(HttpMethod.Get, List(source), expected: HttpStatusCode.Forbidden);
        Assert.Equal("forbidden.licence", refused.GetProperty("code").GetString());
    }
}

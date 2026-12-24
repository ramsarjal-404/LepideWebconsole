using System.Diagnostics;
using Lepide.Tests.Integration.Collection;
using Lepide.Tests.Integration.Infrastructure;
using Xunit.Abstractions;

namespace Lepide.Tests.Performance;

/// <summary>
/// A-COLL-14: effective access of 100,000 permission roots at 100,000 identities refreshes inside the 15-minute budget (QA strategy §7).
/// The job works for 50 seconds of every 60, so the budget holds 14 runs after a wait of up to one minute: 700 seconds of work.
/// </summary>
public sealed class EffectiveAccessPerformance(LargeTenant tenant, ITestOutputHelper output) : IClassFixture<LargeTenant>
{
    private const double WorkSeconds = 14 * 50;

    private Task Exec(string sql, params object[] values) => TestUsers.ExecOn(tenant, tenant.TenantA, sql, values);

    /// <summary>Queues roots of one shape and runs the job once; the seconds each root took.</summary>
    private async Task<double> SecondsPerRootAsync(string shape, int take)
    {
        await Exec("truncate core.effective_access_queue");
        await Exec("insert into core.effective_access_queue (resource_id, priority, queued_at) select id, 1, now() from core.resources where source_key like $1 order by md5(source_key) limit $2",
            shape, take);
        var clock = Stopwatch.StartNew();
        var result = await CollectionSetup.RunLaneAsync(tenant, GraphLab.RefreshJob, tenant.Source);
        clock.Stop();
        var done = result!["refreshed"]!.GetValue<int>();
        output.WriteLine($"{shape} {done} roots in {clock.Elapsed.TotalSeconds:F1} s = {done / clock.Elapsed.TotalSeconds:F0} roots/s");
        return clock.Elapsed.TotalSeconds / done;
    }

    [Fact]
    public async Task A_COLL_14_every_root_of_a_large_tenant_refreshes_inside_the_budget()
    {
        var home = await SecondsPerRootAsync("v:h%", 20_000);
        var department = await SecondsPerRootAsync("v:d%", 2_000);
        var seconds = home * LargeTenant.Homes + department * LargeTenant.Departments;
        output.WriteLine($"all 100,000 roots: {seconds:F0} s of work, budget {WorkSeconds:F0} s");
        Assert.True(seconds <= WorkSeconds, $"All roots need {seconds:F0} s of work; the budget is {WorkSeconds:F0} s.");
    }

    /// <summary>The graph's reads on the full tenant: 95 in 100 inside 500 ms (QA strategy §7, API reads).</summary>
    [Fact]
    public async Task Graph_reads_of_a_large_tenant_answer_inside_the_budget()
    {
        const int Budget = 500;
        const string password = "Long-Enough-Password-2026";
        await TestUsers.AddLocalUserAsync(tenant, tenant.TenantA, "reader@corp.example.com", password);
        var admin = new AuthClient(tenant, ServerFixture.HostA);
        await admin.SignInAsync("reader@corp.example.com", password);
        // The members of the administrators group reach every home folder: 90,000 resources each.
        var administrators = Enumerable.Range(1, 20).Select(m => LargeTenant.User((int)(1 + (7919 + m * 104729L) % LargeTenant.Users))).ToArray();
        var domainUsers = LargeTenant.Id(0x13, 3);
        var reads = new (string Name, Func<int, string> Path)[]
        {
            ("effective-access", n => $"effective-access?identityId={LargeTenant.User(n)}"),
            ("effective-access of an administrator", n => $"effective-access?identityId={administrators[n % administrators.Length]}"),
            ("who-can-access home", n => $"who-can-access?resourceId={LargeTenant.Home(n)}"),
            ("who-can-access department", n => $"who-can-access?resourceId={LargeTenant.Department(n % 1000 * 10 + 10)}"),
            ("who-can-access, broad expanded", n => $"who-can-access?resourceId={LargeTenant.Department(n % 1000 * 10 + 10)}&expandBroad=true"),
            ("access-path", n => $"access-path?identityId={LargeTenant.User(n)}&resourceId={LargeTenant.Home(n)}"),
            ("resource-grants", n => $"resource-grants?resourceId={LargeTenant.Department(n % 1000 * 10 + 10)}"),
            ("nested-members, 1,000", n => $"nested-members?groupId={LargeTenant.Group(4991 + n % 10)}"),
            ("nested-members, Domain Users", _ => $"nested-members?groupId={domainUsers}"),
            ("group-memberships", n => $"group-memberships?identityId={LargeTenant.User(n)}"),
            ("blast-radius", n => $"blast-radius?identityId={LargeTenant.User(n)}"),
            ("blast-radius of an administrator", n => $"blast-radius?identityId={administrators[n % administrators.Length]}"),
            ("reachable-roots", n => $"reachable-roots?identityId={LargeTenant.User(n)}"),
        };
        var slow = new List<string>();
        foreach (var (name, path) in reads)
        {
            // The first call of each read compiles code and fills caches; it is made, and not timed.
            await admin.JsonAsync(HttpMethod.Get, "/api/v1/graph/" + path(2));
            var times = new List<double>();
            for (var i = 0; i < 20; i++)
            {
                var clock = Stopwatch.StartNew();
                await admin.JsonAsync(HttpMethod.Get, "/api/v1/graph/" + path(1 + i * 4001));
                times.Add(clock.Elapsed.TotalMilliseconds);
            }

            times.Sort();
            output.WriteLine($"read {name}: median {times[9]:F0} ms, 95th percentile {times[18]:F0} ms");
            if (times[18] > Budget)
            {
                slow.Add($"{name} {times[18]:F0} ms");
            }
        }

        Assert.True(slow.Count == 0, $"Over {Budget} ms: {string.Join("; ", slow)}");
    }
}

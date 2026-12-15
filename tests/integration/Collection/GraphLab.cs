using Lepide.Tests.Integration.Infrastructure;
using static Lepide.Tests.Integration.Collection.CollectionSetup;

namespace Lepide.Tests.Integration.Collection;

/// <summary>
/// The users, groups, share and folders of the worked examples of core-collection.md §9.14.4, collected from a directory source and a file
/// server source and refreshed: Finance (share Everyone full control; Finance-All modify, Domain Users read), Payroll (owned by ann; deny
/// write for okafor, Payroll-Team modify), Public (deny full control for okafor, Domain Users modify), Notices (deny write for Domain Users,
/// Authenticated Users modify).
/// </summary>
public sealed record GraphLab(FakeCollector Collector, Guid Directory, Guid Files, string Domain)
{
    public const string RefreshJob = "core.graph.refresh_effective_access";
    public const string Host = "fs01.lab.lepide.test";

    /// <summary>The users, groups and folders of the worked examples, ingested and refreshed.</summary>
    public static async Task<GraphLab> BuildAsync(ServerFixture server)
    {
        var at = server.Time.GetUtcNow().AddMinutes(-30);
        var (collector, directory) = await EnrolledWithSourceAsync(server);
        var files = await NewSourceAsync(server, server.TenantA, collector.CollectorId, "windows_file_server");
        var domain = $"S-1-5-21-{Random.Shared.Next(100_000_000, 999_999_999)}-{Random.Shared.Next(100_000_000, 999_999_999)}-1";
        object User(string name, int rid, string kind = "user") =>
            new { op = "upsert", sourceKey = "guid-" + name, kind, sid = $"{domain}-{rid}", name, enabled = true, observedAt = at };
        object Group(string name, int rid) => new { op = "upsert", sourceKey = "guid-" + name, kind = "group", sid = $"{domain}-{rid}", name, observedAt = at };
        object Members(string group, params string[] members) =>
            new { op = "replace", groupKey = "guid-" + group, members = members.Select(m => new { sourceKey = "guid-" + m }).ToArray(), observedAt = at };

        await StageAsync(collector, directory, "identities", 1,
        [
            User("ann", 1101), User("okafor", 1102), User("dsilva", 1103), User("comp1", 1104, "computer"),
            Group("Domain Users", 513), Group("Finance-All", 2001), Group("Payroll-Team", 2002),
        ]);
        await StageAsync(collector, directory, "memberships", 1,
        [
            Members("Domain Users", "ann", "okafor", "dsilva"), Members("Finance-All", "ann"), Members("Payroll-Team", "ann", "okafor"),
        ]);
        await StateAsync(server, directory);

        object Folder(string key, string parent, string name) => new
        {
            op = "upsert", sourceKey = key, kind = "folder", parentKey = parent, path = parent == "share:finance" ? $@"\\{Host}\Finance" : $@"\\{Host}\Finance\{name}",
            name, observedAt = at,
        };
        object Entry(int ordinal, string sid, bool allow, long mask) => new
        {
            ordinal, entryKey = $"{sid}:{(allow ? "A" : "D")}:{mask:x}:3:0:E", trustee = new { sid }, rights = Array.Empty<string>(), rawMask = mask,
            inheritanceFlags = 3, propagationFlags = 0, allow, inherited = false, appliesTo = new[] { "this_folder", "subfolders", "files" },
        };
        object Acl(string key, string source, params object[] entries) =>
            new { op = "replace", resourceKey = key, source, @protected = true, permissionRoot = true, entries, observedAt = at };
        object Owned(string key, string owner, params object[] entries) =>
            new { op = "replace", resourceKey = key, source = "acl", @protected = true, ownerSid = owner, permissionRoot = true, entries, observedAt = at };

        await StageAsync(collector, files, "resources", 1,
        [
            new { op = "upsert", sourceKey = "share:finance", kind = "share", path = $@"\\{Host}\Finance", name = "Finance", observedAt = at },
            Folder("v:1", "share:finance", "Finance"), Folder("v:2", "v:1", "Payroll"), Folder("v:3", "v:1", "Public"), Folder("v:4", "v:1", "Notices"),
        ]);
        await StageAsync(collector, files, "permissions", 1,
        [
            Acl("share:finance", "share", Entry(0, "S-1-1-0", true, 0x1F01FF)),
            Acl("v:1", "acl", Entry(0, $"{domain}-2001", true, 0x1301BF), Entry(1, $"{domain}-513", true, 0x120089)),
            Owned("v:2", $"{domain}-1101", Entry(0, $"{domain}-1102", false, 0x116), Entry(1, $"{domain}-2002", true, 0x1301BF)),
            Acl("v:3", "acl", Entry(0, $"{domain}-1102", false, 0x1F01FF), Entry(1, $"{domain}-513", true, 0x1301BF)),
            Acl("v:4", "acl", Entry(0, $"{domain}-513", false, 0x116), Entry(1, "S-1-5-11", true, 0x1301BF)),
        ]);
        await StateAsync(server, files);
        await RunLaneAsync(server, RefreshJob, files);
        return new GraphLab(collector, directory, files, domain);
    }
}

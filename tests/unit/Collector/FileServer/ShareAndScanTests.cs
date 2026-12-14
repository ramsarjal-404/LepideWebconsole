using System.Text;
using System.Text.Json.Nodes;
using Lepide.Collector.FileServer;
using Lepide.Contracts.Collection.V1;
using Lepide.Core.Collection.Ingestion;
using Microsoft.Extensions.Time.Testing;

namespace Lepide.Tests.Unit.Collector.FileServer;

/// <summary>core-collection.md §9.9.2 share enumeration, §9.9.3 the structure and permission walk, §9.9.4 local users and groups.</summary>
public sealed class ShareAndScanTests
{
    private const uint Disk = 0;
    private const uint Special = 0x80000000;
    private const string Admins = "S-1-5-32-544";
    private const string Finance = "S-1-5-21-1000-2000-3000-1201";

    private static readonly ShareInfo[] Defined =
    [
        new("ADMIN$", @"C:\Windows", "Remote Admin", Disk | Special),
        new("C$", @"C:\", "Default share", Disk | Special),
        new("D$", @"D:\", "Default share", Disk | Special),
        new("IPC$", "", "Remote IPC", 3 | Special),
        new("print$", @"C:\Windows\system32\spool\drivers", "Printer Drivers", Disk),
        new("Laser", "", "Printer", 1),
        new("Finance", @"D:\Shares\Finance", "Finance team", Disk),
        new("Payroll$", @"D:\Shares\Finance\Payroll", null, Disk),
        new("Projects", @"E:\Projects", null, Disk),
    ];

    [Fact]
    public void Only_disk_shares_a_person_created_are_audited_hidden_ones_included()
    {
        var table = new ShareTable("fs01", Defined);

        Assert.Equal(["Finance", "Payroll$", "Projects"], table.Shares.Select(s => s.Name));
    }

    [Fact]
    public void A_local_path_maps_to_the_share_with_the_longest_local_path()
    {
        var table = new ShareTable("fs01", Defined);

        Assert.Equal(@"\\fs01\Finance\Budget\2027.xlsx", table.ToUnc(@"D:\Shares\Finance\Budget\2027.xlsx"));
        Assert.Equal(@"\\fs01\Payroll$\may.xlsx", table.ToUnc(@"d:\shares\finance\payroll\may.xlsx"));
        Assert.Equal(@"\\fs01\Finance", table.ToUnc(@"D:\Shares\Finance"));
        Assert.Null(table.ToUnc(@"D:\Shares\FinanceOld\a.txt"));
        Assert.Null(table.ToUnc(@"C:\Windows\notepad.exe"));
    }

    [Fact]
    public void Remote_mode_walks_through_the_administrative_share_of_the_local_path() =>
        Assert.Equal(@"\\fs01.lab.lepide.test\D$\Shares\Finance", ShareTable.AdministrativePath("fs01.lab.lepide.test", @"D:\Shares\Finance"));

    [Fact]
    public void A_share_becomes_a_resource_the_server_reads()
    {
        var at = new DateTimeOffset(2026, 12, 14, 10, 0, 0, TimeSpan.Zero);
        var json = new ShareTable("fs01", Defined).ShareResource(Defined[6], at);

        var read = BatchPayload.Read<ResourceRecordV1>(Encoding.UTF8.GetBytes(json.ToJsonString()))!;
        Assert.Equal("share:finance", read.SourceKey);
        Assert.Equal("share", read.Kind);
        Assert.Equal(@"\\fs01\Finance", read.Path);
        Assert.Equal(@"D:\Shares\Finance", read.Attributes!["localPath"]!.GetValue<string>());
        Assert.Equal("Finance team", read.Attributes["remark"]!.GetValue<string>());
    }

    /// <summary>An in-memory folder tree keyed by local path.</summary>
    private sealed class Tree : IFolderTree
    {
        public Dictionary<string, (FolderInfo Info, SecurityInfo Security)> Folders { get; } = new(StringComparer.OrdinalIgnoreCase);

        public HashSet<string> Denied { get; } = new(StringComparer.OrdinalIgnoreCase);

        public void Add(string path, string key, SecurityInfo security, bool reparse = false, int files = 2) =>
            Folders[path] = (new FolderInfo(key, new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero), files * 100, files, reparse), security);

        public FolderInfo ReadFolder(string localPath) => Denied.Contains(localPath) ? throw new UnauthorizedAccessException(localPath) : Folders[localPath].Info;

        public SecurityInfo ReadSecurity(string localPath) => Folders[localPath].Security;

        public IReadOnlyList<string> SubFolders(string localPath) =>
            Folders.Keys.Where(k => k.StartsWith(localPath + "\\", StringComparison.OrdinalIgnoreCase) && !k[(localPath.Length + 1)..].Contains('\\')).Order().ToList();
    }

    private static SecurityInfo Plain(bool inherited) => new(Admins, false,
        [new AclEntry(Admins, true, 0x1F01FF, 3, 0, inherited), new AclEntry(Finance, true, 0x1301BF, 3, 0, inherited)]);

    [Fact]
    public void The_walk_sends_every_folder_and_entries_only_for_permission_roots()
    {
        var tree = new Tree();
        tree.Add(@"D:\Shares\Finance", "vol1:01", Plain(false));
        tree.Add(@"D:\Shares\Finance\Budget", "vol1:02", Plain(true));
        tree.Add(@"D:\Shares\Finance\Budget\2027", "vol1:03", Plain(true));
        tree.Add(@"D:\Shares\Finance\Board", "vol1:04", new SecurityInfo(Admins, true, [new AclEntry(Admins, true, 0x1F01FF, 3, 0, false)]));
        tree.Add(@"D:\Shares\Finance\Link", "vol1:05", Plain(true), reparse: true);
        tree.Add(@"D:\Shares\Finance\Link\Inside", "vol1:06", Plain(true));
        var shares = new ShareTable("fs01", [new ShareInfo("Finance", @"D:\Shares\Finance", null, 0)]);

        var result = new StructureScanner(tree, shares, new FakeTimeProvider(new DateTimeOffset(2026, 12, 14, 10, 0, 0, TimeSpan.Zero))).Scan();

        var folders = result.Resources.Where(r => r["kind"]!.GetValue<string>() == "folder").ToList();
        Assert.Equal(["vol1:01", "vol1:04", "vol1:02", "vol1:05", "vol1:03"], folders.Select(f => f["sourceKey"]!.GetValue<string>()));
        Assert.Contains(result.Resources, r => r["sourceKey"]!.GetValue<string>() == "share:finance");
        var root = folders[0];
        Assert.Equal("share:finance", root["parentKey"]!.GetValue<string>());
        Assert.Equal(@"\\fs01\Finance", root["path"]!.GetValue<string>());
        Assert.Equal(0, root["attributes"]!["depth"]!.GetValue<int>());
        var budget2027 = folders.Single(f => f["sourceKey"]!.GetValue<string>() == "vol1:03");
        Assert.Equal("vol1:02", budget2027["parentKey"]!.GetValue<string>());
        Assert.Equal(@"\\fs01\Finance\Budget\2027", budget2027["path"]!.GetValue<string>());
        Assert.Equal("2027", budget2027["name"]!.GetValue<string>());
        Assert.Equal(Admins, budget2027["ownerSid"]!.GetValue<string>());
        Assert.Equal(200, budget2027["sizeBytes"]!.GetValue<long>());
        Assert.Equal(2, budget2027["attributes"]!["fileCount"]!.GetValue<int>());
        Assert.True(folders.Single(f => f["sourceKey"]!.GetValue<string>() == "vol1:05")["attributes"]!["reparsePoint"]!.GetValue<bool>());

        var roots = result.Permissions.Where(p => p["permissionRoot"]!.GetValue<bool>()).Select(p => p["resourceKey"]!.GetValue<string>()).ToList();
        Assert.Equal(["vol1:01", "vol1:04"], roots);
        Assert.Equal(5, result.Permissions.Count(p => p["source"]!.GetValue<string>() == "acl"));
        Assert.All(result.Permissions.Where(p => !p["permissionRoot"]!.GetValue<bool>()), p => Assert.Empty(p["entries"]!.AsArray()));
        Assert.Equal(2, result.Roots);
    }

    [Fact]
    public void A_folder_the_walk_cannot_open_is_reported_and_the_rest_goes_on()
    {
        var tree = new Tree();
        tree.Add(@"D:\Shares\Finance", "vol1:01", Plain(false));
        tree.Add(@"D:\Shares\Finance\Secret", "vol1:02", Plain(true));
        tree.Add(@"D:\Shares\Finance\Open", "vol1:03", Plain(true));
        tree.Denied.Add(@"D:\Shares\Finance\Secret");
        var shares = new ShareTable("fs01", [new ShareInfo("Finance", @"D:\Shares\Finance", null, 0)]);

        var result = new StructureScanner(tree, shares, TimeProvider.System).Scan();

        Assert.Equal([@"\\fs01\Finance\Secret"], result.Unreadable);
        Assert.Contains(result.Resources, r => r["sourceKey"]!.GetValue<string>() == "vol1:03");
    }

    [Fact]
    public void Local_users_and_groups_become_identities_and_member_lists()
    {
        var at = new DateTimeOffset(2026, 12, 14, 10, 0, 0, TimeSpan.Zero);
        var local = "S-1-5-21-9-9-9-1001";
        var (identities, memberships) = LocalAccounts.Map("fs01",
            [new LocalUser(local, "backup", "Backup operator", true)],
            [new LocalGroup(Admins, "Administrators", "Full access", [local, "S-1-5-21-1000-2000-3000-512"])], at);

        var user = BatchPayload.Read<IdentityRecordV1>(Encoding.UTF8.GetBytes(identities[0].ToJsonString()))!;
        Assert.Equal(local, user.SourceKey);
        Assert.Equal("user", user.Kind);
        Assert.Equal(@"fs01\backup", user.Name);
        Assert.True(user.Attributes!["local"]!.GetValue<bool>());
        Assert.Equal("group", identities[1]["kind"]!.GetValue<string>());

        var members = BatchPayload.Read<MembershipRecordV1>(Encoding.UTF8.GetBytes(memberships[0].ToJsonString()))!;
        Assert.Equal("replace", members.Op);
        Assert.Equal(Admins, members.GroupKey);
        Assert.Equal(local, members.Members![0].SourceKey);
        Assert.Null(members.Members[1].SourceKey);
        Assert.Equal("S-1-5-21-1000-2000-3000-512", members.Members[1].Sid);
    }
}

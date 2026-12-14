using System.Text;
using System.Text.Json.Nodes;
using Lepide.Collector.FileServer;
using Lepide.Contracts.Collection.V1;
using Lepide.Core.Collection.Ingestion;

namespace Lepide.Tests.Unit.Collector.FileServer;

/// <summary>core-collection.md §9.9.3 steps 4 to 6: the rights vocabulary, the entry fields and the permission-root rules.</summary>
public sealed class AclTests
{
    private const string Admins = "S-1-5-32-544";
    private const string Users = "S-1-5-32-545";
    private const string Finance = "S-1-5-21-1000-2000-3000-1201";
    private const string Ann = "S-1-5-21-1000-2000-3000-1105";
    private const string CreatorOwner = "S-1-3-0";

    // Flags: inheritance 1 object, 2 container; propagation 1 no-propagate, 2 inherit-only.
    private static AclEntry Explicit(string sid, uint mask, int inheritance = 3, int propagation = 0, bool allow = true) => new(sid, allow, mask, inheritance, propagation, false);

    private static AclEntry Inherited(string sid, uint mask, int inheritance = 3, int propagation = 0, bool allow = true) => new(sid, allow, mask, inheritance, propagation, true);

    private static SecurityInfo Sd(string owner, params AclEntry[] entries) => new(owner, false, entries);

    [Theory]
    [InlineData(0x1F01FFu, new[] { "full_control" })]
    [InlineData(0x1301BFu, new[] { "modify" })]
    [InlineData(0x1201BFu | 0x40000u, new[] { "write", "read", "execute", "change_permissions" })]
    [InlineData(0x1200A9u, new[] { "read", "execute" })]
    [InlineData(0x120089u, new[] { "read" })]
    [InlineData(0x1301BFu | 0x80000u, new[] { "modify", "take_ownership" })]
    [InlineData(0x10000u, new[] { "delete" })]
    [InlineData(0x40u, new[] { "delete" })]
    [InlineData(0x4u, new[] { "write" })]
    public void Step_6_names_a_mask_with_the_reduced_vocabulary(uint mask, string[] names) => Assert.Equal(names, FileRights.Names(mask));

    [Theory]
    [InlineData(0x10000000u, 0x1F01FFu)]
    [InlineData(0x80000000u, 0x120089u)]
    [InlineData(0x40000000u, 0x120116u)]
    [InlineData(0x20000000u, 0x1200A0u)]
    [InlineData(0xA0000000u, 0x1200A9u)]
    [InlineData(0x1301BFu, 0x1301BFu)]
    public void Generic_rights_are_mapped_to_specific_ones_and_nothing_else_changes(uint mask, uint mapped) => Assert.Equal(mapped, FileRights.MapGeneric(mask));

    [Theory]
    [InlineData(3, 0, new[] { "this_folder", "subfolders", "files" })]
    [InlineData(0, 0, new[] { "this_folder" })]
    [InlineData(2, 2, new[] { "subfolders" })]
    [InlineData(1, 2, new[] { "files" })]
    [InlineData(3, 1, new[] { "this_folder", "subfolders", "files", "one_level" })]
    public void Applies_to_is_derived_from_the_flags(int inheritance, int propagation, string[] expected) =>
        Assert.Equal(expected, FileRights.AppliesTo(inheritance, propagation));

    [Fact]
    public void An_entry_carries_its_key_ordinal_and_raw_fields()
    {
        var entry = FileRights.Entry(new AclEntry(Finance, false, 0x10000000, 3, 0, true), 4);

        Assert.Equal($"{Finance}:D:1f01ff:3:0:I", entry["entryKey"]!.GetValue<string>());
        Assert.Equal(4, entry["ordinal"]!.GetValue<int>());
        Assert.Equal(0x1F01FF, entry["rawMask"]!.GetValue<long>());
        Assert.False(entry["allow"]!.GetValue<bool>());
        Assert.True(entry["inherited"]!.GetValue<bool>());
        Assert.Equal(Finance, entry["trustee"]!["sid"]!.GetValue<string>());
        Assert.Equal(["full_control"], entry["rights"]!.AsArray().Select(r => r!.GetValue<string>()));
    }

    [Fact]
    public void A_folder_with_plain_inheritance_is_not_a_root()
    {
        var parent = Sd(Admins, Explicit(Admins, 0x1F01FF), Explicit(Finance, 0x1301BF));
        var child = Sd(Admins, Inherited(Admins, 0x1F01FF), Inherited(Finance, 0x1301BF));

        Assert.False(PermissionRoots.IsRoot(child, parent, isShareRoot: false));
        Assert.True(PermissionRoots.IsRoot(child, parent, isShareRoot: true));
        Assert.True(PermissionRoots.IsRoot(child, null, isShareRoot: false));
    }

    [Fact]
    public void Protection_or_an_explicit_entry_makes_a_root()
    {
        var parent = Sd(Admins, Explicit(Admins, 0x1F01FF));
        Assert.True(PermissionRoots.IsRoot(new SecurityInfo(Admins, true, [Inherited(Admins, 0x1F01FF)]), parent, false));
        Assert.True(PermissionRoots.IsRoot(Sd(Admins, Explicit(Ann, 0x120089), Inherited(Admins, 0x1F01FF)), parent, false));
    }

    [Fact]
    public void A_moved_folder_that_kept_its_old_inherited_entries_is_a_root()
    {
        var parent = Sd(Admins, Explicit(Admins, 0x1F01FF));
        var moved = Sd(Admins, Inherited(Admins, 0x1F01FF), Inherited(Users, 0x1200A9));

        Assert.True(PermissionRoots.IsRoot(moved, parent, false));
    }

    [Fact]
    public void The_child_of_a_this_folder_only_entry_is_a_root_because_it_lacks_the_entry()
    {
        var parent = Sd(Admins, Explicit(Admins, 0x1F01FF), Explicit(Users, 0x1200A9, inheritance: 0));
        var child = Sd(Admins, Inherited(Admins, 0x1F01FF));

        Assert.True(PermissionRoots.IsRoot(child, parent, false));
    }

    [Fact]
    public void The_child_of_an_inherit_only_entry_is_a_root_and_its_own_child_is_not()
    {
        var parent = Sd(Admins, Explicit(Admins, 0x1F01FF), Explicit(Finance, 0x1301BF, inheritance: 3, propagation: 2));
        var child = Sd(Admins, Inherited(Admins, 0x1F01FF), Inherited(Finance, 0x1301BF));
        var grandchild = Sd(Admins, Inherited(Admins, 0x1F01FF), Inherited(Finance, 0x1301BF));

        Assert.True(PermissionRoots.IsRoot(child, parent, false));
        Assert.False(PermissionRoots.IsRoot(grandchild, child, false));
    }

    [Fact]
    public void Under_a_one_level_entry_the_child_has_it_and_the_grandchild_is_a_root_without_it()
    {
        var parent = Sd(Admins, Explicit(Admins, 0x1F01FF), Explicit(Finance, 0x1301BF, inheritance: 3, propagation: 1));
        var child = Sd(Admins, Inherited(Admins, 0x1F01FF), Inherited(Finance, 0x1301BF, inheritance: 0));
        var grandchild = Sd(Admins, Inherited(Admins, 0x1F01FF));

        Assert.False(PermissionRoots.IsRoot(child, parent, false));
        Assert.True(PermissionRoots.IsRoot(grandchild, child, false));
    }

    [Fact]
    public void Creator_owner_yields_an_inherit_only_entry_and_one_for_the_childs_owner_which_makes_a_root()
    {
        var parent = Sd(Admins, Explicit(Admins, 0x1F01FF), Explicit(CreatorOwner, 0x1F01FF, inheritance: 3, propagation: 2));

        var propagated = PermissionRoots.Propagate(parent, Ann);
        Assert.Contains(propagated, e => e.Sid == CreatorOwner && e.PropagationFlags == 2 && e.Inherited);
        Assert.Contains(propagated, e => e.Sid == Ann && e.InheritanceFlags == 0 && e.PropagationFlags == 0 && e.Inherited);

        var child = Sd(Ann, Inherited(Admins, 0x1F01FF), Inherited(Ann, 0x1F01FF, inheritance: 0), Inherited(CreatorOwner, 0x1F01FF, inheritance: 3, propagation: 2));
        Assert.True(PermissionRoots.IsRoot(child, parent, false));
    }

    [Fact]
    public void A_root_record_carries_the_complete_dacl_and_another_folder_an_empty_list()
    {
        var at = new DateTimeOffset(2026, 12, 14, 10, 0, 0, TimeSpan.Zero);
        var sd = new SecurityInfo(Admins, true, [Explicit(Admins, 0x1F01FF), Inherited(Finance, 0x1301BF), Explicit(Ann, 0x10000, allow: false)]);

        var root = PermissionRoots.Record("1a2b:0000000000000000000000000000000f", "acl", sd, true, at);
        var other = PermissionRoots.Record("1a2b:0000000000000000000000000000001f", "acl", sd, false, at);

        Assert.Equal("replace", root["op"]!.GetValue<string>());
        Assert.True(root["protected"]!.GetValue<bool>());
        Assert.True(root["permissionRoot"]!.GetValue<bool>());
        Assert.Equal([0, 1, 2], root["entries"]!.AsArray().Select(e => e!["ordinal"]!.GetValue<int>()));
        Assert.Empty(other["entries"]!.AsArray());
        Assert.False(other["permissionRoot"]!.GetValue<bool>());

        var read = BatchPayload.Read<PermissionRecordV1>(Encoding.UTF8.GetBytes(root.ToJsonString()))!;
        Assert.Equal("acl", read.Source);
        Assert.Equal(3, read.Entries!.Length);
        Assert.Equal(Finance, read.Entries[1].Trustee!.Sid);
        Assert.True(read.Entries[1].Inherited);
        Assert.Equal(["this_folder", "subfolders", "files"], read.Entries[1].AppliesTo!);
    }
}

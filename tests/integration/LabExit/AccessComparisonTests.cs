using Lepide.Contracts.Graph;

namespace Lepide.Tests.Integration.LabExit;

/// <summary>GT-03's comparison rule on its own: equal both ways, names from masks, grants entry for entry.</summary>
public sealed class AccessComparisonTests
{
    private const string Ann = "S-1-5-21-1-2-3-1101";
    private const string Bob = "S-1-5-21-1-2-3-1102";
    private const string Path = @"\\fs01.lab.lepide.test\Finance";

    private static readonly AccessManifestFolder Folder = new(Path, Ann,
        [new ManifestGrant(Ann, true, AccessRights.Modify, 3, 0, false), new ManifestGrant("S-1-5-11", false, 0x116, 3, 0, true)],
        [new ManifestAccess(Ann, AccessRights.Modify | 0x60000), new ManifestAccess(Bob, 0x100000)]);

    private static readonly AccessManifest Manifest = new("r1", "fs01.lab.lepide.test", [new(Ann, @"LAB\ann", "user"), new(Bob, @"LAB\bob", "user")], [Folder]);

    [Fact]
    public void Equal_answers_give_no_difference_and_a_mask_with_no_named_right_is_no_access()
    {
        Assert.Empty(AccessComparison.WhoCanAccess(Manifest, Folder, [new ProductHolder(Ann, ["modify", "change_permissions"]), new ProductHolder(Bob, [])]));
        Assert.Empty(AccessComparison.EffectiveAccess(Manifest, Ann, [new ProductReach(Path, ["change_permissions", "modify"]), new ProductReach(@"\\fs01.lab.lepide.test\Other", ["read"])]));
        Assert.Empty(AccessComparison.EffectiveAccess(Manifest, Bob, []));
    }

    [Fact]
    public void A_missing_extra_or_different_answer_is_named_both_ways()
    {
        Assert.Equal(
            [$@"WhoCanAccess {Path}: LAB\ann ({Ann}) Windows change_permissions,modify, product modify", $@"WhoCanAccess {Path}: LAB\bob ({Bob}) Windows no access, product read"],
            AccessComparison.WhoCanAccess(Manifest, Folder, [new ProductHolder(Ann, ["modify"]), new ProductHolder(Bob, ["read"])]));
        Assert.Equal([$@"EffectiveAccess LAB\ann ({Ann}): {Path} Windows change_permissions,modify, product no access"], AccessComparison.EffectiveAccess(Manifest, Ann, []));
    }

    [Fact]
    public void Grants_are_compared_entry_for_entry_in_order()
    {
        Assert.Empty(AccessComparison.ResourceGrants(Folder, [new ProductGrant(Ann, true, AccessRights.Modify, 3, 0, false), new ProductGrant("s-1-5-11", false, 0x116, 3, 0, true)]));
        var swapped = AccessComparison.ResourceGrants(Folder, [new ProductGrant("S-1-5-11", false, 0x116, 3, 0, true), new ProductGrant(Ann, true, AccessRights.Modify, 3, 0, false)]);
        Assert.Equal(2, swapped.Count);
        Assert.Equal([$"ResourceGrants {Path} entry 1: Get-Acl S-1-5-11 deny 0x116 inheritance 3 propagation 0 inherited, product no entry"],
            AccessComparison.ResourceGrants(Folder, [new ProductGrant(Ann, true, AccessRights.Modify, 3, 0, false)]));
        Assert.Single(AccessComparison.ResourceGrants(Folder, [new ProductGrant(Ann, true, AccessRights.Modify, 3, 2, false), new ProductGrant("S-1-5-11", false, 0x116, 3, 0, true)]));
    }
}

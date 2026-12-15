using Lepide.Contracts.Graph;
using Lepide.Core.Graph;

namespace Lepide.Tests.Unit.Collection;

/// <summary>
/// The mask walk of core-collection.md §9.14.4 and the rights vocabulary of §9.9.3 step 6, checked against the section's four worked
/// examples.
/// </summary>
public sealed class EffectiveAccessWalkTests
{
    private static readonly Guid Ann = Guid.NewGuid();
    private static readonly Guid Okafor = Guid.NewGuid();
    private static readonly Guid FinanceAll = Guid.NewGuid();
    private static readonly Guid PayrollTeam = Guid.NewGuid();
    private static readonly Guid DomainUsers = Guid.NewGuid();
    private static readonly Guid AuthenticatedUsers = Guid.NewGuid();
    private static readonly Guid Everyone = Guid.NewGuid();

    private static AccessEntry Allow(int ordinal, Guid trustee, long mask) => new(ordinal, trustee, true, mask, true);

    private static AccessEntry Deny(int ordinal, Guid trustee, long mask) => new(ordinal, trustee, false, mask, true);

    [Theory]
    [InlineData(0x1F01FFL, "full_control")]
    [InlineData(0x1301BFL, "modify")]
    [InlineData(0x120089L, "read")]
    [InlineData(0x1200A9L, "read,execute")]
    [InlineData(0x1300A9L, "delete,read,execute")]
    [InlineData(0x1301BFL | 0x040000L, "modify,change_permissions")]
    [InlineData(0x60000L, "change_permissions")]
    [InlineData(0L, "")]
    public void Names_follow_the_rights_table_and_its_reduction(long mask, string names) =>
        Assert.Equal(names, string.Join(',', AccessRights.Names(mask)));

    [Fact]
    public void Levels_reduce_names_to_read_write_or_full_and_an_empty_list_is_none()
    {
        Assert.Equal(RightsLevel.Full, RightsLevel.From(["read", "take_ownership"]));
        Assert.Equal(RightsLevel.Write, RightsLevel.From(["modify"]));
        Assert.Equal(RightsLevel.Read, RightsLevel.From(["read", "execute"]));
        Assert.Equal(RightsLevel.None, RightsLevel.From([]));
        Assert.Equal(0x1301BFL | 0x120089L, AccessRights.MaskOf(["modify", "read"]));
    }

    [Fact]
    public void Example_1_a_deny_before_an_allow_removes_the_denied_bits_from_what_the_group_grants()
    {
        AccessEntry[] payroll = [Deny(0, Okafor, 0x116), Allow(1, PayrollTeam, 0x1301BF)];

        Assert.Equal(0x1301BFL, AccessWalk.Walk(payroll, [Ann, PayrollTeam]).Granted);
        var okafor = AccessWalk.Walk(payroll, [Okafor, PayrollTeam]);
        Assert.Equal(0x1300A9L, okafor.Granted);
        Assert.Equal(["delete", "read", "execute"], AccessRights.Names(okafor.Granted));
        Assert.Equal(0L, AccessWalk.Walk(payroll, [Everyone]).Granted);

        // Finance: the DACL gives Domain Users read; the share gives Everyone full control; the AND is read.
        AccessEntry[] finance = [Allow(0, FinanceAll, 0x1301BF), Allow(1, DomainUsers, 0x120089)];
        AccessEntry[] share = [Allow(0, Everyone, 0x1F01FF)];
        HashSet<Guid> signature = [DomainUsers, Everyone];
        Assert.Equal(0x120089L, AccessWalk.Walk(finance, signature).Granted & AccessWalk.Walk(share, signature).Granted);
    }

    [Fact]
    public void Example_3_a_deny_on_domain_users_reduces_only_the_signatures_that_hold_it()
    {
        AccessEntry[] notices = [Deny(0, DomainUsers, 0x116), Allow(1, AuthenticatedUsers, 0x1301BF)];

        Assert.Equal(["delete", "read", "execute"], AccessRights.Names(AccessWalk.Walk(notices, [DomainUsers, AuthenticatedUsers, Everyone]).Granted));
        Assert.Equal(["modify"], AccessRights.Names(AccessWalk.Walk(notices, [AuthenticatedUsers, Everyone]).Granted));
    }

    [Fact]
    public void Example_4_a_deny_on_everyone_after_an_allow_still_removes_only_bits_not_yet_granted()
    {
        // Allow Modify for Domain Users first, then deny Write for Everyone: Windows grants in order, so the earlier allow keeps its bits.
        AccessEntry[] inOrder = [Allow(0, DomainUsers, 0x1301BF), Deny(1, Everyone, 0x116)];
        Assert.Equal(0x1301BFL, AccessWalk.Walk(inOrder, [DomainUsers, Everyone]).Granted);

        // In the canonical order the deny comes first: read, execute, delete.
        AccessEntry[] canonical = [Deny(0, Everyone, 0x116), Allow(1, DomainUsers, 0x1301BF)];
        var result = AccessWalk.Walk(canonical, [DomainUsers, Everyone]);
        Assert.Equal(["delete", "read", "execute"], AccessRights.Names(result.Granted));
        Assert.Equal(0x116L, result.Denied);
    }

    [Fact]
    public void Entries_that_do_not_apply_to_the_object_and_entries_out_of_order_are_handled_as_windows_does()
    {
        AccessEntry[] entries = [new(2, Ann, true, 0x1F01FF, false), Allow(1, Ann, 0x120089), Deny(0, Ann, 0x1)];

        // Walked by ordinal: the deny on read data comes first; the inherit-only full control does not apply to the object itself.
        Assert.Equal(0x120088L, AccessWalk.Walk(entries, [Ann]).Granted);
    }
}

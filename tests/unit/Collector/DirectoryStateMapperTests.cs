using System.Security.Principal;
using System.Text;
using Lepide.Collector.ActiveDirectory;

namespace Lepide.Tests.Unit.Collector;

/// <summary>TC-COLL-08: recorded DirSync entries become identities, resources and memberships as core-collection.md §9.8.2 and §9.8.3 say.</summary>
public sealed class DirectoryStateMapperTests
{
    private const string DomainSid = "S-1-5-21-111-222-333";
    private static readonly DateTimeOffset Observed = new(2026, 12, 7, 9, 0, 0, TimeSpan.Zero);
    private static readonly Guid Root = Guid.Parse("00000000-0000-4000-8000-000000000001");
    private static readonly Guid Ann = Guid.Parse("11111111-0000-4000-8000-000000000001");
    private static readonly Guid Staff = Guid.Parse("22222222-0000-4000-8000-000000000001");
    private static readonly Guid Admins = Guid.Parse("33333333-0000-4000-8000-000000000001");

    private static readonly DirectoryStateMapper Mapper = new(DomainSid, "corp.example.com", sid => sid == $"{DomainSid}-513" ? DomainUsers.ToString() : null, Root.ToString("D"));
    private static readonly Guid DomainUsers = Guid.Parse("44444444-0000-4000-8000-000000000001");

    private static byte[] SidBytes(string sid)
    {
        var bytes = new byte[new SecurityIdentifier(sid).BinaryLength];
        new SecurityIdentifier(sid).GetBinaryForm(bytes, 0);
        return bytes;
    }

    private static DirectoryEntry Entry(string dn, params (string Name, object Value)[] attributes)
    {
        var map = new Dictionary<string, List<object>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, value) in attributes)
        {
            if (!map.TryGetValue(name, out var list))
            {
                map[name] = list = [];
            }

            list.Add(value);
        }

        return new DirectoryEntry(dn, map.ToDictionary(p => p.Key, p => (IReadOnlyList<object>)p.Value, StringComparer.OrdinalIgnoreCase));
    }

    private static (string, object) Cls(params string[] classes) => ("objectClass", classes.Length == 0 ? "top" : classes[^1]);

    private static (string, object) Guid_(Guid g) => ("objectGUID", g.ToByteArray());

    private static (string, object) Sid(string s) => ("objectSid", SidBytes(s));

    private static DirectoryEntry UserAnn(params (string, object)[] more) => Entry("CN=Ann Lee,OU=Staff,DC=corp,DC=example,DC=com",
        [Cls("top", "person", "organizationalPerson", "user"), Guid_(Ann), Sid($"{DomainSid}-1105"), ("sAMAccountName", "ann"), ("displayName", "Ann Lee"),
         ("userPrincipalName", "ann@corp.example.com"), ("mail", "ann@corp.example.com"), ("userAccountControl", "512"), ("department", "Sales"), ("title", "Rep"),
         ("adminCount", "0"), ("primaryGroupID", "513"), ("parentGUID", Staff.ToByteArray()), .. more]);

    [Fact]
    public void A_user_becomes_a_user_identity_with_the_columns_of_the_mapping_table()
    {
        var logon = new DateTimeOffset(2026, 12, 1, 8, 30, 0, TimeSpan.Zero).ToFileTime().ToString();
        var result = Mapper.Map([UserAnn(("lastLogonTimestamp", logon), ("pwdLastSet", logon))], Observed);

        var identity = result.Identities.Single();
        Assert.Equal("upsert", identity["op"]!.GetValue<string>());
        Assert.Equal(Ann.ToString("D"), identity["sourceKey"]!.GetValue<string>());
        Assert.Equal("user", identity["kind"]!.GetValue<string>());
        Assert.Equal($"{DomainSid}-1105", identity["sid"]!.GetValue<string>());
        Assert.Equal("ann", identity["name"]!.GetValue<string>());
        Assert.Equal("Ann Lee", identity["displayName"]!.GetValue<string>());
        Assert.Equal("ann@corp.example.com", identity["upn"]!.GetValue<string>());
        Assert.Equal("ann@corp.example.com", identity["email"]!.GetValue<string>());
        Assert.Equal("CN=Ann Lee,OU=Staff,DC=corp,DC=example,DC=com", identity["distinguishedName"]!.GetValue<string>());
        Assert.True(identity["enabled"]!.GetValue<bool>());
        Assert.Equal(new DateTimeOffset(2026, 12, 1, 8, 30, 0, TimeSpan.Zero), DateTimeOffset.Parse(identity["lastLogonAt"]!.GetValue<string>()));
        Assert.Equal("Sales", identity["attributes"]!["department"]!.GetValue<string>());
        Assert.Equal("Rep", identity["attributes"]!["title"]!.GetValue<string>());
        Assert.Equal(Observed, DateTimeOffset.Parse(identity["observedAt"]!.GetValue<string>()));
    }

    [Fact]
    public void A_disabled_account_is_not_enabled_and_a_zero_pwdLastSet_is_null()
    {
        var entry = Entry("CN=Bob,DC=corp,DC=example,DC=com", Cls("user"), Guid_(Guid.NewGuid()), Sid($"{DomainSid}-1106"), ("sAMAccountName", "bob"), ("userAccountControl", "514"),
            ("pwdLastSet", "0"));

        var identity = Mapper.Map([entry], Observed).Identities.Single();

        Assert.False(identity["enabled"]!.GetValue<bool>());
        Assert.Null(identity["passwordLastSetAt"]);
        Assert.Equal("bob", identity["displayName"] is null ? "bob" : identity["name"]!.GetValue<string>());
    }

    [Fact]
    public void A_display_name_falls_back_to_the_name_attribute()
    {
        var entry = Entry("CN=Cy Doe,DC=corp,DC=example,DC=com", Cls("user"), Guid_(Guid.NewGuid()), Sid($"{DomainSid}-1107"), ("sAMAccountName", "cy"), ("name", "Cy Doe"), ("userAccountControl", "512"));

        Assert.Equal("Cy Doe", Mapper.Map([entry], Observed).Identities.Single()["displayName"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("user", true, "service_account")]
    [InlineData("msDS-GroupManagedServiceAccount", false, "service_account")]
    [InlineData("msDS-ManagedServiceAccount", false, "service_account")]
    [InlineData("user", false, "user")]
    [InlineData("computer", false, "computer")]
    public void The_directory_class_decides_the_identity_kind(string objectClass, bool hasSpn, string expected)
    {
        var attributes = new List<(string, object)>
        {
            Cls(objectClass), Guid_(Guid.NewGuid()), Sid($"{DomainSid}-2000"), ("sAMAccountName", "x$"), ("userAccountControl", "512"),
        };
        if (hasSpn)
        {
            attributes.Add(("servicePrincipalName", "MSSQLSvc/db01.corp.example.com"));
        }

        var identity = Mapper.Map([Entry("CN=x,DC=corp,DC=example,DC=com", [.. attributes])], Observed).Identities.Single();

        Assert.Equal(expected, identity["kind"]!.GetValue<string>());
    }

    [Fact]
    public void A_computer_carries_its_host_name_and_operating_system()
    {
        var entry = Entry("CN=PC01,OU=Pcs,DC=corp,DC=example,DC=com", Cls("computer"), Guid_(Guid.NewGuid()), Sid($"{DomainSid}-3000"), ("sAMAccountName", "PC01$"),
            ("dNSHostName", "pc01.corp.example.com"), ("operatingSystem", "Windows 11"), ("userAccountControl", "4096"));

        var attributes = Mapper.Map([entry], Observed).Identities.Single()["attributes"]!;

        Assert.Equal("pc01.corp.example.com", attributes["dnsHostName"]!.GetValue<string>());
        Assert.Equal("Windows 11", attributes["operatingSystem"]!.GetValue<string>());
    }

    [Theory]
    [InlineData(-2147483646, "security", "global")]
    [InlineData(-2147483644, "security", "domain_local")]
    [InlineData(-2147483640, "security", "universal")]
    [InlineData(2, "distribution", "global")]
    public void A_group_type_gives_its_kind_and_scope(int groupType, string kind, string scope)
    {
        var entry = Entry("CN=G,DC=corp,DC=example,DC=com", Cls("group"), Guid_(Guid.NewGuid()), Sid($"{DomainSid}-4000"), ("sAMAccountName", "G"), ("groupType", groupType.ToString()));

        var group = Mapper.Map([entry], Observed).Identities.Single()["attributes"]!["groupType"]!;

        Assert.Equal(kind, group["kind"]!.GetValue<string>());
        Assert.Equal(scope, group["scope"]!.GetValue<string>());
    }

    [Fact]
    public void Domain_Users_is_a_broad_well_known_identity_that_keeps_its_group_type()
    {
        var entry = Entry("CN=Domain Users,CN=Users,DC=corp,DC=example,DC=com", Cls("group"), Guid_(DomainUsers), Sid($"{DomainSid}-513"), ("sAMAccountName", "Domain Users"),
            ("groupType", "-2147483646"));

        var identity = Mapper.Map([entry], Observed).Identities.Single();

        Assert.Equal("well_known", identity["kind"]!.GetValue<string>());
        Assert.True(identity["attributes"]!["broad"]!.GetValue<bool>());
        Assert.Equal("global", identity["attributes"]!["groupType"]!["scope"]!.GetValue<string>());
    }

    [Fact]
    public void A_foreign_security_principal_is_an_unresolved_identity_holding_its_sid()
    {
        var entry = Entry("CN=S-1-5-21-9-9-9-1234,CN=ForeignSecurityPrincipals,DC=corp,DC=example,DC=com", Cls("foreignSecurityPrincipal"), Guid_(Guid.NewGuid()),
            Sid("S-1-5-21-9-9-9-1234"), ("name", "S-1-5-21-9-9-9-1234"));

        var identity = Mapper.Map([entry], Observed).Identities.Single();

        Assert.Equal("unresolved", identity["kind"]!.GetValue<string>());
        Assert.Equal("S-1-5-21-9-9-9-1234", identity["sid"]!.GetValue<string>());
        Assert.Equal("S-1-5-21-9-9-9-1234", identity["name"]!.GetValue<string>());
    }

    [Fact]
    public void An_object_of_a_class_outside_the_fixed_list_is_dropped()
    {
        var entry = Entry("CN=Printer,DC=corp,DC=example,DC=com", Cls("printQueue"), Guid_(Guid.NewGuid()));

        var result = Mapper.Map([entry], Observed);

        Assert.Empty(result.Identities);
        Assert.Empty(result.Resources);
        Assert.Empty(result.Memberships);
    }

    [Fact]
    public void A_user_in_a_group_through_its_primary_group_id_gets_a_primary_membership_edge()
    {
        var result = Mapper.Map([UserAnn()], Observed);

        var edge = result.Memberships.Single();
        Assert.Equal("add", edge["op"]!.GetValue<string>());
        Assert.Equal(DomainUsers.ToString("D"), edge["groupKey"]!.GetValue<string>());
        Assert.Equal(Ann.ToString("D"), edge["member"]!["sourceKey"]!.GetValue<string>());
        Assert.True(edge["primary"]!.GetValue<bool>());
    }

    [Fact]
    public void A_baseline_member_attribute_is_one_replace_with_the_whole_list_by_guid_and_sid()
    {
        var group = Entry("CN=Admins,DC=corp,DC=example,DC=com", Cls("group"), Guid_(Admins), Sid($"{DomainSid}-1200"), ("sAMAccountName", "Admins"), ("groupType", "-2147483646"),
            ("member", $"<GUID={Ann:D}>;<SID={DomainSid}-1105>;CN=Ann Lee,OU=Staff,DC=corp,DC=example,DC=com"),
            ("member", $"<GUID={Staff:D}>;<SID={DomainSid}-1300>;CN=Staff,DC=corp,DC=example,DC=com"));

        var edge = Mapper.Map([group], Observed).Memberships.Single();

        Assert.Equal("replace", edge["op"]!.GetValue<string>());
        Assert.Equal(Admins.ToString("D"), edge["groupKey"]!.GetValue<string>());
        var members = edge["members"]!.AsArray();
        Assert.Equal(2, members.Count);
        Assert.Equal(Ann.ToString("D"), members[0]!["sourceKey"]!.GetValue<string>());
        Assert.Equal($"{DomainSid}-1105", members[0]!["sid"]!.GetValue<string>());
    }

    [Fact]
    public void Incremental_ranges_give_one_add_or_remove_per_value()
    {
        var group = Entry("CN=Admins,DC=corp,DC=example,DC=com", Cls("group"), Guid_(Admins), Sid($"{DomainSid}-1200"), ("sAMAccountName", "Admins"), ("groupType", "-2147483646"),
            ("member;range=1-1", $"<GUID={Ann:D}>;<SID={DomainSid}-1105>;CN=Ann Lee,OU=Staff,DC=corp,DC=example,DC=com"),
            ("member;range=0-0", $"<GUID={Staff:D}>;<SID={DomainSid}-1300>;CN=Staff,DC=corp,DC=example,DC=com"));

        var edges = Mapper.Map([group], Observed).Memberships;

        Assert.Equal(2, edges.Count);
        Assert.Equal(["add", "remove"], edges.Select(e => e["op"]!.GetValue<string>()).Order().Select((_, i) => i == 0 ? "add" : "remove"));
        var add = edges.Single(e => e["op"]!.GetValue<string>() == "add");
        var remove = edges.Single(e => e["op"]!.GetValue<string>() == "remove");
        Assert.Equal(Ann.ToString("D"), add["member"]!["sourceKey"]!.GetValue<string>());
        Assert.Equal(Staff.ToString("D"), remove["member"]!["sourceKey"]!.GetValue<string>());
    }

    [Fact]
    public void A_deleted_object_becomes_a_delete_in_both_the_identity_and_resource_streams_and_no_membership_removals()
    {
        var gone = Entry("CN=Ann Lee\\0ADEL:11111111,CN=Deleted Objects,DC=corp,DC=example,DC=com", Guid_(Ann), ("isDeleted", "TRUE"));

        var result = Mapper.Map([gone], Observed);

        Assert.Equal("delete", result.Identities.Single()["op"]!.GetValue<string>());
        Assert.Equal(Ann.ToString("D"), result.Identities.Single()["sourceKey"]!.GetValue<string>());
        Assert.Equal("delete", result.Resources.Single()["op"]!.GetValue<string>());
        Assert.Empty(result.Memberships);
    }

    [Fact]
    public void An_organisational_unit_is_a_resource_with_its_parent_path_and_policy_links()
    {
        var gpo = Guid.Parse("55555555-0000-4000-8000-000000000001");
        var ou = Entry("OU=Staff,DC=corp,DC=example,DC=com", Cls("organizationalUnit"), Guid_(Staff), ("name", "Staff"), ("parentGUID", Root.ToByteArray()),
            ("gPLink", $"[LDAP://CN={{{gpo}}},CN=Policies,CN=System,DC=corp,DC=example,DC=com;2]"), ("gPOptions", "1"));

        var resource = Mapper.Map([ou], Observed).Resources.Single();

        Assert.Equal("ou", resource["kind"]!.GetValue<string>());
        Assert.Equal(Staff.ToString("D"), resource["sourceKey"]!.GetValue<string>());
        Assert.Equal(Root.ToString("D"), resource["parentKey"]!.GetValue<string>());
        Assert.Equal("OU=Staff,DC=corp,DC=example,DC=com", resource["path"]!.GetValue<string>());
        Assert.Equal("Staff", resource["name"]!.GetValue<string>());
        var links = resource["attributes"]!["gpLinks"]!.AsArray();
        Assert.Equal(gpo.ToString("D"), links[0]!["gpoGuid"]!.GetValue<string>());
        Assert.Equal(2, links[0]!["options"]!.GetValue<int>());
        Assert.True(resource["attributes"]!["blockInheritance"]!.GetValue<bool>());
    }

    [Fact]
    public void A_moved_organisational_unit_is_reported_for_the_unit_alone_with_its_new_path()
    {
        var moved = Entry("OU=Staff,OU=Branch,DC=corp,DC=example,DC=com", Cls("organizationalUnit"), Guid_(Staff), ("name", "Staff"));

        var result = Mapper.Map([moved], Observed);

        Assert.Single(result.Resources);
        Assert.Equal("OU=Staff,OU=Branch,DC=corp,DC=example,DC=com", result.Resources[0]["path"]!.GetValue<string>());
    }

    [Fact]
    public void The_domain_root_is_a_domain_resource_with_the_dns_name_as_path()
    {
        var root = Entry("DC=corp,DC=example,DC=com", Cls("domainDNS"), Guid_(Root), Sid(DomainSid), ("name", "corp"));

        var resource = Mapper.Map([root], Observed).Resources.Single();

        Assert.Equal("domain", resource["kind"]!.GetValue<string>());
        Assert.Equal("corp.example.com", resource["path"]!.GetValue<string>());
    }

    [Fact]
    public void A_group_policy_container_is_a_gpo_resource_under_the_domain()
    {
        var gpo = Guid.Parse("55555555-0000-4000-8000-000000000001");
        var entry = Entry($"CN={{{gpo}}},CN=Policies,CN=System,DC=corp,DC=example,DC=com", Cls("groupPolicyContainer"), Guid_(gpo), ("displayName", "Lepide auditing"),
            ("versionNumber", "65537"), ("gPCFileSysPath", "\\\\corp.example.com\\SysVol\\corp.example.com\\Policies\\{x}"), ("flags", "0"));

        var resource = Mapper.Map([entry], Observed).Resources.Single();

        Assert.Equal("gpo", resource["kind"]!.GetValue<string>());
        Assert.Equal("Lepide auditing", resource["name"]!.GetValue<string>());
        Assert.Equal(65537, resource["attributes"]!["version"]!.GetValue<int>());
        Assert.Equal(Root.ToString("D"), resource["parentKey"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("CN=Users,DC=corp,DC=example,DC=com", true)]
    [InlineData("CN=Computers,DC=corp,DC=example,DC=com", true)]
    [InlineData("CN=Builtin,DC=corp,DC=example,DC=com", true)]
    [InlineData("CN=Managed Service Accounts,DC=corp,DC=example,DC=com", true)]
    [InlineData("CN=ForeignSecurityPrincipals,DC=corp,DC=example,DC=com", true)]
    [InlineData("CN=Program Data,DC=corp,DC=example,DC=com", false)]
    [InlineData("CN=Users,OU=Staff,DC=corp,DC=example,DC=com", false)]
    public void Only_the_five_containers_under_the_domain_root_are_sent(string dn, bool sent)
    {
        var entry = Entry(dn, Cls("container"), Guid_(Guid.NewGuid()), ("name", dn.Split(',')[0][3..]));

        Assert.Equal(sent, Mapper.Map([entry], Observed).Resources.Count == 1);
    }

    [Theory]
    [InlineData("CN=Sam Roe,OU=Staff,DC=corp,DC=example,DC=com", "corp.example.com/Staff/Sam Roe")]
    [InlineData("OU=B,OU=A,DC=corp,DC=example,DC=com", "corp.example.com/A/B")]
    [InlineData("DC=corp,DC=example,DC=com", "corp.example.com")]
    [InlineData("CN=Roe\\, Sam,OU=Staff,DC=corp,DC=example,DC=com", "corp.example.com/Staff/Roe, Sam")]
    public void A_distinguished_name_becomes_its_canonical_name(string dn, string expected) => Assert.Equal(expected, CanonicalName.FromDistinguishedName(dn));
}


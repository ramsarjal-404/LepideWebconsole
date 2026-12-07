using System.Security.Cryptography;
using System.Text;
using Lepide.Collector.ActiveDirectory;

namespace Lepide.Tests.Unit.Collector;

/// <summary>TC-COLL-09 and TC-COLL-10: raw Security records become events as core-collection.md §9.8.4 and §9.7.4 say.</summary>
public sealed class SecurityEventMapperTests
{
    private const string Dc = "dc01.corp.example.com";
    private static readonly DateTimeOffset Minute = new(2026, 12, 7, 9, 30, 0, TimeSpan.Zero);
    private static long _id = 1000;

    private static readonly EventMappingOptions All = new(true, true, true, true, false);

    private static SecurityEventMapper Mapper(EventMappingOptions? options = null, IReadOnlyDictionary<string, (string?, string?)>? logons = null) =>
        new("corp.example.com", options ?? All, logons);

    private static SecurityRecord Rec(int eventId, DateTimeOffset at, params (string, string)[] fields) =>
        new(++_id, eventId, at, Dc, fields.ToDictionary(f => f.Item1, f => f.Item2));

    private static string Key(params string[] parts) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('|', parts)))).ToLowerInvariant()[..40];

    private const string UserGuid = "{11111111-0000-4000-8000-000000000001}";
    private const string UserDn = "CN=Ann Lee,OU=Staff,DC=corp,DC=example,DC=com";

    private static SecurityRecord Attr(DateTimeOffset at, string op, string attribute, string value, string correlation = "op-1", string objectClass = "user", string dn = UserDn, string guid = UserGuid) =>
        Rec(5136, at, ("SubjectUserSid", "S-1-5-21-1-2-3-500"), ("SubjectUserName", "admin"), ("ObjectClass", objectClass), ("ObjectDN", dn), ("ObjectGUID", guid),
            ("AttributeLDAPDisplayName", attribute), ("AttributeValue", value), ("OperationType", op), ("OpCorrelationID", correlation));

    private const string Added = "%%14674";
    private const string Deleted = "%%14675";

    [Fact]
    public void A_deleted_and_added_value_of_one_attribute_is_one_modify_event_with_old_and_new()
    {
        var first = Attr(Minute.AddSeconds(5), Deleted, "title", "Rep");
        var second = Attr(Minute.AddSeconds(5), Added, "title", "Manager");

        var result = Mapper().Map([first, second], Minute);

        var e = result.Events.Single();
        Assert.Equal("directory_change", e["category"]!.GetValue<string>());
        Assert.Equal("modify", e["operation"]!.GetValue<string>());
        Assert.Equal("success", e["outcome"]!.GetValue<string>());
        var what = e["what"]!.AsArray().Single()!;
        Assert.Equal(("title", "Rep", "Manager"), (what["attribute"]!.GetValue<string>(), what["old"]!.GetValue<string>(), what["new"]!.GetValue<string>()));
        Assert.Equal("S-1-5-21-1-2-3-500", e["actor"]!["sid"]!.GetValue<string>());
        Assert.Equal("admin", e["actor"]!["name"]!.GetValue<string>());
        Assert.Equal("identity", e["target"]!["kind"]!.GetValue<string>());
        Assert.Equal("user", e["target"]!["class"]!.GetValue<string>());
        Assert.Equal("11111111-0000-4000-8000-000000000001", e["target"]!["sourceKey"]!.GetValue<string>());
        Assert.Equal("Ann Lee", e["target"]!["name"]!.GetValue<string>());
        Assert.Equal("corp.example.com/Staff/Ann Lee", e["target"]!["path"]!.GetValue<string>());
        Assert.Equal(Dc, e["whereHost"]!.GetValue<string>());
        Assert.Equal(Key(Dc, "op-1", "11111111-0000-4000-8000-000000000001", "title"), e["dedupeKey"]!.GetValue<string>());
        Assert.Equal(DateTimeOffset.Parse(e["occurredAt"]!.GetValue<string>()), first.TimeCreated);
        Assert.Equal([first.RecordId, second.RecordId], e["sourceRecords"]!.AsArray().Select(r => long.Parse(r!.GetValue<string>())));
        Assert.Equal("op-1", e["extra"]!["raw"]!["OpCorrelationID"]!.GetValue<string>());
    }

    [Fact]
    public void A_three_attribute_change_is_three_events_that_share_the_operation_correlation_id()
    {
        var records = new[] { "title", "department", "description" }.SelectMany(a => new[] { Attr(Minute.AddSeconds(2), Deleted, a, "x"), Attr(Minute.AddSeconds(2), Added, a, "y") }).ToList();

        var events = Mapper().Map(records, Minute).Events;

        Assert.Equal(3, events.Count);
        Assert.Single(events.Select(e => e["extra"]!["raw"]!["OpCorrelationID"]!.GetValue<string>()).Distinct());
        Assert.Equal(3, events.Select(e => e["dedupeKey"]!.GetValue<string>()).Distinct().Count());
    }

    [Fact]
    public void Each_member_added_or_removed_is_its_own_event_named_by_canonical_name()
    {
        var ann = "CN=Ann Lee,OU=Staff,DC=corp,DC=example,DC=com";
        var bob = "CN=Bob Ray,OU=Staff,DC=corp,DC=example,DC=com";
        var group = ("CN=Admins,DC=corp,DC=example,DC=com", "{22222222-0000-4000-8000-000000000001}");
        var records = new[]
        {
            Attr(Minute.AddSeconds(1), Added, "member", ann, objectClass: "group", dn: group.Item1, guid: group.Item2),
            Attr(Minute.AddSeconds(1), Deleted, "member", bob, objectClass: "group", dn: group.Item1, guid: group.Item2),
        };

        var events = Mapper().Map(records, Minute).Events;

        Assert.Equal(["add_member", "remove_member"], events.Select(e => e["operation"]!.GetValue<string>()).Order());
        var add = events.Single(e => e["operation"]!.GetValue<string>() == "add_member");
        Assert.Equal("corp.example.com/Staff/Ann Lee", add["extra"]!["member"]!.GetValue<string>());
        Assert.Equal("identity", add["target"]!["kind"]!.GetValue<string>());
        Assert.Equal("group", add["target"]!["class"]!.GetValue<string>());
        Assert.Equal(Key(Dc, "op-1", "22222222-0000-4000-8000-000000000001", "member", ann), add["dedupeKey"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("512", "514", "disable")]
    [InlineData("514", "512", "enable")]
    [InlineData("512", "66048", "modify")]
    public void A_change_of_the_disabled_bit_of_user_account_control_is_enable_or_disable(string old, string @new, string operation)
    {
        var records = new[] { Attr(Minute.AddSeconds(1), Deleted, "userAccountControl", old), Attr(Minute.AddSeconds(1), Added, "userAccountControl", @new) };

        Assert.Equal(operation, Mapper().Map(records, Minute).Events.Single()["operation"]!.GetValue<string>());
    }

    [Fact]
    public void A_record_of_a_class_that_is_never_reported_is_dropped_and_counted()
    {
        var records = new[]
        {
            Attr(Minute.AddSeconds(1), Added, "dnsRecord", "x", objectClass: "dnsNode"),
            Attr(Minute.AddSeconds(1), Added, "name", "y", objectClass: "ServiceConnectionPoint", correlation: "op-2"),
        };

        var result = Mapper().Map(records, Minute);

        Assert.Empty(result.Events);
        Assert.Equal(2, result.DroppedFixed);
    }

    [Fact]
    public void A_pair_that_ends_in_the_next_minute_is_one_event_of_the_first_minute_and_none_of_the_second()
    {
        var first = Attr(Minute.AddSeconds(58), Deleted, "title", "Rep");
        var second = Attr(Minute.AddSeconds(63), Added, "title", "Manager");
        var window = new[] { first, second };

        var inFirst = Mapper().Map(window, Minute);
        var inSecond = Mapper().Map(window, Minute.AddMinutes(1));

        Assert.Single(inFirst.Events);
        Assert.Equal("Manager", inFirst.Events[0]["what"]![0]!["new"]!.GetValue<string>());
        Assert.Empty(inSecond.Events);
    }

    [Fact]
    public void Reading_the_same_records_again_or_in_another_order_gives_the_same_events()
    {
        var records = new[] { Attr(Minute.AddSeconds(5), Deleted, "title", "Rep"), Attr(Minute.AddSeconds(6), Added, "title", "Manager") };

        var once = Mapper().Map(records, Minute).Events.Select(e => e.ToJsonString());
        var again = Mapper().Map(records.Reverse().ToList(), Minute).Events.Select(e => e.ToJsonString());

        Assert.Equal(once, again);
    }

    [Fact]
    public void A_change_to_policy_link_attributes_is_a_policy_change()
    {
        var ou = "OU=Staff,DC=corp,DC=example,DC=com";
        var records = new[] { Attr(Minute.AddSeconds(1), Added, "gPLink", "[LDAP://cn={x},cn=policies;0]", objectClass: "organizationalUnit", dn: ou) };

        var e = Mapper().Map(records, Minute).Events.Single();

        Assert.Equal("policy_change", e["category"]!.GetValue<string>());
        Assert.Equal("ou", e["target"]!["kind"]!.GetValue<string>());
        Assert.Equal("organizational_unit", e["target"]!["class"]!.GetValue<string>());
    }

    [Fact]
    public void The_options_decide_which_directory_events_are_collected()
    {
        var gpo = Attr(Minute.AddSeconds(1), Added, "versionNumber", "2", objectClass: "groupPolicyContainer", dn: "CN={AAA},CN=Policies,CN=System,DC=corp,DC=example,DC=com");
        var user = Attr(Minute.AddSeconds(1), Added, "title", "x", correlation: "op-9");

        Assert.Single(Mapper(All with { GroupPolicyChanges = false }).Map([gpo, user], Minute).Events);
        Assert.Single(Mapper(All with { DirectoryChanges = false }).Map([gpo, user], Minute).Events);
        Assert.Empty(Mapper(All with { DirectoryChanges = false, GroupPolicyChanges = false }).Map([gpo, user], Minute).Events);
        Assert.Equal("policy_change", Mapper().Map([gpo], Minute).Events.Single()["category"]!.GetValue<string>());
    }

    [Fact]
    public void Create_delete_undelete_rename_and_move_are_single_record_directory_events()
    {
        var created = Rec(5137, Minute.AddSeconds(1), ("SubjectUserSid", "S-1-5-21-1-2-3-500"), ("SubjectUserName", "admin"), ("ObjectClass", "user"), ("ObjectDN", UserDn),
            ("ObjectGUID", UserGuid), ("OpCorrelationID", "c1"));
        var deleted = Rec(5141, Minute.AddSeconds(2), ("SubjectUserSid", "S-1-5-21-1-2-3-500"), ("SubjectUserName", "admin"), ("ObjectClass", "user"), ("ObjectDN", UserDn),
            ("ObjectGUID", UserGuid), ("OpCorrelationID", "c2"));
        var undeleted = Rec(5138, Minute.AddSeconds(3), ("SubjectUserSid", "S-1-5-21-1-2-3-500"), ("SubjectUserName", "admin"), ("ObjectClass", "user"),
            ("OldObjectDN", "CN=Ann Lee\\0ADEL:x,CN=Deleted Objects,DC=corp,DC=example,DC=com"), ("NewObjectDN", UserDn), ("ObjectGUID", UserGuid), ("OpCorrelationID", "c3"));
        var renamed = Rec(5139, Minute.AddSeconds(4), ("SubjectUserSid", "S-1-5-21-1-2-3-500"), ("SubjectUserName", "admin"), ("ObjectClass", "user"),
            ("OldObjectDN", "CN=Ann Lee,OU=Staff,DC=corp,DC=example,DC=com"), ("NewObjectDN", "CN=Ann Lee-Roe,OU=Staff,DC=corp,DC=example,DC=com"), ("ObjectGUID", UserGuid), ("OpCorrelationID", "c4"));
        var moved = Rec(5139, Minute.AddSeconds(5), ("SubjectUserSid", "S-1-5-21-1-2-3-500"), ("SubjectUserName", "admin"), ("ObjectClass", "user"),
            ("OldObjectDN", "CN=Ann Lee,OU=Staff,DC=corp,DC=example,DC=com"), ("NewObjectDN", "CN=Ann Lee,OU=Branch,DC=corp,DC=example,DC=com"), ("ObjectGUID", UserGuid), ("OpCorrelationID", "c5"));

        var events = Mapper().Map([created, deleted, undeleted, renamed, moved], Minute).Events;

        Assert.Equal(["create", "delete", "undelete", "rename", "move"], events.Select(e => e["operation"]!.GetValue<string>()));
        Assert.Equal(Key(Dc, "5137", "c1", "11111111-0000-4000-8000-000000000001"), events[0]["dedupeKey"]!.GetValue<string>());
        Assert.Equal("corp.example.com/Staff/Ann Lee-Roe", events[3]["target"]!["path"]!.GetValue<string>());
        Assert.Equal("corp.example.com/Staff/Ann Lee", events[3]["extra"]!["oldPath"]!.GetValue<string>());
        Assert.Equal("Ann Lee", events[3]["what"]!.AsArray().Single(w => w!["attribute"]!.GetValue<string>() == "name")!["old"]!.GetValue<string>());
        Assert.Empty(events[0]["what"]!.AsArray());
    }

    [Fact]
    public void A_lockout_belongs_to_the_locked_account_and_keeps_the_calling_computer_name_and_a_key_from_the_domain_controller_and_record()
    {
        var record = Rec(4740, Minute.AddSeconds(9), ("TargetUserName", "ann"), ("TargetDomainName", "PC01"), ("TargetSid", "S-1-5-21-1-2-3-1105"),
            ("SubjectUserSid", "S-1-5-18"), ("SubjectUserName", "DC01$"));

        var e = Mapper().Map([record], Minute).Events.Single();

        Assert.Equal(("logon", "lockout"), (e["category"]!.GetValue<string>(), e["operation"]!.GetValue<string>()));
        Assert.Equal("ann", e["actor"]!["name"]!.GetValue<string>());
        Assert.Equal("S-1-5-21-1-2-3-1105", e["target"]!["sid"]!.GetValue<string>());
        Assert.Equal("PC01", e["fromHost"]!.GetValue<string>());
        Assert.Null(e["fromIp"]);
        Assert.Equal(Key("corp.example.com", Dc, record.RecordId.ToString()), e["dedupeKey"]!.GetValue<string>());
    }

    [Fact]
    public void A_lockout_needs_the_failed_logons_option()
    {
        var record = Rec(4740, Minute.AddSeconds(9), ("TargetUserName", "ann"), ("TargetDomainName", "PC01"), ("TargetSid", "S-1-5-21-1-2-3-1105"));

        Assert.Empty(Mapper(All with { FailedLogons = false }).Map([record], Minute).Events);
    }

    [Fact]
    public void A_kerberos_ticket_request_is_a_logon_or_a_failed_logon_by_status_and_drops_the_ipv4_mapped_prefix()
    {
        var ok = Rec(4768, Minute.AddSeconds(1), ("TargetUserName", "ann"), ("TargetSid", "S-1-5-21-1-2-3-1105"), ("Status", "0x0"), ("IpAddress", "::ffff:192.0.2.55"));
        var bad = Rec(4768, Minute.AddSeconds(2), ("TargetUserName", "ann"), ("TargetSid", "S-1-5-21-1-2-3-1105"), ("Status", "0x18"), ("IpAddress", "192.0.2.56"));

        var events = Mapper().Map([ok, bad], Minute).Events;

        Assert.Equal(["logon", "logon_failed"], events.Select(e => e["operation"]!.GetValue<string>()));
        Assert.Equal(["success", "failure"], events.Select(e => e["outcome"]!.GetValue<string>()));
        Assert.Equal("192.0.2.55", events[0]["fromIp"]!.GetValue<string>());
        Assert.Equal("0x18", events[1]["extra"]!["status"]!.GetValue<string>());
        Assert.Equal(Key(Dc, ok.RecordId.ToString()), events[0]["dedupeKey"]!.GetValue<string>());
    }

    [Fact]
    public void An_ntlm_validation_has_no_sid_and_takes_its_host_from_the_workstation()
    {
        var record = Rec(4776, Minute.AddSeconds(1), ("TargetUserName", "ann"), ("Workstation", "PC02"), ("Status", "0xc000006a"));

        var e = Mapper().Map([record], Minute).Events.Single();

        Assert.Equal("logon_failed", e["operation"]!.GetValue<string>());
        Assert.Equal("PC02", e["fromHost"]!.GetValue<string>());
        Assert.Null(e["actor"]!["sid"]);
        Assert.Equal("ann", e["target"]!["path"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("2", true)]
    [InlineData("10", true)]
    [InlineData("11", true)]
    [InlineData("3", false)]
    [InlineData("5", false)]
    public void A_logon_at_the_controller_is_kept_only_for_interactive_types(string logonType, bool kept)
    {
        var record = Rec(4624, Minute.AddSeconds(1), ("TargetUserSid", "S-1-5-21-1-2-3-1105"), ("TargetUserName", "ann"), ("TargetDomainName", "CORP"), ("LogonType", logonType),
            ("IpAddress", "192.0.2.9"), ("WorkstationName", "PC03"));

        var events = Mapper().Map([record], Minute).Events;

        Assert.Equal(kept ? 1 : 0, events.Count);
        if (kept)
        {
            Assert.Equal("CORP\\ann", events[0]["target"]!["path"]!.GetValue<string>());
            Assert.Equal(("192.0.2.9", "PC03"), (events[0]["fromIp"]!.GetValue<string>(), events[0]["fromHost"]!.GetValue<string>()));
            Assert.Equal(logonType, events[0]["extra"]!["logonType"]!.GetValue<string>());
        }
    }

    [Fact]
    public void A_failed_logon_at_the_controller_carries_status_and_sub_status_and_needs_the_failed_logons_option()
    {
        var record = Rec(4625, Minute.AddSeconds(1), ("TargetUserSid", "S-1-0-0"), ("TargetUserName", "ann"), ("TargetDomainName", "CORP"), ("Status", "0xc000006d"),
            ("SubStatus", "0xc000006a"), ("LogonType", "3"), ("IpAddress", "192.0.2.9"), ("WorkstationName", "PC03"));

        var e = Mapper().Map([record], Minute).Events.Single();

        Assert.Equal("logon_failed", e["operation"]!.GetValue<string>());
        Assert.Equal("0xc000006a", e["extra"]!["subStatus"]!.GetValue<string>());
        Assert.Null(e["actor"]!["sid"]);
        Assert.Empty(Mapper(All with { FailedLogons = false }).Map([record], Minute).Events);
    }

    [Fact]
    public void A_computer_account_logon_is_dropped_unless_the_option_includes_it_and_the_subject_is_never_looked_at()
    {
        var computer = Rec(4768, Minute.AddSeconds(1), ("TargetUserName", "PC01$"), ("TargetSid", "S-1-5-21-1-2-3-3000"), ("Status", "0x0"), ("IpAddress", "192.0.2.1"));
        var lockoutBySubjectComputer = Rec(4740, Minute.AddSeconds(2), ("TargetUserName", "ann"), ("TargetDomainName", "PC01"), ("TargetSid", "S-1-5-21-1-2-3-1105"),
            ("SubjectUserName", "DC01$"), ("SubjectUserSid", "S-1-5-18"));

        Assert.Single(Mapper().Map([computer, lockoutBySubjectComputer], Minute).Events);
        Assert.Equal(2, Mapper(All with { IncludeComputerAccounts = true }).Map([computer, lockoutBySubjectComputer], Minute).Events.Count);
    }

    [Fact]
    public void Logoffs_are_decided_from_the_record_alone_a_4647_has_no_type_and_passes()
    {
        var type3 = Rec(4634, Minute.AddSeconds(1), ("TargetUserSid", "S-1-5-21-1-2-3-1105"), ("TargetUserName", "ann"), ("TargetDomainName", "CORP"), ("LogonType", "3"));
        var type10 = Rec(4634, Minute.AddSeconds(2), ("TargetUserSid", "S-1-5-21-1-2-3-1105"), ("TargetUserName", "ann"), ("TargetDomainName", "CORP"), ("LogonType", "10"));
        var user = Rec(4647, Minute.AddSeconds(3), ("TargetUserSid", "S-1-5-21-1-2-3-1105"), ("TargetUserName", "ann"), ("TargetDomainName", "CORP"));

        var events = Mapper().Map([type3, type10, user], Minute).Events;

        Assert.Equal([type10.RecordId, user.RecordId], events.Select(e => long.Parse(e["sourceRecords"]![0]!.GetValue<string>())));
        Assert.All(events, e => Assert.Equal("logoff", e["operation"]!.GetValue<string>()));
        Assert.Null(events[0]["fromIp"]);
        Assert.False(events[1]["extra"]!.AsObject().ContainsKey("logonType"));
    }

    [Fact]
    public void Password_changes_resets_and_unlocks_name_who_did_it_and_where_from_by_the_logon_id()
    {
        var logons = new Dictionary<string, (string?, string?)> { ["0x12345"] = ("192.0.2.77", "ADMINPC") };
        var change = Rec(4724, Minute.AddSeconds(1), ("SubjectUserSid", "S-1-5-21-1-2-3-500"), ("SubjectUserName", "admin"), ("SubjectLogonId", "0x12345"), ("TargetUserName", "ann"),
            ("TargetDomainName", "CORP"), ("TargetSid", "S-1-5-21-1-2-3-1105"));
        var unlock = Rec(4767, Minute.AddSeconds(2), ("SubjectUserSid", "S-1-5-21-1-2-3-500"), ("SubjectUserName", "admin"), ("SubjectLogonId", "0x99"), ("TargetUserName", "ann"),
            ("TargetDomainName", "CORP"), ("TargetSid", "S-1-5-21-1-2-3-1105"));

        var events = Mapper(logons: logons).Map([change, unlock], Minute).Events;

        Assert.Equal(["password_reset", "unlock"], events.Select(e => e["operation"]!.GetValue<string>()));
        Assert.Equal("admin", events[0]["actor"]!["name"]!.GetValue<string>());
        Assert.Equal(("192.0.2.77", "ADMINPC"), (events[0]["fromIp"]!.GetValue<string>(), events[0]["fromHost"]!.GetValue<string>()));
        Assert.Null(events[1]["fromIp"]);
    }

    [Fact]
    public void The_raw_fields_are_kept_but_cut_to_four_kilobytes()
    {
        var big = new string('x', 20_000);
        var record = Rec(4723, Minute.AddSeconds(1), ("SubjectUserSid", "S-1"), ("SubjectUserName", "a"), ("TargetUserName", "ann"), ("TargetDomainName", "CORP"), ("TargetSid", "S-2"),
            ("Padding", big));

        var raw = Mapper().Map([record], Minute).Events.Single()["extra"]!["raw"]!;

        Assert.True(raw.ToJsonString().Length <= 4096);
        Assert.Equal("ann", raw["TargetUserName"]!.GetValue<string>());
    }

    [Fact]
    public void An_unrelated_event_id_gives_nothing_and_a_record_outside_the_minute_is_left_to_its_own_minute()
    {
        var other = Rec(4688, Minute.AddSeconds(1));
        var later = Rec(4723, Minute.AddMinutes(1).AddSeconds(1), ("SubjectUserName", "a"), ("TargetUserName", "ann"), ("TargetDomainName", "CORP"), ("TargetSid", "S-2"));

        Assert.Empty(Mapper().Map([other, later], Minute).Events);
        Assert.Single(Mapper().Map([other, later], Minute.AddMinutes(1)).Events);
    }
}

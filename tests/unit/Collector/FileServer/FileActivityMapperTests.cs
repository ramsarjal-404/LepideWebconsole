using System.Text;
using System.Text.Json.Nodes;
using Lepide.Collector.ActiveDirectory;
using Lepide.Collector.FileServer;
using Lepide.Contracts.Collection.V1;
using Lepide.Core.Collection.Ingestion;

namespace Lepide.Tests.Unit.Collector.FileServer;

/// <summary>
/// core-collection.md §9.9.5: fixed drops, groups, access classes, keys, the look-ups of rules 1 to 6 and the classification table. These records are
/// written by hand from the documented event formats; the recorded lab fixtures of A-14 (TC-COLL-12) replace them when the lab exists.
/// </summary>
public sealed class FileActivityMapperTests
{
    private const string Host = "fs01.lab.lepide.test";
    private const string Ann = "S-1-5-21-1000-2000-3000-1105";
    private const string Logon = "0x3e7a21";
    private static readonly DateTimeOffset M = new(2026, 12, 14, 10, 14, 0, TimeSpan.Zero);

    private static readonly ShareTable Shares = new("fs01", [new ShareInfo("Finance", @"D:\Shares\Finance", null, 0)]);
    private static readonly HashSet<string> Folders = new(StringComparer.OrdinalIgnoreCase) { @"D:\Shares\Finance", @"D:\Shares\Finance\Budget" };

    private long _id = 1000;

    private SecurityRecord R(int eventId, double seconds, Dictionary<string, string> fields, bool failure = false)
    {
        var all = new Dictionary<string, string>(fields)
        {
            ["%Keywords"] = failure ? "0x8010000000000000" : "0x8020000000000000",
        };
        all.TryAdd("SubjectUserSid", Ann);
        all.TryAdd("SubjectUserName", "ann");
        all.TryAdd("SubjectLogonId", Logon);
        all.TryAdd("ProcessId", "0x1a2c");
        all.TryAdd("ProcessName", @"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE");
        return new SecurityRecord(++_id, eventId, M.AddSeconds(seconds), Host, all);
    }

    private SecurityRecord Access(double seconds, string path, string mask, string handle = "0x8f4", int eventId = 4663, bool failure = false, string type = "File") =>
        R(eventId, seconds, new() { ["ObjectType"] = type, ["ObjectName"] = path, ["HandleId"] = handle, ["AccessMask"] = mask }, failure);

    private SecurityRecord Closed(double seconds, string handle = "0x8f4") => R(4658, seconds, new() { ["HandleId"] = handle });

    private SecurityRecord Deleted(double seconds, string handle = "0x8f4") => R(4660, seconds, new() { ["HandleId"] = handle, ["ObjectServer"] = "Security" });

    private SecurityRecord ShareLogon(double seconds) => R(5140, seconds, new() { ["IpAddress"] = "192.0.2.41", ["ShareName"] = @"\\*\Finance", ["ObjectType"] = "File" });

    private static FileActivityMapper Mapper(FileAuditFilter? filter = null, string? collectorSid = null) =>
        new(new FileActivityOptions("fs01", collectorSid), Shares, filter ?? FileAuditFilter.From(null), path => Folders.Contains(path));

    private static JsonObject Single(FileActivityResult result) => Assert.Single(result.Events);

    [Fact]
    public void A_read_is_one_event_with_the_ip_of_the_share_logon_and_the_server_reads_it()
    {
        var log = new List<SecurityRecord> { ShareLogon(-3600), Access(5, @"D:\Shares\Finance\may.xlsx", "0x1"), Access(9, @"D:\Shares\Finance\may.xlsx", "0x1") };

        var e = Single(Mapper().Map(log, M));

        Assert.Equal("file_activity", e["category"]!.GetValue<string>());
        Assert.Equal("read", e["operation"]!.GetValue<string>());
        Assert.Equal("success", e["outcome"]!.GetValue<string>());
        Assert.Equal(@"\\fs01\Finance\may.xlsx", e["target"]!["path"]!.GetValue<string>());
        Assert.Equal("file", e["target"]!["kind"]!.GetValue<string>());
        Assert.Equal("192.0.2.41", e["fromIp"]!.GetValue<string>());
        Assert.Equal(Host, e["whereHost"]!.GetValue<string>());
        Assert.Equal("EXCEL.EXE", e["extra"]!["process"]!.GetValue<string>());
        Assert.Equal([log[1].RecordId.ToString(), log[2].RecordId.ToString()], e["sourceRecords"]!.AsArray().Select(x => x!.GetValue<string>()));

        var read = BatchPayload.Read<EventRecordV1>(Encoding.UTF8.GetBytes(e.ToJsonString()))!;
        Assert.Equal(M.AddSeconds(5), read.OccurredAt);
        Assert.Equal(Ann, read.Actor!.Sid);
        Assert.Equal(40, read.DedupeKey!.Length);
    }

    [Fact]
    public void Writes_through_one_handle_are_one_modify_per_minute_with_different_keys_across_a_boundary()
    {
        var log = new List<SecurityRecord> { Access(10, @"D:\Shares\Finance\a.docx", "0x2"), Access(30, @"D:\Shares\Finance\a.docx", "0x6"), Access(70, @"D:\Shares\Finance\a.docx", "0x2") };

        var first = Single(Mapper().Map(log, M));
        var second = Single(Mapper().Map(log, M.AddMinutes(1)));

        Assert.Equal("modify", first["operation"]!.GetValue<string>());
        Assert.Equal("modify", second["operation"]!.GetValue<string>());
        Assert.NotEqual(first["dedupeKey"]!.GetValue<string>(), second["dedupeKey"]!.GetValue<string>());
        Assert.Equal(first["dedupeKey"]!.GetValue<string>(), Single(Mapper().Map(log.Take(2).ToList(), M))["dedupeKey"]!.GetValue<string>());
    }

    [Fact]
    public void Rule_4_a_write_on_a_new_path_after_add_file_on_its_parent_is_a_create()
    {
        var log = new List<SecurityRecord>
        {
            Access(10, @"D:\Shares\Finance\Budget", "0x2", handle: "0x100"),
            Access(11, @"D:\Shares\Finance\Budget\2028.xlsx", "0x2"),
        };

        var e = Single(Mapper().Map(log, M));

        Assert.Equal("create", e["operation"]!.GetValue<string>());
        Assert.Equal(@"\\fs01\Finance\Budget\2028.xlsx", e["target"]!["path"]!.GetValue<string>());
    }

    [Fact]
    public void Rule_4_a_path_named_in_the_last_ten_minutes_is_not_new()
    {
        var log = new List<SecurityRecord>
        {
            Access(-300, @"D:\Shares\Finance\Budget\2028.xlsx", "0x1", handle: "0x90"),
            Access(10, @"D:\Shares\Finance\Budget", "0x2", handle: "0x100"),
            Access(11, @"D:\Shares\Finance\Budget\2028.xlsx", "0x2"),
        };

        Assert.Equal("modify", Mapper().Map(log, M).Events.Single(e => e["operation"]!.GetValue<string>() != "read")["operation"]!.GetValue<string>());
    }

    [Fact]
    public void Rule_1_a_delete_is_built_in_the_minute_of_its_4660_and_its_key_does_not_depend_on_who_built_it()
    {
        var log = new List<SecurityRecord> { Access(58, @"D:\Shares\Finance\old.pdf", "0x10000"), Deleted(61), Closed(61) };

        Assert.Empty(Mapper().Map(log, M).Events);
        var e = Single(Mapper().Map(log, M.AddMinutes(1)));

        Assert.Equal("delete", e["operation"]!.GetValue<string>());
        Assert.Equal(@"\\fs01\Finance\old.pdf", e["target"]!["path"]!.GetValue<string>());
        Assert.Equal(M.AddSeconds(61), DateTimeOffset.Parse(e["occurredAt"]!.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture));
        Assert.Equal([log[1].RecordId.ToString(), log[0].RecordId.ToString()], e["sourceRecords"]!.AsArray().Select(x => x!.GetValue<string>()));
        Assert.Null(e["extra"]!["incomplete"]);
    }

    [Fact]
    public void Rule_6_a_4660_whose_delete_record_was_overwritten_is_an_incomplete_delete_with_no_path()
    {
        var e = Single(Mapper().Map([Deleted(5)], M));

        Assert.Equal("delete", e["operation"]!.GetValue<string>());
        Assert.Null(e["target"]!["path"]);
        Assert.True(e["extra"]!["incomplete"]!.GetValue<bool>());
    }

    [Fact]
    public void Rules_2_and_3_a_close_after_delete_access_is_a_rename_in_the_same_folder_and_a_move_elsewhere()
    {
        var rename = new List<SecurityRecord>
        {
            Access(5, @"D:\Shares\Finance\draft.docx", "0x10000"), Access(5.2, @"D:\Shares\Finance\final.docx", "0x80"), Closed(5.3),
        };
        var e = Single(Mapper().Map(rename, M));
        Assert.Equal("rename", e["operation"]!.GetValue<string>());
        var what = e["what"]![0]!;
        Assert.Equal("path", what["attribute"]!.GetValue<string>());
        Assert.Equal(@"\\fs01\Finance\draft.docx", what["old"]!.GetValue<string>());
        Assert.Equal(@"\\fs01\Finance\final.docx", what["new"]!.GetValue<string>());

        var move = new List<SecurityRecord>
        {
            Access(5, @"D:\Shares\Finance\draft.docx", "0x10000", handle: "0x200"), Access(5.2, @"D:\Shares\Finance\Budget\draft.docx", "0x80", handle: "0x200"),
            Closed(5.3, "0x200"),
        };
        Assert.Equal("move", Single(Mapper().Map(move, M))["operation"]!.GetValue<string>());
    }

    [Fact]
    public void A_rename_with_no_new_path_is_incomplete_and_a_close_without_delete_access_is_nothing()
    {
        var e = Single(Mapper().Map([Access(5, @"D:\Shares\Finance\draft.docx", "0x10000"), Closed(6)], M));
        Assert.Equal("rename", e["operation"]!.GetValue<string>());
        Assert.Null(e["what"]![0]!["new"]);
        Assert.True(e["extra"]!["incomplete"]!.GetValue<bool>());

        Assert.Empty(Mapper().Map([Closed(6)], M).Events);
        Assert.DoesNotContain(Mapper().Map([Access(5, @"D:\Shares\Finance\draft.docx", "0x10000"), Deleted(6), Closed(6)], M).Events, x => x["operation"]!.GetValue<string>() != "delete");
    }

    [Fact]
    public void A_reused_handle_value_is_not_paired_with_the_delete_access_of_an_earlier_opening()
    {
        // Hours ago the handle value 0x8f4 was opened with DELETE and closed (a rename that was reported then). Now the same value is reused for a read.
        var log = new List<SecurityRecord>
        {
            Access(-7200, @"D:\Shares\Finance\old.docx", "0x10000"), Access(-7199, @"D:\Shares\Finance\older.docx", "0x80"), Closed(-7198),
            Access(10, @"D:\Shares\Finance\may.xlsx", "0x1"), Closed(12),
        };

        var result = Mapper().Map(log, M);

        Assert.Equal(["read"], result.Events.Select(e => e["operation"]!.GetValue<string>()));
    }

    [Fact]
    public void A_save_through_a_temporary_file_is_one_modify_of_the_document_and_the_move_aside_is_not_reported()
    {
        var filter = FileAuditFilter.From(new JsonObject
        {
            ["rules"] = new JsonArray(new JsonObject { ["action"] = "exclude", ["fileTypes"] = new JsonArray("~$*", "*.tmp"), ["paths"] = new JsonArray(), ["operations"] = new JsonArray(), ["processes"] = new JsonArray() }),
        });
        var log = new List<SecurityRecord>
        {
            // Word moves the document aside, then renames its temporary file over it.
            Access(5, @"D:\Shares\Finance\budget.docx", "0x10000", handle: "0x300"), Access(5.1, @"D:\Shares\Finance\~WRL0001.tmp", "0x80", handle: "0x300"), Closed(5.2, "0x300"),
            Access(5.3, @"D:\Shares\Finance\~WRD0003.tmp", "0x10000", handle: "0x310"), Access(5.4, @"D:\Shares\Finance\budget.docx", "0x80", handle: "0x310"), Closed(5.5, "0x310"),
        };

        var result = Mapper(filter).Map(log, M);

        var e = Assert.Single(result.Events);
        Assert.Equal("modify", e["operation"]!.GetValue<string>());
        Assert.Equal(@"\\fs01\Finance\budget.docx", e["target"]!["path"]!.GetValue<string>());
        Assert.Equal("~WRD0003.tmp", e["extra"]!["savedFrom"]!.GetValue<string>());
        Assert.Contains(log[0].RecordId.ToString(), e["sourceRecords"]!.AsArray().Select(x => x!.GetValue<string>()));
    }

    [Fact]
    public void A_4670_is_a_permission_change_or_an_owner_change_and_asks_for_a_re_read_even_from_local_system()
    {
        var change = R(4670, 3, new()
        {
            ["ObjectType"] = "File", ["ObjectName"] = @"D:\Shares\Finance\Budget", ["HandleId"] = "0x44",
            ["OldSd"] = "O:BAG:SYD:PAI(A;OICI;FA;;;BA)", ["NewSd"] = "O:BAG:SYD:PAI(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;S-1-5-21-1000-2000-3000-1201)",
        });
        var owner = R(4670, 4, new()
        {
            ["ObjectType"] = "File", ["ObjectName"] = @"D:\Shares\Finance\may.xlsx", ["HandleId"] = "0x45",
            ["OldSd"] = "O:BAG:SYD:AI(A;ID;FA;;;BA)", ["NewSd"] = $"O:{Ann}G:SYD:AI(A;ID;FA;;;BA)",
        });
        var bySystem = R(4670, 6, new()
        {
            ["ObjectType"] = "File", ["ObjectName"] = @"D:\Shares\Finance", ["HandleId"] = "0x46", ["SubjectUserSid"] = "S-1-5-18",
            ["OldSd"] = "D:(A;;FA;;;BA)", ["NewSd"] = "D:(A;;FA;;;BA)(A;;FR;;;WD)",
        });

        var result = Mapper().Map([change, owner, bySystem], M);

        Assert.Equal([@"D:\Shares\Finance\Budget", @"D:\Shares\Finance\may.xlsx", @"D:\Shares\Finance"], result.PermissionRereads);
        Assert.Equal(2, result.Events.Count);
        var permission = result.Events[0];
        Assert.Equal("permission_change", permission["category"]!.GetValue<string>());
        Assert.Equal("permission_change", permission["operation"]!.GetValue<string>());
        Assert.Equal("folder", permission["target"]!["kind"]!.GetValue<string>());
        Assert.Equal("securityDescriptor", permission["what"]![0]!["attribute"]!.GetValue<string>());
        Assert.Equal("owner_change", result.Events[1]["operation"]!.GetValue<string>());
        Assert.Equal(1, result.DroppedFixed);
    }

    [Fact]
    public void Fixed_drops_are_counted()
    {
        var log = new List<SecurityRecord>
        {
            Access(1, @"D:\Shares\Finance\a.txt", "0x1", type: "Key"),
            Access(2, @"C:\Windows\Temp\b.txt", "0x2", handle: "0x10"),
            R(4663, 3, new() { ["ObjectType"] = "File", ["ObjectName"] = @"D:\Shares\Finance\c.txt", ["HandleId"] = "0x11", ["AccessMask"] = "0x2", ["SubjectUserSid"] = "S-1-5-20" }),
            R(4663, 4, new() { ["ObjectType"] = "File", ["ObjectName"] = @"D:\Shares\Finance\d.txt", ["HandleId"] = "0x12", ["AccessMask"] = "0x2", ["SubjectUserSid"] = "S-1-5-21-1000-2000-3000-1300" }),
            Access(5, @"D:\Shares\Finance\Budget", "0x1", handle: "0x13"),
            Access(6, @"D:\Shares\Finance\e.txt", "0x2", handle: "0x14"),
        };

        var result = Mapper(collectorSid: "S-1-5-21-1000-2000-3000-1300").Map(log, M);

        Assert.Equal(5, result.DroppedFixed);
        Assert.Equal(@"\\fs01\Finance\e.txt", Single(result)["target"]!["path"]!.GetValue<string>());
    }

    [Fact]
    public void A_failed_4656_is_a_failure_event_of_the_access_requested()
    {
        var e = Single(Mapper().Map([Access(7, @"D:\Shares\Finance\salaries.xlsx", "0x10000", eventId: 4656, failure: true)], M));

        Assert.Equal("delete", e["operation"]!.GetValue<string>());
        Assert.Equal("failure", e["outcome"]!.GetValue<string>());
    }

    [Fact]
    public void The_policy_drops_after_classification_and_is_counted()
    {
        var filter = FileAuditFilter.From(new JsonObject
        {
            ["rules"] = new JsonArray(new JsonObject { ["action"] = "exclude", ["operations"] = new JsonArray("read"), ["paths"] = new JsonArray(), ["fileTypes"] = new JsonArray(), ["processes"] = new JsonArray() }),
        });
        var result = Mapper(filter).Map([Access(5, @"D:\Shares\Finance\may.xlsx", "0x1"), Access(6, @"D:\Shares\Finance\may.xlsx", "0x2", handle: "0x9")], M);

        Assert.Equal("modify", Single(result)["operation"]!.GetValue<string>());
        Assert.Equal(1, result.DroppedByPolicy);
    }
}

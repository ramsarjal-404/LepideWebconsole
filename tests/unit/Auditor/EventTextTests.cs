using System.Text.Json;
using Lepide.Auditor.Events;

namespace Lepide.Tests.Unit.Auditor;

/// <summary>TC-AUD-P-05 for file events: the "What" text and the statement of auditor.md §9.3.</summary>
public sealed class EventTextTests
{
    private static EventFacts Event(string operation, string outcome = "success", string category = "file_activity", string @class = "file", string? actor = "sam.roe",
        string? old = null, string? @new = null, string extra = "{}", string? path = @"\\fs01.lab.lepide.test\Finance\2026\budget.xlsx") =>
        new(category, operation, outcome, actor, @class, path, old is null ? [] : [new EventChange("path", "Path", old, @new)], JsonDocument.Parse(extra).RootElement);

    [Theory]
    [InlineData("read", "success", "Read the file", "sam.roe read the file budget.xlsx.")]
    [InlineData("create", "success", "Created the file", "sam.roe created the file budget.xlsx.")]
    [InlineData("modify", "success", "Modified the file", "sam.roe modified the file budget.xlsx.")]
    [InlineData("delete", "success", "Deleted the file", "sam.roe deleted the file budget.xlsx.")]
    [InlineData("read", "failure", "Tried to read the file", "sam.roe tried to read the file budget.xlsx.")]
    [InlineData("rename", "failure", "Tried to rename the file", "sam.roe tried to rename the file budget.xlsx.")]
    public void TC_AUD_P_05_file_activity_reads_as_plain_English(string operation, string outcome, string what, string statement)
    {
        var e = Event(operation, outcome);
        Assert.Equal(what, EventText.What(e));
        Assert.Equal(statement, EventText.Statement(e));
    }

    [Fact]
    public void TC_AUD_P_05_a_rename_and_a_move_name_both_ends_and_one_without_its_new_path_says_so()
    {
        var old = @"\\fs01.lab.lepide.test\Finance\2026\budget.xlsx";
        Assert.Equal("Renamed from \"budget.xlsx\" to \"final.xlsx\"", EventText.What(Event("rename", old: old, @new: @"\\fs01.lab.lepide.test\Finance\2026\final.xlsx")));
        Assert.Equal(@"Moved from \\fs01.lab.lepide.test\Finance\2026 to \\fs01.lab.lepide.test\Finance\Archive",
            EventText.What(Event("move", old: old, @new: @"\\fs01.lab.lepide.test\Finance\Archive\budget.xlsx")));
        Assert.Equal("Renamed or moved the file", EventText.What(Event("rename", old: old, extra: """{"incomplete":true}""")));
        Assert.Equal("Renamed or moved the file", EventText.What(Event("rename")));
    }

    [Fact]
    public void TC_AUD_P_05_permission_changes_and_missing_values_leave_no_gaps()
    {
        Assert.Equal("sam.roe changed permissions on folder Finance.",
            EventText.Statement(Event("permission_change", category: "permission_change", @class: "folder", path: @"\\fs01.lab.lepide.test\Finance")));
        Assert.Equal("An unknown account changed the owner on file budget.xlsx.", EventText.Statement(Event("owner_change", category: "permission_change", actor: null)));
        Assert.Equal("sam.roe read the file.", EventText.Statement(Event("read", path: null)));
    }
}

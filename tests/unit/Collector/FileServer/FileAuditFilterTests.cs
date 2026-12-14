using System.Text.Json.Nodes;
using Lepide.Collector.FileServer;

namespace Lepide.Tests.Unit.Collector.FileServer;

/// <summary>core-collection.md §9.10: matching conditions and evaluating a policy's compiled filters, with the section's worked example.</summary>
public sealed class FileAuditFilterTests
{
    private const string PayrollMember = "S-1-5-21-1000-2000-3000-1105";
    private const string Other = "S-1-5-21-1000-2000-3000-1106";

    private static JsonObject Rule(string action, string[]? paths = null, string[]? fileTypes = null, string[]? operations = null, string[]? processes = null,
        string[]? users = null)
    {
        var rule = new JsonObject
        {
            ["action"] = action, ["paths"] = Array(paths), ["fileTypes"] = Array(fileTypes), ["operations"] = Array(operations), ["processes"] = Array(processes),
        };
        if (users is not null)
        {
            rule["users"] = Array(users);
        }

        return rule;
    }

    private static JsonArray Array(string[]? values) => new((values ?? []).Select(v => (JsonNode)v).ToArray());

    private static FileAuditFilter Filters(params JsonObject[] rules) => FileAuditFilter.From(new JsonObject { ["rules"] = new JsonArray(rules) });

    [Theory]
    [InlineData(@"\\fs01\Finance\*", @"\\fs01\Finance\Payroll\may.xlsx", true)]
    [InlineData(@"\\fs01\finance\*", @"\\FS01\Finance\a.docx", true)]
    [InlineData(@"\\*\Projects\Archive\*", @"\\fs02\Projects\Archive\2019\x.pdf", true)]
    [InlineData(@"\\fs01\Finance", @"\\fs01\Finance\Budget\2027.xlsx", true)]
    [InlineData(@"\\fs01\Finance", @"\\fs01\FinanceOld\a.txt", false)]
    [InlineData(@"\\fs01\HR\?.txt", @"\\fs01\HR\a.txt", true)]
    [InlineData(@"\\fs01\HR\?.txt", @"\\fs01\HR\ab.txt", false)]
    public void Path_patterns_match_as_the_section_says(string pattern, string path, bool matches) => Assert.Equal(matches, FileAuditFilter.PathMatches(pattern, path));

    [Fact]
    public void The_worked_example_of_section_9_10()
    {
        var filter = Filters(
            Rule("exclude", fileTypes: ["*.tmp"]),
            Rule("include", paths: [@"\\fs01\Finance\*"], operations: ["modify", "delete", "rename", "move", "permission_change"]),
            Rule("include", paths: [@"\\fs01\Finance\Payroll\*"], users: [PayrollMember]));

        Assert.True(filter.Keeps(new FileEventFacts(@"\\fs01\Finance\Payroll\may.xlsx", false, "read", PayrollMember, "EXCEL.EXE")));
        Assert.False(filter.Keeps(new FileEventFacts(@"\\fs01\Finance\Payroll\may.xlsx", false, "read", Other, "EXCEL.EXE")));
        Assert.False(filter.Keeps(new FileEventFacts(@"\\fs01\Finance\x.tmp", false, "delete", PayrollMember, "explorer.exe")));
        Assert.False(filter.Keeps(new FileEventFacts(@"\\fs01\HR\a.docx", false, "modify", PayrollMember, "WINWORD.EXE")));
        Assert.True(filter.Keeps(new FileEventFacts(@"\\fs01\Finance\a.docx", false, "modify", Other, "WINWORD.EXE")));
    }

    [Fact]
    public void Without_include_rules_everything_not_excluded_is_kept_and_no_filters_keep_everything()
    {
        Assert.True(FileAuditFilter.From(null).Keeps(new FileEventFacts(@"\\fs01\A\b.txt", false, "read", Other, null)));
        var filter = Filters(Rule("exclude", processes: ["backup*.exe", "MsMpEng.exe"]));

        Assert.False(filter.Keeps(new FileEventFacts(@"\\fs01\A\b.txt", false, "read", Other, "BackupAgent.exe".Replace("Agent", ""))));
        Assert.False(filter.Keeps(new FileEventFacts(@"\\fs01\A\b.txt", false, "read", Other, "msmpeng.exe")));
        Assert.True(filter.Keeps(new FileEventFacts(@"\\fs01\A\b.txt", false, "read", Other, "notepad.exe")));
    }

    [Fact]
    public void Folder_events_never_match_a_file_types_condition_and_an_exclude_needs_all_its_conditions()
    {
        var filter = Filters(Rule("exclude", fileTypes: ["*.log"], operations: ["read"]));

        Assert.True(filter.Keeps(new FileEventFacts(@"\\fs01\A\logs.log", true, "read", Other, null)));
        Assert.True(filter.Keeps(new FileEventFacts(@"\\fs01\A\app.log", false, "modify", Other, null)));
        Assert.False(filter.Keeps(new FileEventFacts(@"\\fs01\A\app.log", false, "read", Other, null)));
    }

    [Fact]
    public void The_exclusions_file_types_decide_a_save_through_a_temporary_file()
    {
        var filter = Filters(Rule("exclude", fileTypes: ["~$*", "*.tmp"]), Rule("exclude", paths: [@"\\fs01\Scratch\*"]));

        Assert.True(filter.IsExcludedName("~WRD0003.tmp"));
        Assert.True(filter.IsExcludedName("~$budget.xlsx"));
        Assert.False(filter.IsExcludedName("budget.xlsx"));
    }
}

namespace Lepide.Tests.Integration.LabExit;

/// <summary>GT-02's comparison rule on its own (core-collection.md §10.2, auditor.md §10).</summary>
public sealed class FileChangeComparisonTests
{
    private const string Writer = "S-1-5-21-1-2-3-1201";
    private const string Excluded = "S-1-5-21-1-2-3-1202";
    private const string Ip = "192.0.2.10";
    private static readonly DateTimeOffset T = new(2026, 12, 15, 10, 0, 30, TimeSpan.Zero);
    private const string Doc = @"\\fs01.lab.lepide.test\GT02\Report.docx";
    private const string Note = @"\\fs01.lab.lepide.test\GT02\note.txt";

    private static readonly FileChangeManifest Manifest = new("r", "fs01.lab.lepide.test", T, T.AddMinutes(1),
    [
        new("create", T, "create", Note, Writer, @"LAB\gt-writer", Ip),
        new("word save", T.AddSeconds(10), "modify", Doc, Writer, @"LAB\gt-writer", Ip),
        new("permission change", T.AddSeconds(20), "permission_change", @"\\fs01.lab.lepide.test\GT02\Locked", Excluded, @"LAB\gt-excluded", Ip, Dropped: true),
    ]);

    private static StoredFileEvent E(TimeSpan after, string op, string path, string sid = Writer, string ip = Ip) => new(T + after, op, path, sid, ip);

    [Fact]
    public void One_event_per_action_within_two_seconds_passes()
    {
        Assert.Empty(FileChangeComparison.Compare(Manifest, [E(TimeSpan.FromSeconds(1), "create", Note), E(TimeSpan.FromSeconds(10.5), "modify", Doc)]));
    }

    [Fact]
    public void A_second_row_in_the_next_minute_is_the_same_change_crossing_a_minute()
    {
        Assert.Empty(FileChangeComparison.Compare(Manifest, [E(TimeSpan.Zero, "create", Note), E(TimeSpan.FromSeconds(10), "modify", Doc), E(TimeSpan.FromSeconds(35), "modify", Doc)]));
    }

    [Fact]
    public void Missing_late_doubled_wrong_address_dropped_and_unexpected_events_are_each_reported()
    {
        var differences = FileChangeComparison.Compare(Manifest,
        [
            E(TimeSpan.FromSeconds(5), "create", Note, ip: "192.0.2.99"),
            E(TimeSpan.FromSeconds(10), "modify", Doc), E(TimeSpan.FromSeconds(11), "modify", Doc),
            E(TimeSpan.FromSeconds(20), "permission_change", @"\\fs01.lab.lepide.test\GT02\Locked", Excluded),
            E(TimeSpan.FromSeconds(40), "delete", Note),
        ]);

        Assert.Equal(4, differences.Count);
        Assert.Contains(differences, d => d.StartsWith("create: no create", StringComparison.Ordinal));
        Assert.Contains(differences, d => d.Contains("stored more than once", StringComparison.Ordinal));
        Assert.Contains(differences, d => d.Contains("should be dropped", StringComparison.Ordinal));
        Assert.Contains(differences, d => d.StartsWith("unexpected delete", StringComparison.Ordinal));
    }

    [Fact]
    public void The_client_address_must_match()
    {
        Assert.Equal(["create: create \\\\fs01.lab.lepide.test\\GT02\\note.txt came from 192.0.2.30, the manifest says 192.0.2.10"],
            FileChangeComparison.Compare(Manifest, [E(TimeSpan.Zero, "create", Note, ip: "192.0.2.30"), E(TimeSpan.FromSeconds(10), "modify", Doc)]));
    }
}

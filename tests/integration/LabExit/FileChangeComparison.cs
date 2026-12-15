using System.Text.Json;
using System.Text.Json.Serialization;

namespace Lepide.Tests.Integration.LabExit;

/// <summary>
/// The GT-02 manifest that <c>lab/run-file-changes.ps1</c> writes (core-collection.md §10.2, auditor.md §10): each action with the time
/// it finished, the operation the product must store, the file's UNC path, the account and the client's address. <c>Dropped</c> marks the
/// permission change made by a member of the excluded user group: no event, but the graph must hold the new entry (<c>ExpectedGrant</c>).
/// </summary>
public sealed record FileChangeManifest(string Run, string Host, DateTimeOffset StartedAt, DateTimeOffset FinishedAt, IReadOnlyList<FileAction> Actions)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { NumberHandling = JsonNumberHandling.AllowReadingFromString };

    public static FileChangeManifest Load(string path) =>
        JsonSerializer.Deserialize<FileChangeManifest>(File.ReadAllText(path), Json) ?? throw new InvalidDataException($"{path} is not a GT-02 manifest.");
}

public sealed record FileAction(string Step, DateTimeOffset At, string Operation, string Path, string ActorSid, string ActorName, string ClientAddress, bool Dropped = false,
    ManifestGrant? ExpectedGrant = null);

/// <summary>One stored file event as the comparison reads it from <c>auditor.audit_events</c>.</summary>
public sealed record StoredFileEvent(DateTimeOffset OccurredAt, string Operation, string? Path, string? ActorSid, string? FromIp);

/// <summary>
/// GT-02's pass rule, with no I/O. Each action that is not dropped has exactly one stored event with its operation, path, actor and client
/// address, whose time is within <see cref="Tolerance"/> of the manifest; a second row is allowed only in the next minute, for a change
/// that crossed a minute boundary (auditor.md §10: distinct files per operation, not rows). A dropped action has no event. Nothing else is
/// stored for the script's accounts on the run's paths.
/// </summary>
public static class FileChangeComparison
{
    public static readonly TimeSpan Tolerance = TimeSpan.FromSeconds(2);

    private static bool SamePath(string? a, string? b) => string.Equals(a?.TrimEnd('\\'), b?.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);

    private static bool Same(FileAction action, StoredFileEvent e) =>
        string.Equals(e.Operation, action.Operation, StringComparison.Ordinal) && SamePath(e.Path, action.Path)
        && string.Equals(e.ActorSid, action.ActorSid, StringComparison.OrdinalIgnoreCase);

    private static DateTimeOffset Minute(DateTimeOffset t) => new(t.Year, t.Month, t.Day, t.Hour, t.Minute, 0, t.Offset);

    public static List<string> Compare(FileChangeManifest manifest, IReadOnlyList<StoredFileEvent> stored)
    {
        var differences = new List<string>();
        var used = new HashSet<StoredFileEvent>();
        foreach (var action in manifest.Actions)
        {
            var matching = stored.Where(e => Same(action, e)).OrderBy(e => Math.Abs((e.OccurredAt - action.At).Ticks)).ToList();
            if (action.Dropped)
            {
                differences.AddRange(matching.Select(e => $"{action.Step}: {action.Operation} {action.Path} by {action.ActorName} should be dropped by the excluded group, but was stored at {e.OccurredAt:O}"));
                used.UnionWith(matching);
                continue;
            }

            var first = matching.FirstOrDefault(e => (e.OccurredAt - action.At).Duration() <= Tolerance && !used.Contains(e));
            if (first is null)
            {
                var near = matching.Count == 0 ? "none with this operation, path and actor" : $"nearest at {matching[0].OccurredAt:O}";
                differences.Add($"{action.Step}: no {action.Operation} of {action.Path} by {action.ActorName} within {Tolerance.TotalSeconds:0} s of {action.At:O} ({near})");

                // A late row of this action is reported here, with its time, and not again as an event the script did not make.
                used.UnionWith(matching);
                continue;
            }

            used.Add(first);
            if (!string.Equals(first.FromIp, action.ClientAddress, StringComparison.OrdinalIgnoreCase))
            {
                differences.Add($"{action.Step}: {action.Operation} {action.Path} came from {first.FromIp ?? "no address"}, the manifest says {action.ClientAddress}");
            }

            foreach (var extra in matching.Where(e => e != first && !used.Contains(e)))
            {
                if (Minute(extra.OccurredAt) == Minute(first.OccurredAt).AddMinutes(1) && !used.Any(u => u != first && Same(action, u) && Minute(u.OccurredAt) == Minute(extra.OccurredAt)))
                {
                    used.Add(extra);
                    continue;
                }

                if ((extra.OccurredAt - action.At).Duration() <= Tolerance)
                {
                    used.Add(extra);
                    differences.Add($"{action.Step}: {action.Operation} {action.Path} was stored more than once (also at {extra.OccurredAt:O})");
                }
            }
        }

        var actors = manifest.Actions.Select(a => a.ActorSid).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var paths = manifest.Actions.Select(a => a.Path.TrimEnd('\\')).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var e in stored.Where(e => !used.Contains(e) && e.ActorSid is { } sid && actors.Contains(sid) && e.Path is { } p && paths.Contains(p.TrimEnd('\\'))))
        {
            differences.Add($"unexpected {e.Operation} of {e.Path} at {e.OccurredAt:O}: the script did not make it");
        }

        return differences;
    }
}

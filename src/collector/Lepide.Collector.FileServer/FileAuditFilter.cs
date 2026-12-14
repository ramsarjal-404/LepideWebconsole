using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Lepide.Collector.FileServer;

/// <summary>What the policy needs to know about a finished event.</summary>
public sealed record FileEventFacts(string? Path, bool IsFolder, string Operation, string? ActorSid, string? Process);

/// <summary>
/// §9.10: the compiled filters of a file server's policy (<c>options.filters</c> of the configuration). An exclude that matches drops the event;
/// otherwise, when there is an include rule, one must match; otherwise the event is kept.
/// </summary>
public sealed class FileAuditFilter
{
    private sealed record Rule(bool Exclude, Regex[] Paths, Regex[] FileTypes, HashSet<string> Operations, Regex[] Processes, HashSet<string>? Users);

    private readonly List<Rule> _rules;

    private FileAuditFilter(List<Rule> rules) => _rules = rules;

    public static FileAuditFilter From(JsonObject? filters)
    {
        var rules = new List<Rule>();
        foreach (var node in filters?["rules"]?.AsArray() ?? [])
        {
            if (node is not JsonObject rule)
            {
                continue;
            }

            static string[] Values(JsonNode? array) => (array?.AsArray() ?? []).Select(v => v?.GetValue<string>() ?? "").Where(v => v.Length > 0).ToArray();
            rules.Add(new Rule(
                rule["action"]?.GetValue<string>() == "exclude",
                Values(rule["paths"]).Select(PathPattern).ToArray(),
                Values(rule["fileTypes"]).Select(NamePattern).ToArray(),
                Values(rule["operations"]).ToHashSet(StringComparer.OrdinalIgnoreCase),
                Values(rule["processes"]).Select(NamePattern).ToArray(),
                rule["users"] is JsonArray users ? Values(users).ToHashSet(StringComparer.OrdinalIgnoreCase) : null));
        }

        return new FileAuditFilter(rules);
    }

    private static string Wildcards(string pattern) => Regex.Escape(pattern).Replace(@"\*", ".*", StringComparison.Ordinal).Replace(@"\?", ".", StringComparison.Ordinal);

    private static Regex NamePattern(string pattern) => new("^" + Wildcards(pattern) + "$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>A pattern with no wildcard also matches everything beneath it.</summary>
    private static Regex PathPattern(string pattern)
    {
        var body = Wildcards(pattern.TrimEnd('\\'));
        return new Regex(pattern.IndexOfAny(['*', '?']) >= 0 ? "^" + body + "$" : "^" + body + @"(\\.*)?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }

    public static bool PathMatches(string pattern, string path) => PathPattern(pattern).IsMatch(path);

    private static string NameOf(string path) => path[(path.LastIndexOf('\\') + 1)..];

    private static bool Matches(Rule rule, FileEventFacts e)
    {
        if (rule.Paths.Length > 0 && (e.Path is null || !rule.Paths.Any(p => p.IsMatch(e.Path))))
        {
            return false;
        }

        if (rule.FileTypes.Length > 0 && (e.IsFolder || e.Path is null || !rule.FileTypes.Any(p => p.IsMatch(NameOf(e.Path)))))
        {
            return false;
        }

        if (rule.Operations.Count > 0 && !rule.Operations.Contains(e.Operation))
        {
            return false;
        }

        if (rule.Processes.Length > 0 && (e.Process is null || !rule.Processes.Any(p => p.IsMatch(e.Process))))
        {
            return false;
        }

        return rule.Users is null || (e.ActorSid is not null && rule.Users.Contains(e.ActorSid));
    }

    public bool Keeps(FileEventFacts e)
    {
        if (_rules.Any(r => r.Exclude && Matches(r, e)))
        {
            return false;
        }

        var includes = _rules.Where(r => !r.Exclude).ToList();
        return includes.Count == 0 || includes.Any(r => Matches(r, e));
    }

    /// <summary>Whether an exclude rule's file types match the name: the test of a save through a temporary file (§9.9.5, A-COLL-21).</summary>
    public bool IsExcludedName(string fileName) => _rules.Any(r => r.Exclude && r.FileTypes.Any(p => p.IsMatch(fileName)));
}

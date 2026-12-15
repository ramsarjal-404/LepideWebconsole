using System.Collections.Concurrent;
using System.Text.Json.Nodes;
using Lepide.Collector.Readers;

namespace Lepide.Collector;

/// <summary>
/// What the heartbeat says about this collector beyond its buffer (core-collection.md §8.3, §9.3): its capabilities, and for each source it is
/// running with counts, the rolling 24-hour counts of §9.9.5.
/// </summary>
public sealed class CollectorReport(IReadOnlyList<string> capabilities)
{
    /// <summary>
    /// What this collector can run (§8.3). Every collector can audit the shares of the machine it runs on, so <c>windows_file_server.local</c> is
    /// reported with the other kinds (D-M4-12).
    /// </summary>
    public static readonly IReadOnlyList<string> Default = ["active_directory", "windows_file_server", "windows_file_server.local"];

    private readonly ConcurrentDictionary<Guid, FileServerCounters> _sources = new();

    public IReadOnlyList<string> Capabilities => capabilities;

    public void Track(Guid source, FileServerCounters counters) => _sources[source] = counters;

    public void Untrack(Guid source) => _sources.TryRemove(source, out _);

    public JsonArray Sources(DateTimeOffset now) => new(_sources.OrderBy(s => s.Key).Select(s =>
    {
        var counts = s.Value.Snapshot(now);
        return (JsonNode)new JsonObject
        {
            ["dataSourceId"] = s.Key.ToString(), ["state"] = "collecting",
            ["read24h"] = counts.Read24h, ["droppedFixed24h"] = counts.DroppedFixed24h, ["droppedByPolicy24h"] = counts.DroppedByPolicy24h,
        };
    }).ToArray());
}

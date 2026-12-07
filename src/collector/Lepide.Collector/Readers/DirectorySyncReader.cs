using System.Text.Json.Nodes;
using Lepide.Collector.ActiveDirectory;
using Lepide.Collector.Buffer;

namespace Lepide.Collector.Readers;

public sealed record DirSyncPage(IReadOnlyList<DirectoryEntry> Entries, string? Cookie, bool MoreData, bool CookieRejected = false);

/// <summary>The directory's DirSync control: no cookie reads everything, a cookie reads what changed since.</summary>
public interface IDirSyncSource
{
    Task<DirSyncPage> ReadAsync(string? cookie, CancellationToken ct);
}

/// <summary>
/// core-collection.md §9.8.2, §9.7.5: a baseline reads everything and is a scan (markers and <c>scanRunId</c>); after that every run reads what changed since
/// the stored cookie. A cookie the directory rejects starts a reconcile scan. The cookie is stored only when the last page is safely in the buffer.
/// </summary>
public sealed class DirectorySyncReader(Guid source, IDirSyncSource directory, DirectoryStateMapper mapper, StreamBuffer buffer, TimeProvider time, StreamBuffer? healthBuffer = null)
{
    private readonly string _key = $"dirsync:{source}";

    public bool HasBaseline => buffer.GetLocalPosition(_key) is not null;

    /// <summary>
    /// <paramref name="mode"/> is <c>incremental</c> (read what changed) or <c>full</c> (read everything). A scan the server asked for passes its
    /// <paramref name="scanRunId"/> and <paramref name="kind"/>; the markers always carry one of the kinds the server knows (identities, structure, permissions).
    /// </summary>
    public async Task RunAsync(string mode, CancellationToken ct, Guid? scanRunId = null, string kind = "identities")
    {
        if (!HasBaseline || mode == "full")
        {
            await ScanAsync("full", kind, scanRunId ?? Guid.CreateVersion7(), ct);
        }
        else if (await ScanAsync("incremental", null, null, ct) == Outcome.CookieRejected)
        {
            await ScanAsync("full", kind, Guid.CreateVersion7(), ct);
        }
    }

    private enum Outcome { Done, CookieRejected }

    private async Task<Outcome> ScanAsync(string name, string? scanKind, Guid? scanRun, CancellationToken ct)
    {
        var cookie = name == "incremental" ? buffer.GetLocalPosition(_key) : null;
        var last = new Dictionary<string, long>();
        var counts = new Dictionary<string, int> { ["identities"] = 0, ["memberships"] = 0, ["resources"] = 0 };
        if (scanRun is { } started)
        {
            Health(new JsonObject { ["kind"] = "scan_started", ["scanRunId"] = started.ToString(), ["scanKind"] = scanKind });
        }

        try
        {
            while (true)
            {
                var page = await directory.ReadAsync(cookie, ct);
                if (page.CookieRejected)
                {
                    return Outcome.CookieRejected;
                }

                var records = mapper.Map(page.Entries, time.GetUtcNow());
                var position = new JsonObject { ["cookie"] = page.Cookie }.ToJsonString();
                foreach (var (stream, items) in new[] { ("identities", records.Identities), ("memberships", records.Memberships), ("resources", records.Resources) })
                {
                    if (items.Count == 0)
                    {
                        continue;
                    }

                    var sequences = buffer.AppendBatches(source, stream, items.Select(i => i.ToJsonString()).ToList(), position, time.GetUtcNow(), scanRunId: scanRun);
                    last[stream] = sequences[^1];
                    counts[stream] += items.Count;
                }

                cookie = page.Cookie;
                if (!page.MoreData)
                {
                    break;
                }

                if (scanRun is { } run)
                {
                    Health(new JsonObject { ["kind"] = "scan_progress", ["scanRunId"] = run.ToString(), ["scanKind"] = scanKind, ["counts"] = Counts(counts) });
                }
            }

            if (cookie is not null)
            {
                buffer.SetLocalPosition(_key, cookie);
            }

            if (scanRun is { } finished)
            {
                Health(new JsonObject
                {
                    ["kind"] = "scan_finished", ["scanRunId"] = finished.ToString(), ["scanKind"] = scanKind, ["outcome"] = "completed", ["complete"] = true,
                    ["counts"] = Counts(counts), ["lastSequences"] = JsonSerializer(last),
                });
            }

            return Outcome.Done;
        }
        catch (Exception e) when (scanRun is not null && e is not OperationCanceledException)
        {
            Health(new JsonObject
            {
                ["kind"] = "scan_finished", ["scanRunId"] = scanRun.ToString(), ["scanKind"] = scanKind, ["outcome"] = "failed", ["complete"] = false,
                ["counts"] = Counts(counts), ["error"] = e.Message,
            });
            throw;
        }
    }

    private void Health(JsonObject record)
    {
        record["state"] = "notice";
        record["severity"] = "info";
        record["detail"] = (string?)record["kind"] ?? "";
        record["observedAt"] = time.GetUtcNow().ToString("O");
        (healthBuffer ?? buffer).AppendRows(source, "health", [record.ToJsonString()], "{}", time.GetUtcNow());
    }

    private static JsonObject Counts(Dictionary<string, int> counts) => new(counts.Select(c => KeyValuePair.Create(c.Key, (JsonNode?)c.Value)));

    private static JsonObject JsonSerializer(Dictionary<string, long> values) => new(values.Select(c => KeyValuePair.Create(c.Key, (JsonNode?)c.Value)));
}

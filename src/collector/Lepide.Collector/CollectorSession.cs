using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Lepide.Collector.Buffer;
using Lepide.Collector.Commands;
using Lepide.Collector.Settings;
using Lepide.Collector.Transport;
using Lepide.Collector.Update;

namespace Lepide.Collector;

/// <summary>
/// One enrolled collector's conversation with the server (core-collection.md §9.3): the heartbeat, the configuration it points to, and the command
/// loop. The dispatcher is rebuilt whenever the configuration changes, because it holds the command keys and the sources assigned to this collector.
/// </summary>
public sealed class CollectorSession(CollectorSettings settings, HttpClient http, HttpCollectorServer server, Func<CollectorIdentity, CommandDispatcher> dispatcherFor, string version,
    IReadOnlyList<(StreamBuffer Buffer, BatchUploader Uploader)>? lanes = null, Action<JsonObject>? onConfig = null, CollectorReport? report = null, UpdateTracker? updates = null)
{
    /// <summary>One heartbeat at a time: an update sends its own from the command loop.</summary>
    private readonly SemaphoreSlim _heartbeat = new(1, 1);

    private CommandDispatcher _dispatcher = dispatcherFor(CollectorIdentityLoader.FromSettings(settings));

    public string? ConfigEtag { get; private set; }

    /// <summary>The configuration was fetched and the dispatcher rebuilt from it.</summary>
    public int ConfigLoads { get; private set; }

    /// <summary>Sends the heartbeat and, when the server's configuration differs from the one held, fetches it. Returns how many commands are waiting.</summary>
    public async Task<int> HeartbeatAsync(CancellationToken ct)
    {
        await _heartbeat.WaitAsync(ct);
        try
        {
            return await BeatAsync(ct);
        }
        finally
        {
            _heartbeat.Release();
        }
    }

    private async Task<int> BeatAsync(CancellationToken ct)
    {
        var update = updates?.Current();
        var body = new JsonObject
        {
            ["version"] = version,
            ["capabilities"] = new JsonArray((report?.Capabilities ?? ["active_directory"]).Select(c => (JsonNode)c).ToArray()),
            ["bufferBytes"] = lanes?.Sum(l => l.Buffer.SizeBytes) ?? 0, ["bufferLimitBytes"] = 0,
            ["configEtag"] = ConfigEtag, ["update"] = update, ["tamperSuspected"] = false, ["sources"] = report?.Sources(DateTimeOffset.UtcNow) ?? new JsonArray(),
        };
        using var response = await http.PostAsJsonAsync("heartbeat", body, ct);
        response.EnsureSuccessStatusCode();
        updates?.Delivered(update);
        var reply = (await response.Content.ReadFromJsonAsync<JsonObject>(ct))!;
        if (reply["configEtag"]?.GetValue<string>() is { } etag && etag != ConfigEtag)
        {
            await LoadConfigAsync(ct);
        }

        return reply["commandsWaiting"]?.GetValue<int>() ?? 0;
    }

    public async Task LoadConfigAsync(CancellationToken ct)
    {
        using var response = await http.GetAsync("config", ct);
        if (response.StatusCode == HttpStatusCode.NotModified)
        {
            return;
        }

        response.EnsureSuccessStatusCode();
        var config = (await response.Content.ReadFromJsonAsync<JsonObject>(ct))!;
        _dispatcher = dispatcherFor(CollectorIdentityLoader.FromConfig(settings, config));
        AdoptSequences(config);
        onConfig?.Invoke(config);
        ConfigEtag = config["etag"]?.GetValue<string>();
        ConfigLoads++;
    }

    /// <summary>§9.7.2: a (source, stream) the collector has no sequence for starts at the server's <c>nextSequence</c>; one it has keeps its own.</summary>
    private void AdoptSequences(JsonObject config)
    {
        foreach (var source in config["sources"]?.AsArray().OfType<JsonObject>() ?? [])
        {
            if (!Guid.TryParse(source["dataSourceId"]?.GetValue<string>(), out var id) || source["nextSequence"] is not JsonObject next)
            {
                continue;
            }

            foreach (var (stream, value) in next)
            {
                foreach (var (buffer, _) in lanes ?? [])
                {
                    buffer.AdoptSequence(id, stream, value!.GetValue<long>());
                }
            }
        }
    }

    /// <summary>Runs until cancelled: the heartbeat every <c>HeartbeatSeconds</c> in one task, the 30-second command poll in the other. A failed call is retried after a pause.</summary>
    public async Task RunAsync(Action<string, Exception?> log, CancellationToken ct)
    {
        await Task.WhenAll(Loop("heartbeat", async () =>
        {
            await HeartbeatAsync(ct);
            await Task.Delay(TimeSpan.FromSeconds(settings.HeartbeatSeconds), ct);
        }), Loop("commands", () => CommandLoop.RunOnceAsync(server, _dispatcher, ct)), Loop("upload", async () =>
        {
            foreach (var (_, uploader) in lanes ?? [])
            {
                await uploader.PumpAsync(ct);
            }

            await Task.Delay(TimeSpan.FromSeconds(1), ct);
        }));

        async Task Loop(string name, Func<Task> step)
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await step();
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception e) when (e is HttpRequestException or TaskCanceledException or Microsoft.Data.Sqlite.SqliteException)
                {
                    log($"The {name} call to the server failed; trying again shortly.", e);
                    try
                    {
                        await Task.Delay(TimeSpan.FromSeconds(15), ct);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }
                }
            }
        }
    }
}

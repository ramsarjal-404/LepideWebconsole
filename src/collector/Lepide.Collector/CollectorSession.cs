using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Lepide.Collector.Commands;
using Lepide.Collector.Settings;
using Lepide.Collector.Transport;

namespace Lepide.Collector;

/// <summary>
/// One enrolled collector's conversation with the server (core-collection.md §9.3): the heartbeat, the configuration it points to, and the command
/// loop. The dispatcher is rebuilt whenever the configuration changes, because it holds the command keys and the sources assigned to this collector.
/// </summary>
public sealed class CollectorSession(CollectorSettings settings, HttpClient http, HttpCollectorServer server, Func<CollectorIdentity, CommandDispatcher> dispatcherFor, string version)
{
    private CommandDispatcher _dispatcher = dispatcherFor(CollectorIdentityLoader.FromSettings(settings));

    public string? ConfigEtag { get; private set; }

    /// <summary>The configuration was fetched and the dispatcher rebuilt from it.</summary>
    public int ConfigLoads { get; private set; }

    /// <summary>Sends the heartbeat and, when the server's configuration differs from the one held, fetches it. Returns how many commands are waiting.</summary>
    public async Task<int> HeartbeatAsync(CancellationToken ct)
    {
        var body = new JsonObject
        {
            ["version"] = version, ["capabilities"] = new JsonArray("active_directory"), ["bufferBytes"] = 0, ["bufferLimitBytes"] = 0,
            ["configEtag"] = ConfigEtag, ["tamperSuspected"] = false, ["sources"] = new JsonArray(),
        };
        using var response = await http.PostAsJsonAsync("heartbeat", body, ct);
        response.EnsureSuccessStatusCode();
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
        ConfigEtag = config["etag"]?.GetValue<string>();
        ConfigLoads++;
    }

    /// <summary>Runs until cancelled: the heartbeat every <c>HeartbeatSeconds</c> in one task, the 30-second command poll in the other. A failed call is retried after a pause.</summary>
    public async Task RunAsync(Action<string, Exception?> log, CancellationToken ct)
    {
        await Task.WhenAll(Loop("heartbeat", async () =>
        {
            await HeartbeatAsync(ct);
            await Task.Delay(TimeSpan.FromSeconds(settings.HeartbeatSeconds), ct);
        }), Loop("commands", () => CommandLoop.RunOnceAsync(server, _dispatcher, ct)));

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
                catch (Exception e) when (e is HttpRequestException or TaskCanceledException)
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

using System.Text.Json.Nodes;

namespace Lepide.Collector.Commands;

/// <summary>The collector's side of <c>/collector/v1</c> that command execution needs (core-collection.md §4.6). The HTTP client with the collector's certificate implements it.</summary>
public interface ICollectorServer
{
    /// <summary><c>GET /commands</c>: a long poll that returns at most 10 queued commands and marks them delivered.</summary>
    Task<IReadOnlyList<JsonObject>> PollCommandsAsync(int waitSeconds, CancellationToken ct);

    /// <summary><c>POST /commands/{id}/result</c>.</summary>
    Task PostResultAsync(Guid commandId, CommandOutcome outcome, CancellationToken ct);
}

/// <summary><c>GET /credentials/{reference}?commandId=…</c>: the secret a command refers to, read once and held in memory for the command only.</summary>
public interface ICredentialReader
{
    /// <summary>The secret, or null when the server refuses (the same answer for every refusal).</summary>
    Task<string?> ReadAsync(Guid commandId, Guid reference, CancellationToken ct);
}

/// <summary>One pass of the command loop (§9.3): poll, check and run each command, and post each outcome.</summary>
public static class CommandLoop
{
    public const int LongPollSeconds = 30;

    public static async Task RunOnceAsync(ICollectorServer server, CommandDispatcher dispatcher, CancellationToken ct)
    {
        foreach (var raw in await server.PollCommandsAsync(LongPollSeconds, ct))
        {
            var outcome = await dispatcher.HandleAsync(raw, ct);
            if (Guid.TryParse(raw["id"]?.GetValue<string>(), out var id))
            {
                await server.PostResultAsync(id, outcome, ct);
            }
        }
    }
}

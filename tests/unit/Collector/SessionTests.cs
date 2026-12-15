using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Lepide.Collector;
using Lepide.Collector.Buffer;
using Lepide.Collector.Commands;
using Lepide.Collector.Settings;
using Lepide.Collector.Transport;

namespace Lepide.Tests.Unit.Collector;

public sealed class SessionTests
{
    private static readonly Guid Source = Guid.NewGuid();

    private static (CollectorSession Session, FakeServer Server, List<CollectorIdentity> Identities) Make(IReadOnlyList<(StreamBuffer, BatchUploader)>? lanes = null,
        CollectorReport? report = null)
    {
        var server = new FakeServer();
        var http = new HttpClient(server) { BaseAddress = new Uri("https://server.example.test/collector/v1/") };
        var settings = new CollectorSettings { CollectorId = Guid.NewGuid(), TenantId = Guid.NewGuid(), ServerUrl = "https://server.example.test" };
        var identities = new List<CollectorIdentity>();
        var session = new CollectorSession(settings, http, new HttpCollectorServer(http, () => RSA.Create(2048)), identity =>
        {
            identities.Add(identity);
            return new CommandDispatcher(identity, new InMemoryCompletedCommands(), [], new EmptyActionAllowList(), TimeProvider.System);
        }, "1.0.0", lanes, report: report);
        return (session, server, identities);
    }

    [Fact]
    public async Task The_heartbeat_reports_the_collector_and_returns_the_commands_waiting()
    {
        var (session, server, _) = Make();
        server.HeartbeatReply = new JsonObject { ["commandsWaiting"] = 3 };

        var waiting = await session.HeartbeatAsync(CancellationToken.None);

        Assert.Equal(3, waiting);
        var sent = JsonNode.Parse(server.Bodies["/collector/v1/heartbeat"])!;
        Assert.Equal("1.0.0", sent["version"]!.GetValue<string>());
        Assert.Null(sent["configEtag"]);
        Assert.False(sent["tamperSuspected"]!.GetValue<bool>());
    }

    [Fact]
    public async Task The_heartbeat_reports_the_collector_s_capabilities_and_each_running_file_server_s_counts()
    {
        var counters = new Lepide.Collector.Readers.FileServerCounters();
        counters.Add(DateTimeOffset.UtcNow, 120, 30, 4);
        var report = new CollectorReport(["active_directory", "windows_file_server", "windows_file_server.local"]);
        report.Track(Source, counters);
        var (session, server, _) = Make(report: report);
        server.HeartbeatReply = new JsonObject { ["commandsWaiting"] = 0 };

        await session.HeartbeatAsync(CancellationToken.None);

        var sent = JsonNode.Parse(server.Bodies["/collector/v1/heartbeat"])!;
        Assert.Equal(["active_directory", "windows_file_server", "windows_file_server.local"], sent["capabilities"]!.AsArray().Select(c => c!.GetValue<string>()));
        var source = sent["sources"]![0]!;
        Assert.Equal(Source.ToString(), source["dataSourceId"]!.GetValue<string>());
        Assert.Equal("collecting", source["state"]!.GetValue<string>());
        Assert.Equal((120L, 30L, 4L), (source["read24h"]!.GetValue<long>(), source["droppedFixed24h"]!.GetValue<long>(), source["droppedByPolicy24h"]!.GetValue<long>()));

        report.Untrack(Source);
        await session.HeartbeatAsync(CancellationToken.None);
        Assert.Empty(JsonNode.Parse(server.Bodies["/collector/v1/heartbeat"])!["sources"]!.AsArray());
    }

    [Fact]
    public async Task A_new_configuration_etag_fetches_the_configuration_and_rebuilds_the_identity_from_it()
    {
        var (session, server, identities) = Make();
        server.HeartbeatReply = new JsonObject { ["configEtag"] = "\"e1\"", ["commandsWaiting"] = 0 };

        await session.HeartbeatAsync(CancellationToken.None);

        Assert.Equal("\"e1\"", session.ConfigEtag);
        Assert.Equal(1, session.ConfigLoads);
        Assert.Contains(Source, identities.Last().AssignedSources);

        await session.HeartbeatAsync(CancellationToken.None);
        Assert.Equal(1, session.ConfigLoads);
        Assert.Equal("\"e1\"", JsonNode.Parse(server.Bodies["/collector/v1/heartbeat"])!["configEtag"]!.GetValue<string>());
    }

    [Fact]
    public async Task The_configuration_gives_the_first_sequence_of_each_stream_and_the_heartbeat_reports_the_buffer()
    {
        var path = Path.Combine(Path.GetTempPath(), $"lepide-session-{Guid.NewGuid():N}.db");
        try
        {
            using var buffer = new StreamBuffer(path);
            var uploader = new BatchUploader(buffer, new NoTransport(), TimeProvider.System, "1.0.0");
            var (session, server, _) = Make([(buffer, uploader)]);
            buffer.AppendRows(Source, "events", ["{\"a\":1}"], "{}", DateTimeOffset.UtcNow);
            server.HeartbeatReply = new JsonObject { ["configEtag"] = "\"e1\"", ["commandsWaiting"] = 0 };

            await session.HeartbeatAsync(CancellationToken.None);

            Assert.Equal(41, buffer.NextSequence(Source, "events"));
            Assert.Equal(3, buffer.NextSequence(Source, "identities"));
            await session.HeartbeatAsync(CancellationToken.None);
            Assert.True(JsonNode.Parse(server.Bodies["/collector/v1/heartbeat"])!["bufferBytes"]!.GetValue<long>() > 0);
        }
        finally
        {
            TempDatabase.Delete(path);
        }
    }

    private sealed class NoTransport : IBatchTransport
    {
        public Task<BatchAnswer> SendBatchAsync(byte[] gzipNdjson, CancellationToken ct) => Task.FromResult(BatchAnswer.Retry);

        public Task PostCheckpointAsync(Guid source, string stream, long throughSequence, System.Text.Json.Nodes.JsonObject position, CancellationToken ct) => Task.CompletedTask;
    }

    private sealed class FakeServer : HttpMessageHandler
    {
        public JsonObject HeartbeatReply { get; set; } = new();

        public Dictionary<string, string> Bodies { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.AbsolutePath;
            Bodies[path] = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);
            var reply = path.EndsWith("/config", StringComparison.Ordinal)
                ? new JsonObject
                {
                    ["etag"] = "\"e1\"", ["commandKeys"] = new JsonArray(),
                    ["sources"] = new JsonArray(new JsonObject { ["dataSourceId"] = Source.ToString(), ["nextSequence"] = new JsonObject { ["events"] = 41, ["identities"] = 3 } }),
                }
                : HeartbeatReply;
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(reply.ToJsonString(), Encoding.UTF8, "application/json") };
        }
    }
}

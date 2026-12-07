using System.Text.Json.Nodes;
using Lepide.Collector.ActiveDirectory;
using Lepide.Collector.Commands;
using Lepide.Core.Collection.Commands;
using Lepide.Infrastructure.Licensing;
using Microsoft.Extensions.Time.Testing;
using CommandOutcome = Lepide.Collector.Commands.CommandOutcome;

namespace Lepide.Tests.Unit.Collector;

public sealed class CommandHandlerTests
{
    private static readonly Guid Tenant = Guid.CreateVersion7();
    private static readonly Guid CollectorId = Guid.CreateVersion7();

    private static CommandEnvelope Command(JsonObject payload, string kind = "connection_test") =>
        new(Guid.NewGuid(), kind, Tenant, null, CollectorId, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddMinutes(2), payload, "ck_1", "sig");

    [Fact]
    public async Task The_connection_test_reads_the_credential_once_runs_the_checks_and_returns_no_password()
    {
        var credentials = new FakeCredentials("S3cret-value");
        var handler = new ConnectionTestHandler(new AllGoodDirectory(), credentials, "COLLECTOR01");
        var reference = Guid.NewGuid();
        var command = Command(new JsonObject
        {
            ["sourceKind"] = "active_directory", ["domainName"] = "corp.example.com", ["account"] = "svc@corp.example.com", ["credentialRef"] = reference.ToString(),
        });

        var result = (JsonObject)(await handler.RunAsync(command, CancellationToken.None))!;

        Assert.True(result["passed"]!.GetValue<bool>());
        Assert.Equal([(command.Id, reference)], credentials.Reads);
        Assert.DoesNotContain("S3cret-value", result.ToJsonString());
    }

    [Fact]
    public async Task A_source_kind_the_collector_has_no_connector_for_fails_with_a_reason()
    {
        var handler = new ConnectionTestHandler(new AllGoodDirectory(), new FakeCredentials("x"), "COLLECTOR01");

        var failure = await Assert.ThrowsAsync<CommandFailedException>(() => handler.RunAsync(Command(new JsonObject { ["sourceKind"] = "windows_file_server" }), CancellationToken.None));

        Assert.Contains("windows_file_server", failure.Message);
    }

    [Fact]
    public async Task A_payload_with_no_credential_reference_fails_without_reading_anything()
    {
        var credentials = new FakeCredentials("x");
        var handler = new ConnectionTestHandler(new AllGoodDirectory(), credentials, "COLLECTOR01");

        await Assert.ThrowsAsync<CommandFailedException>(() => handler.RunAsync(
            Command(new JsonObject { ["sourceKind"] = "active_directory", ["domainName"] = "corp.example.com", ["account"] = "a@b.example" }), CancellationToken.None));

        Assert.Empty(credentials.Reads);
    }

    [Fact]
    public async Task A_credential_the_server_will_not_release_fails_the_test_with_a_reason()
    {
        var handler = new ConnectionTestHandler(new AllGoodDirectory(), new FakeCredentials(null), "COLLECTOR01");
        var payload = new JsonObject
        {
            ["sourceKind"] = "active_directory", ["domainName"] = "corp.example.com", ["account"] = "a@corp.example.com", ["credentialRef"] = Guid.NewGuid().ToString(),
        };

        var failure = await Assert.ThrowsAsync<CommandFailedException>(() => handler.RunAsync(Command(payload), CancellationToken.None));

        Assert.Contains("credential", failure.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Discover_controllers_returns_the_array_of_the_specification()
    {
        var handler = new DiscoverControllersHandler(new OneControllerSource());

        var result = (JsonArray)(await handler.RunAsync(Command(new JsonObject { ["domainName"] = "corp.example.com" }, "discover_controllers"), CancellationToken.None))!;

        Assert.Equal("dc01.corp.example.com", result[0]!["name"]!.GetValue<string>());
    }

    [Fact]
    public async Task The_loop_runs_each_delivered_command_and_posts_each_outcome()
    {
        var (privateKey, publicKey) = LicenceCodec.NewKeyPair();
        var identity = new CollectorIdentity(Tenant, CollectorId, new Dictionary<string, byte[]> { ["ck_1"] = publicKey }, new HashSet<Guid>());
        var dispatcher = new CommandDispatcher(identity, new InMemoryCompletedCommands(), [new EchoHandler()], new EmptyActionAllowList(), new FakeTimeProvider(DateTimeOffset.UtcNow));
        var good = Signed("echo", privateKey);
        var bad = Signed("echo", LicenceCodec.NewKeyPair().Private);
        var server = new FakeServer([good, bad]);

        await CommandLoop.RunOnceAsync(server, dispatcher, CancellationToken.None);

        Assert.Equal(["completed", "refused"], server.Posted.Select(p => p.Outcome.Status));
        Assert.Equal([good["id"]!.GetValue<string>(), bad["id"]!.GetValue<string>()], server.Posted.Select(p => p.Id.ToString()));
        Assert.Equal(30, server.LastWait);
    }

    [Fact]
    public async Task A_result_that_could_not_be_posted_is_sent_again_from_the_completed_list_without_running_twice()
    {
        var (privateKey, publicKey) = LicenceCodec.NewKeyPair();
        var identity = new CollectorIdentity(Tenant, CollectorId, new Dictionary<string, byte[]> { ["ck_1"] = publicKey }, new HashSet<Guid>());
        var echo = new EchoHandler();
        var dispatcher = new CommandDispatcher(identity, new InMemoryCompletedCommands(), [echo], new EmptyActionAllowList(), new FakeTimeProvider(DateTimeOffset.UtcNow));
        var command = Signed("echo", privateKey);
        var server = new FakeServer([command]) { FailFirstPost = true };

        await Assert.ThrowsAsync<HttpRequestException>(() => CommandLoop.RunOnceAsync(server, dispatcher, CancellationToken.None));
        server.Queue = [command];
        await CommandLoop.RunOnceAsync(server, dispatcher, CancellationToken.None);

        Assert.Equal(1, echo.Runs);
        Assert.Equal("completed", server.Posted.Single().Outcome.Status);
    }

    [Fact]
    public void The_sqlite_list_keeps_a_result_until_its_time_and_across_a_new_connection()
    {
        var path = Path.Combine(Path.GetTempPath(), $"completed-{Guid.NewGuid():N}.db");
        try
        {
            var id = Guid.NewGuid();
            var now = DateTimeOffset.UtcNow;
            using (var first = new SqliteCompletedCommands($"Data Source={path};Pooling=False"))
            {
                first.Save(id, new CommandOutcome("completed", new JsonObject { ["ok"] = true }), now.AddHours(24));
            }

            using var second = new SqliteCompletedCommands($"Data Source={path};Pooling=False");
            var found = second.Find(id, now.AddHours(1));
            Assert.Equal("completed", found!.Status);
            Assert.True(found.Result!["ok"]!.GetValue<bool>());
            Assert.Null(second.Find(id, now.AddHours(25)));
            Assert.Null(second.Find(Guid.NewGuid(), now));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Results_are_kept_seven_days_for_an_action_step_and_a_day_for_every_other_kind()
    {
        Assert.Equal(TimeSpan.FromDays(7), CommandDispatcher.Retention("action_step"));
        Assert.Equal(TimeSpan.FromHours(24), CommandDispatcher.Retention("connection_test"));
        Assert.Equal(TimeSpan.FromHours(24), CommandDispatcher.Retention("scan_now"));
    }

    private static JsonObject Signed(string kind, byte[] key)
    {
        var envelope = new JsonObject
        {
            ["id"] = Guid.NewGuid().ToString(), ["kind"] = kind, ["tenantId"] = Tenant.ToString(), ["dataSourceId"] = null, ["collectorId"] = CollectorId.ToString(),
            ["issuedAt"] = CommandSigner.FormatTime(DateTimeOffset.UtcNow), ["notAfter"] = CommandSigner.FormatTime(DateTimeOffset.UtcNow.AddMinutes(2)),
            ["payload"] = new JsonObject(), ["keyId"] = "ck_1",
        };
        envelope["signature"] = CommandSigner.Sign(envelope, key);
        return envelope;
    }

    private sealed class EchoHandler : ICommandHandler
    {
        public int Runs { get; private set; }

        public string Kind => "echo";

        public Task<JsonNode?> RunAsync(CommandEnvelope command, CancellationToken ct)
        {
            Runs++;
            return Task.FromResult<JsonNode?>(new JsonObject { ["echo"] = true });
        }
    }

    private sealed class FakeServer(IReadOnlyList<JsonObject> queue) : ICollectorServer
    {
        public IReadOnlyList<JsonObject> Queue { get; set; } = queue;

        public List<(Guid Id, CommandOutcome Outcome)> Posted { get; } = [];

        public bool FailFirstPost { get; set; }

        public int LastWait { get; private set; }

        public Task<IReadOnlyList<JsonObject>> PollCommandsAsync(int waitSeconds, CancellationToken ct)
        {
            LastWait = waitSeconds;
            return Task.FromResult(Queue);
        }

        public Task PostResultAsync(Guid commandId, CommandOutcome outcome, CancellationToken ct)
        {
            if (FailFirstPost)
            {
                FailFirstPost = false;
                throw new HttpRequestException("connection lost");
            }

            Posted.Add((commandId, outcome));
            return Task.CompletedTask;
        }
    }

    private sealed class FakeCredentials(string? secret) : ICredentialReader
    {
        public List<(Guid CommandId, Guid Reference)> Reads { get; } = [];

        public Task<string?> ReadAsync(Guid commandId, Guid reference, CancellationToken ct)
        {
            Reads.Add((commandId, reference));
            return Task.FromResult(secret);
        }
    }

    private sealed class OneControllerSource : IDiscoverySource
    {
        public Task<IReadOnlyList<string>> SrvHostsAsync(string domain, CancellationToken ct) => Task.FromResult<IReadOnlyList<string>>(["dc01.corp.example.com"]);

        public Task<IReadOnlyList<DomainControllerAccount>> ControllerAccountsAsync(string domain, CancellationToken ct) => Task.FromResult<IReadOnlyList<DomainControllerAccount>>([]);

        public Task<string?> SiteOfAsync(string host, CancellationToken ct) => Task.FromResult<string?>("Head");

        public Task<string?> PdcEmulatorAsync(string domain, CancellationToken ct) => Task.FromResult<string?>("dc01.corp.example.com");

        public Task<string?> AddressOfAsync(string host, CancellationToken ct) => Task.FromResult<string?>("192.0.2.11");

        public Task<string?> CollectorSiteAsync(CancellationToken ct) => Task.FromResult<string?>("Head");

        public Task<IReadOnlyList<string>> UpnSuffixesAsync(string domain, CancellationToken ct) => Task.FromResult<IReadOnlyList<string>>([]);
    }

    private sealed class AllGoodDirectory : IDirectoryEnvironment
    {
        public Task<IReadOnlyList<string>> FindControllersAsync(string domainName, CancellationToken ct) => Task.FromResult<IReadOnlyList<string>>(["dc01.corp.example.com"]);

        public Task<string?> ReadDnsNameAsync(string address, CancellationToken ct) => Task.FromResult<string?>("corp.example.com");

        public Task<bool> CanConnectAsync(string controller, int port, CancellationToken ct) => Task.FromResult(true);

        public Task<int?> BindAsync(string controller, string account, string password, CancellationToken ct) => Task.FromResult<int?>(null);

        public Task<(string Sam, string Dns)?> ReadAccountAsync(string controller, string account, CancellationToken ct) => Task.FromResult<(string, string)?>(null);

        public Task<bool> CanDirSyncAsync(string controller, CancellationToken ct) => Task.FromResult(true);

        public Task<SecurityLogAccess> OpenSecurityLogAsync(string controller, CancellationToken ct) => Task.FromResult(SecurityLogAccess.Readable);

        public Task<DomainInfo> ReadDomainAsync(string controller, CancellationToken ct) => Task.FromResult(new DomainInfo("corp.example.com", "CORP", "S-1-5-21-1-2-3", "corp.example.com"));

        public Task<bool> HasRecentChangeRecordAsync(string controller, CancellationToken ct) => Task.FromResult(true);
    }
}

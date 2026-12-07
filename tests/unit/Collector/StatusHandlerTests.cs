using System.Text.Json.Nodes;
using Lepide.Collector.ActiveDirectory;
using Lepide.Collector.Commands;

namespace Lepide.Tests.Unit.Collector;

public sealed class StatusHandlerTests
{
    private static readonly Guid Source = Guid.CreateVersion7();
    private static readonly Guid Reference = Guid.CreateVersion7();

    private static CommandEnvelope Command(string kind, JsonObject payload, Guid? source = null) =>
        new(Guid.CreateVersion7(), kind, Guid.CreateVersion7(), source, Guid.CreateVersion7(), DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddMinutes(2), payload, "k1", "sig");

    private static JsonObject Connection() => new() { ["domainName"] = "corp.example.com", ["account"] = "svc@corp.example.com", ["credentialRef"] = Reference.ToString() };

    private sealed class Credentials(string? value = "pa55") : ICredentialReader
    {
        public Task<string?> ReadAsync(Guid commandId, Guid reference, CancellationToken ct) => Task.FromResult(value);
    }

    private sealed class Directory : IDirectoryEnvironment
    {
        public string[] Controllers { get; init; } = ["dc1.corp.example.com", "dc2.corp.example.com"];

        public HashSet<string> BindFails { get; } = [];

        public HashSet<string> WithRecentRecord { get; } = [];

        public List<string> Bound { get; } = [];

        public Task<IReadOnlyList<string>> FindControllersAsync(string domainName, CancellationToken ct) => Task.FromResult<IReadOnlyList<string>>(Controllers);

        public Task<int?> BindAsync(string controller, string account, string password, CancellationToken ct)
        {
            Bound.Add(controller);
            return Task.FromResult<int?>(BindFails.Contains(controller) ? 775 : null);
        }

        public Task<bool> HasRecentChangeRecordAsync(string controller, CancellationToken ct) => Task.FromResult(WithRecentRecord.Contains(controller));

        public Task<string?> ReadDnsNameAsync(string address, CancellationToken ct) => throw new NotSupportedException();

        public Task<bool> CanConnectAsync(string controller, int port, CancellationToken ct) => throw new NotSupportedException();

        public Task<(string Sam, string Dns)?> ReadAccountAsync(string controller, string account, CancellationToken ct) => throw new NotSupportedException();

        public Task<bool> CanDirSyncAsync(string controller, CancellationToken ct) => throw new NotSupportedException();

        public Task<SecurityLogAccess> OpenSecurityLogAsync(string controller, CancellationToken ct) => throw new NotSupportedException();

        public Task<DomainInfo> ReadDomainAsync(string controller, CancellationToken ct) => throw new NotSupportedException();
    }

    private sealed class Machine(string? name) : IMachineDomain
    {
        public string? Name() => name;
    }

    [Theory]
    [InlineData("corp.example.com")]
    [InlineData(null)]
    public async Task Detect_domain_answers_with_the_domain_of_the_computer_or_null(string? name)
    {
        var result = (JsonObject)(await new DetectDomainHandler(new Machine(name)).RunAsync(Command("detect_domain", new JsonObject()), default))!;

        Assert.Equal(name, result["domainName"]?.GetValue<string>());
    }

    [Fact]
    public async Task Native_auditing_is_enabled_when_any_controller_has_a_recent_change_record_and_the_search_stops_there()
    {
        var directory = new Directory();
        directory.WithRecentRecord.Add("dc2.corp.example.com");

        var result = (JsonObject)(await new CheckNativeAuditingHandler(directory, new Credentials()).RunAsync(Command("check_native_auditing", Connection()), default))!;

        Assert.Equal("enabled", result["status"]!.GetValue<string>());
        Assert.Contains("dc2.corp.example.com", result["detail"]!.GetValue<string>());
    }

    [Fact]
    public async Task Native_auditing_is_unknown_never_not_enabled_when_no_controller_shows_a_record_and_a_controller_that_refuses_the_bind_is_skipped()
    {
        var directory = new Directory();
        directory.BindFails.Add("dc1.corp.example.com");
        directory.WithRecentRecord.Add("dc1.corp.example.com");

        var result = (JsonObject)(await new CheckNativeAuditingHandler(directory, new Credentials()).RunAsync(Command("check_native_auditing", Connection()), default))!;

        Assert.Equal("unknown", result["status"]!.GetValue<string>());
        Assert.Contains("manual steps", result["detail"]!.GetValue<string>());
    }

    [Fact]
    public async Task A_check_without_a_credential_or_a_controller_fails_with_a_reason()
    {
        await Assert.ThrowsAsync<CommandFailedException>(() => new CheckNativeAuditingHandler(new Directory(), new Credentials(null)).RunAsync(Command("check_native_auditing", Connection()), default));
        await Assert.ThrowsAsync<CommandFailedException>(() => new CheckNativeAuditingHandler(new Directory { Controllers = [] }, new Credentials()).RunAsync(Command("check_native_auditing", Connection()), default));
        await Assert.ThrowsAsync<CommandFailedException>(() => new CheckNativeAuditingHandler(new Directory(), new Credentials()).RunAsync(Command("check_native_auditing", new JsonObject()), default));
    }

    [Fact]
    public async Task Scan_now_queues_one_request_per_kind_for_the_source_and_refuses_permissions()
    {
        var queue = new ScanRequestQueue();
        var (a, b) = (Guid.CreateVersion7(), Guid.CreateVersion7());
        var result = (JsonObject)(await new ScanNowHandler(queue).RunAsync(Command("scan_now", new JsonObject { ["scanRuns"] = new JsonObject { ["identities"] = a.ToString(), ["structure"] = b.ToString() } }, Source), default))!;

        Assert.Equal(2, result["accepted"]!.GetValue<int>());
        Assert.True(queue.TryTake(Source, out var first));
        Assert.Equal(("identities", a), (first!.Kind, first.ScanRunId));
        Assert.True(queue.TryTake(Source, out var second));
        Assert.Equal(b, second!.ScanRunId);
        Assert.False(queue.TryTake(Source, out _));
        Assert.False(queue.TryTake(Guid.CreateVersion7(), out _));

        await Assert.ThrowsAsync<CommandFailedException>(() => new ScanNowHandler(queue).RunAsync(
            Command("scan_now", new JsonObject { ["scanRuns"] = new JsonObject { ["permissions"] = a.ToString() } }, Source), default));
        Assert.False(queue.TryTake(Source, out _));
        await Assert.ThrowsAsync<CommandFailedException>(() => new ScanNowHandler(queue).RunAsync(Command("scan_now", new JsonObject { ["scanRuns"] = new JsonObject { ["identities"] = a.ToString() } }), default));
    }

    [Fact]
    public async Task Rescan_discovers_from_the_first_controller_that_accepts_the_account()
    {
        var directory = new Directory();
        directory.BindFails.Add("dc1.corp.example.com");
        string? used = null;
        var handler = new RescanControllersHandler(directory, new Credentials(), (controller, _) =>
        {
            used = controller;
            return new EmptyDiscovery();
        });

        var result = await handler.RunAsync(Command("discover_controllers", Connection(), Source), default);

        Assert.Equal("dc2.corp.example.com", used);
        Assert.IsType<JsonArray>(result);
        directory.BindFails.Add("dc2.corp.example.com");
        await Assert.ThrowsAsync<CommandFailedException>(() => handler.RunAsync(Command("discover_controllers", Connection(), Source), default));
    }

    private sealed class EmptyDiscovery : IDiscoverySource
    {
        public Task<IReadOnlyList<string>> SrvHostsAsync(string domain, CancellationToken ct) => Task.FromResult<IReadOnlyList<string>>([]);

        public Task<IReadOnlyList<DomainControllerAccount>> ControllerAccountsAsync(string domain, CancellationToken ct) => Task.FromResult<IReadOnlyList<DomainControllerAccount>>([]);

        public Task<string?> SiteOfAsync(string host, CancellationToken ct) => Task.FromResult<string?>(null);

        public Task<string?> PdcEmulatorAsync(string domain, CancellationToken ct) => Task.FromResult<string?>(null);

        public Task<string?> AddressOfAsync(string host, CancellationToken ct) => Task.FromResult<string?>(null);

        public Task<string?> CollectorSiteAsync(CancellationToken ct) => Task.FromResult<string?>(null);

        public Task<IReadOnlyList<string>> UpnSuffixesAsync(string domain, CancellationToken ct) => Task.FromResult<IReadOnlyList<string>>([]);
    }
}

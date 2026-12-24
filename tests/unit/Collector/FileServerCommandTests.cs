using System.Text.Json.Nodes;
using Lepide.Collector.Commands;
using Lepide.Collector.FileServer;
using Lepide.Core.Collection.Commands;

namespace Lepide.Tests.Unit.Collector;

/// <summary>core-collection.md §9.3, §9.9.6: the collector's commands for a Windows file server.</summary>
public sealed class FileServerCommandTests
{
    private static CommandEnvelope Command(JsonObject payload, string kind = "connection_test") =>
        new(Guid.NewGuid(), kind, Guid.CreateVersion7(), null, Guid.CreateVersion7(), DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddMinutes(2), payload, "ck_1", "sig");

    private sealed class Server : IFileServerEnvironment
    {
        public List<(string Account, string Password)> Logons { get; } = [];

        public Task<bool> ResolveAsync(string host, CancellationToken ct) => Task.FromResult(true);

        public Task<bool> CanConnectAsync(string host, int port, CancellationToken ct) => Task.FromResult(true);

        public Task<IpcLogon> ConnectIpcAsync(string host, string account, string password, CancellationToken ct)
        {
            Logons.Add((account, password));
            return Task.FromResult(IpcLogon.Accepted);
        }

        public Task<ServerFacts?> ReadServerAsync(string host, CancellationToken ct) =>
            Task.FromResult<ServerFacts?>(new ServerFacts("Windows Server 2022 Standard", 20348, true, "corp.example.com", true, false));

        public Task<bool> CanReadSecurityLogAsync(string host, CancellationToken ct) => Task.FromResult(true);

        public Task<IReadOnlyList<ShareInfo>?> ListSharesAsync(string host, CancellationToken ct) => Task.FromResult<IReadOnlyList<ShareInfo>?>(
        [
            new ShareInfo("Finance", @"D:\Shares\Finance", "Finance team", 0), new ShareInfo("ADMIN$", @"C:\Windows", "Remote Admin", 0x80000000),
            new ShareInfo("D$", @"D:\", "Default share", 0x80000000), new ShareInfo("Printer", "", null, 1),
        ]);

        public Task<bool> CanOpenShareAsync(string host, ShareInfo share, CancellationToken ct) => Task.FromResult(true);

        public Task<NativeAuditingFacts> ReadNativeAuditingAsync(string host, string mode, IReadOnlyList<ShareInfo> shares, CancellationToken ct) =>
            Task.FromResult(new NativeAuditingFacts(true, true, true, [], true));
    }

    [Fact]
    public async Task A_local_file_server_test_reads_no_credential_and_runs_the_checks_on_the_collector_s_own_machine()
    {
        var credentials = new CommandHandlerTests.FakeCredentials("never");
        var handler = new ConnectionTestHandler(new CommandHandlerTests.AllGoodDirectory(), credentials, "FS01", () => new Server());

        var result = (JsonObject)(await handler.RunAsync(Command(new JsonObject { ["sourceKind"] = "windows_file_server", ["host"] = "fs01.corp.example.com", ["mode"] = "local" }),
            CancellationToken.None))!;

        Assert.True(result["passed"]!.GetValue<bool>());
        Assert.Empty(credentials.Reads);
        Assert.Equal("Windows Server 2022 Standard", result["server"]!["osVersion"]!.GetValue<string>());
        Assert.Equal("enabled", result["nativeAuditing"]!.GetValue<string>());
    }

    [Fact]
    public async Task A_remote_file_server_test_reads_the_credential_once_logs_on_with_it_and_returns_no_password()
    {
        var credentials = new CommandHandlerTests.FakeCredentials("S3cret-value");
        var server = new Server();
        var handler = new ConnectionTestHandler(new CommandHandlerTests.AllGoodDirectory(), credentials, "COLLECTOR01", () => server);
        var reference = Guid.NewGuid();
        var command = Command(new JsonObject
        {
            ["sourceKind"] = "windows_file_server", ["host"] = "fs01.corp.example.com", ["mode"] = "remote", ["account"] = "svc@corp.example.com", ["credentialRef"] = reference.ToString(),
        });

        var result = (JsonObject)(await handler.RunAsync(command, CancellationToken.None))!;

        Assert.True(result["passed"]!.GetValue<bool>());
        Assert.Equal([(command.Id, reference)], credentials.Reads);
        Assert.Equal([("svc@corp.example.com", "S3cret-value")], server.Logons);
        Assert.DoesNotContain("S3cret-value", result.ToJsonString());
    }

    [Fact]
    public async Task A_remote_test_with_no_credential_reference_fails_without_reading_anything()
    {
        var credentials = new CommandHandlerTests.FakeCredentials("x");
        var handler = new ConnectionTestHandler(new CommandHandlerTests.AllGoodDirectory(), credentials, "COLLECTOR01", () => new Server());

        await Assert.ThrowsAsync<CommandFailedException>(() => handler.RunAsync(
            Command(new JsonObject { ["sourceKind"] = "windows_file_server", ["host"] = "fs01.corp.example.com", ["mode"] = "remote", ["account"] = "svc@corp.example.com" }),
            CancellationToken.None));

        Assert.Empty(credentials.Reads);
    }

    [Fact]
    public async Task A_file_server_test_with_no_host_fails_with_a_reason()
    {
        var handler = new ConnectionTestHandler(new CommandHandlerTests.AllGoodDirectory(), new CommandHandlerTests.FakeCredentials("x"), "FS01", () => new Server());

        var failure = await Assert.ThrowsAsync<CommandFailedException>(() => handler.RunAsync(
            Command(new JsonObject { ["sourceKind"] = "windows_file_server", ["mode"] = "local" }), CancellationToken.None));

        Assert.Contains("host", failure.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task List_shares_returns_the_audited_shares_of_the_host_as_the_specification_shapes_them()
    {
        var handler = new ListSharesHandler(new Server());

        var result = (JsonArray)(await handler.RunAsync(Command(new JsonObject { ["dataSourceId"] = Guid.NewGuid().ToString(), ["host"] = "fs01.corp.example.com" }, "list_shares"),
            CancellationToken.None))!;

        var share = Assert.Single(result)!;
        Assert.Equal("Finance", share["name"]!.GetValue<string>());
        Assert.Equal(@"D:\Shares\Finance", share["localPath"]!.GetValue<string>());
        Assert.Equal("Finance team", share["remark"]!.GetValue<string>());
    }

    [Fact]
    public async Task List_shares_fails_with_a_reason_when_the_host_refuses_the_listing()
    {
        var handler = new ListSharesHandler(new DeniedServer());

        var failure = await Assert.ThrowsAsync<CommandFailedException>(() => handler.RunAsync(
            Command(new JsonObject { ["dataSourceId"] = Guid.NewGuid().ToString(), ["host"] = "fs01.corp.example.com" }, "list_shares"), CancellationToken.None));

        Assert.Contains("fs01.corp.example.com", failure.Message);
    }

    private sealed class DeniedServer : IFileServerEnvironment
    {
        private readonly Server _inner = new();

        public Task<bool> ResolveAsync(string host, CancellationToken ct) => _inner.ResolveAsync(host, ct);

        public Task<bool> CanConnectAsync(string host, int port, CancellationToken ct) => _inner.CanConnectAsync(host, port, ct);

        public Task<IpcLogon> ConnectIpcAsync(string host, string account, string password, CancellationToken ct) => _inner.ConnectIpcAsync(host, account, password, ct);

        public Task<ServerFacts?> ReadServerAsync(string host, CancellationToken ct) => _inner.ReadServerAsync(host, ct);

        public Task<bool> CanReadSecurityLogAsync(string host, CancellationToken ct) => _inner.CanReadSecurityLogAsync(host, ct);

        public Task<IReadOnlyList<ShareInfo>?> ListSharesAsync(string host, CancellationToken ct) => Task.FromResult<IReadOnlyList<ShareInfo>?>(null);

        public Task<bool> CanOpenShareAsync(string host, ShareInfo share, CancellationToken ct) => _inner.CanOpenShareAsync(host, share, ct);

        public Task<NativeAuditingFacts> ReadNativeAuditingAsync(string host, string mode, IReadOnlyList<ShareInfo> shares, CancellationToken ct) =>
            _inner.ReadNativeAuditingAsync(host, mode, shares, ct);
    }

    [Fact]
    public async Task Check_native_auditing_of_a_file_server_reads_its_audit_policy_and_only_a_remote_one_needs_the_credential()
    {
        var credentials = new CommandHandlerTests.FakeCredentials("Lab-Only-Secret-3");
        var server = new Server();
        var handler = new CheckNativeAuditingHandler(new CommandHandlerTests.AllGoodDirectory(), credentials, () => server);

        var local = (JsonObject)(await handler.RunAsync(Command(new JsonObject { ["sourceKind"] = "windows_file_server", ["host"] = "fs01.corp.example.com", ["mode"] = "local" },
            "check_native_auditing"), CancellationToken.None))!;
        Assert.Equal("enabled", local["status"]!.GetValue<string>());
        Assert.Empty(local["nativeAuditingDetail"]!["sharesWithoutAuditing"]!.AsArray());
        Assert.Empty(credentials.Reads);

        await handler.RunAsync(Command(new JsonObject
        {
            ["sourceKind"] = "windows_file_server", ["host"] = "fs01.corp.example.com", ["mode"] = "remote", ["account"] = "svc@corp.example.com", ["credentialRef"] = Guid.NewGuid().ToString(),
        }, "check_native_auditing"), CancellationToken.None);
        Assert.Equal(("svc@corp.example.com", "Lab-Only-Secret-3"), Assert.Single(server.Logons));
    }

    [Fact]
    public async Task Scan_now_accepts_structure_and_permissions_for_a_file_server_and_refuses_identities()
    {
        var queue = new ScanRequestQueue();
        var source = Guid.CreateVersion7();
        CommandEnvelope Scan(params string[] kinds) => Command(new JsonObject
        {
            ["sourceKind"] = "windows_file_server",
            ["scanRuns"] = new JsonObject(kinds.Select(k => KeyValuePair.Create(k, (JsonNode?)Guid.CreateVersion7().ToString()))),
        }, "scan_now") with { DataSourceId = source };

        var result = (JsonObject)(await new ScanNowHandler(queue).RunAsync(Scan("structure", "permissions"), CancellationToken.None))!;

        Assert.Equal(2, result["accepted"]!.GetValue<int>());
        Assert.True(queue.TryTake(source, out var first));
        Assert.Equal("structure", first!.Kind);
        Assert.True(queue.TryTake(source, out var second));
        Assert.Equal("permissions", second!.Kind);
        await Assert.ThrowsAsync<CommandFailedException>(() => new ScanNowHandler(queue).RunAsync(Scan("identities"), CancellationToken.None));
    }
}

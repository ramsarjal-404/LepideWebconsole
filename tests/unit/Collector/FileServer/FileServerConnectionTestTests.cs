using System.Text.Json.Nodes;
using Lepide.Collector.FileServer;

namespace Lepide.Tests.Unit.Collector.FileServer;

/// <summary>core-collection.md §9.9.6 and §9.9.7: the seven checks, their messages and fields, and the native-auditing decision.</summary>
public sealed class FileServerConnectionTestTests
{
    private const string Host = "fs01.lab.lepide.test";

    private sealed class Environment : IFileServerEnvironment
    {
        public bool Resolves { get; set; } = true;
        public HashSet<int> OpenPorts { get; } = [445, 135];
        public IpcLogon Logon { get; set; } = IpcLogon.Accepted;
        public ServerFacts Server { get; set; } = new("Windows Server 2022 Standard", 20348, true, "lab.lepide.test", true, false);
        public bool SecurityLog { get; set; } = true;
        public List<ShareInfo>? Shares { get; set; } = [new("Finance", @"D:\Shares\Finance", null, 0), new("Projects", @"E:\Projects", null, 0)];
        public HashSet<string> Unopenable { get; } = [];
        public NativeAuditingFacts Auditing { get; set; } = new(true, true, true, [], false);

        public Task<bool> ResolveAsync(string host, CancellationToken ct) => Task.FromResult(Resolves);
        public Task<bool> CanConnectAsync(string host, int port, CancellationToken ct) => Task.FromResult(OpenPorts.Contains(port));
        public Task<IpcLogon> ConnectIpcAsync(string host, string account, string password, CancellationToken ct) => Task.FromResult(Logon);
        public Task<ServerFacts?> ReadServerAsync(string host, CancellationToken ct) => Task.FromResult<ServerFacts?>(Server);
        public Task<bool> CanReadSecurityLogAsync(string host, CancellationToken ct) => Task.FromResult(SecurityLog);
        public Task<IReadOnlyList<ShareInfo>?> ListSharesAsync(string host, CancellationToken ct) => Task.FromResult<IReadOnlyList<ShareInfo>?>(Shares);
        public Task<bool> CanOpenShareAsync(string host, ShareInfo share, CancellationToken ct) => Task.FromResult(!Unopenable.Contains(share.Name));
        public Task<NativeAuditingFacts> ReadNativeAuditingAsync(string host, string mode, IReadOnlyList<ShareInfo> shares, CancellationToken ct) => Task.FromResult(Auditing);
    }

    private static FileServerTestRequest Remote(string account = "svc-lepide@lab.lepide.test") => new(Host, "remote", account, "Lab-Only-Password-1", "COLL01");

    private static FileServerTestRequest Local() => new(Host, "local", null, null, "FS01");

    private static JsonObject Check(JsonObject result, string key) => result["checks"]!.AsArray().OfType<JsonObject>().Single(c => c["key"]!.GetValue<string>() == key);

    private static string Status(JsonObject result, string key) => Check(result, key)["status"]!.GetValue<string>();

    [Fact]
    public async Task A_remote_server_that_passes_every_check_returns_its_facts()
    {
        var result = await FileServerConnectionTest.RunAsync(new Environment(), Remote(), default);

        Assert.True(result["passed"]!.GetValue<bool>());
        Assert.Equal(["name_resolution", "reachability", "credentials", "rights", "operating_system", "native_auditing", "failover_cluster"],
            result["checks"]!.AsArray().Select(c => c!["key"]!.GetValue<string>()));
        Assert.Equal("Windows Server 2022 Standard", result["server"]!["osVersion"]!.GetValue<string>());
        Assert.Equal("lab.lepide.test", result["server"]!["domainOrWorkgroup"]!.GetValue<string>());
        Assert.Equal("unknown", result["nativeAuditing"]!.GetValue<string>());
        Assert.Equal("warning", Status(result, "native_auditing"));
        Assert.Contains("has not yet seen a file-access record", Check(result, "native_auditing")["message"]!.GetValue<string>());
    }

    [Fact]
    public async Task The_first_failure_stops_the_blocking_checks_and_names_its_field()
    {
        var result = await FileServerConnectionTest.RunAsync(new Environment { Resolves = false }, Remote(), default);

        Assert.False(result["passed"]!.GetValue<bool>());
        Assert.Equal($"The collector could not find {Host}. Check the name and the collector's DNS settings.", Check(result, "name_resolution")["message"]!.GetValue<string>());
        Assert.Equal("host", Check(result, "name_resolution")["field"]!.GetValue<string>());
        Assert.Equal("skipped", Status(result, "reachability"));
        Assert.Equal("skipped", Status(result, "failover_cluster"));
    }

    [Fact]
    public async Task Reachability_names_the_ports_and_the_collector_machine()
    {
        var environment = new Environment();
        environment.OpenPorts.Remove(135);

        var check = Check(await FileServerConnectionTest.RunAsync(environment, Remote(), default), "reachability");

        Assert.Equal("failed", check["status"]!.GetValue<string>());
        Assert.Contains("from COLL01", check["message"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("svc-lepide@lab.lepide.test", "password", "rejected this account or password")]
    [InlineData(@"FS01\backup", "account", "Use a domain account. A file server in a workgroup needs its own collector.")]
    [InlineData(@".\backup", "account", "Use a domain account. A file server in a workgroup needs its own collector.")]
    public async Task Credentials_refuse_a_wrong_password_and_a_local_account(string account, string field, string message)
    {
        var environment = new Environment { Logon = account.Contains('@') ? IpcLogon.Rejected : IpcLogon.Accepted };

        var check = Check(await FileServerConnectionTest.RunAsync(environment, Remote(account), default), "credentials");

        Assert.Equal("failed", check["status"]!.GetValue<string>());
        Assert.Equal(field, check["field"]!.GetValue<string>());
        Assert.Contains(message, check["message"]!.GetValue<string>());
    }

    [Fact]
    public async Task A_workgroup_server_is_refused_in_remote_mode()
    {
        var environment = new Environment { Server = new("Windows Server 2019 Standard", 17763, true, "WORKGROUP", false, false) };

        var check = Check(await FileServerConnectionTest.RunAsync(environment, Remote(), default), "credentials");

        Assert.Equal("Use a domain account. A file server in a workgroup needs its own collector.", check["message"]!.GetValue<string>());
    }

    [Fact]
    public async Task Rights_name_the_shares_the_account_cannot_open()
    {
        var environment = new Environment();
        environment.Unopenable.Add("Projects");

        var check = Check(await FileServerConnectionTest.RunAsync(environment, Remote(), default), "rights");

        Assert.Equal("The account cannot read these shares: Projects. Enable administrative shares or give it Read on each.", check["message"]!.GetValue<string>());
        var notAdmin = await FileServerConnectionTest.RunAsync(new Environment { SecurityLog = false }, Remote(), default);
        Assert.Equal($"The account must be a member of the Administrators group on {Host}.", Check(notAdmin, "rights")["message"]!.GetValue<string>());
        Assert.Equal("account", Check(notAdmin, "rights")["field"]!.GetValue<string>());
    }

    [Fact]
    public async Task An_old_windows_version_is_refused_and_a_cluster_node_only_warns()
    {
        var old = await FileServerConnectionTest.RunAsync(new Environment { Server = new("Windows Server 2012 R2 Standard", 9600, true, "lab.lepide.test", true, false) }, Remote(), default);
        Assert.Equal($"{Host} runs Windows Server 2012 R2 Standard. Windows Server 2016 or later is needed.", Check(old, "operating_system")["message"]!.GetValue<string>());

        var cluster = await FileServerConnectionTest.RunAsync(new Environment { Server = new("Windows Server 2022 Standard", 20348, true, "lab.lepide.test", true, true) }, Remote(), default);
        Assert.True(cluster["passed"]!.GetValue<bool>());
        Assert.Equal("warning", Status(cluster, "failover_cluster"));
    }

    [Fact]
    public async Task Local_mode_needs_no_account_and_must_run_on_the_server()
    {
        var result = await FileServerConnectionTest.RunAsync(new Environment(), Local(), default);
        Assert.True(result["passed"]!.GetValue<bool>());
        Assert.Equal("passed", Status(result, "credentials"));
        Assert.Equal("enabled", result["nativeAuditing"]!.GetValue<string>());

        var elsewhere = await FileServerConnectionTest.RunAsync(new Environment(), Local() with { CollectorMachine = "COLL01" }, default);
        Assert.Equal("failed", Status(elsewhere, "reachability"));

        var unreadable = await FileServerConnectionTest.RunAsync(new Environment { SecurityLog = false }, Local(), default);
        Assert.Equal($"The collector service cannot read the Security log on {Host}. Run the collector installer again with the command shown by Install agent.",
            Check(unreadable, "rights")["message"]!.GetValue<string>());
    }

    [Fact]
    public void Section_9_9_7_decides_the_native_auditing_status()
    {
        Assert.Equal("enabled", NativeAuditing.Decide("local", new(true, true, true, [], false), 2).Status);
        Assert.Equal("not_enabled", NativeAuditing.Decide("local", new(true, false, true, [], false), 2).Status);
        Assert.Equal("not_enabled", NativeAuditing.Decide("local", new(true, true, true, ["Finance", "Projects"], false), 2).Status);
        var partial = NativeAuditing.Decide("local", new(true, true, true, ["Projects"], false), 2);
        Assert.Equal("enabled", partial.Status);
        Assert.Equal(["Projects"], partial.Detail["sharesWithoutAuditing"]!.AsArray().Select(s => s!.GetValue<string>()));
        Assert.Equal("enabled", NativeAuditing.Decide("remote", new(null, null, null, [], true), 2).Status);
        Assert.Equal("unknown", NativeAuditing.Decide("remote", new(null, null, null, [], false), 2).Status);
    }
}

using System.Text.Json.Nodes;
using Lepide.Collector.ActiveDirectory;

namespace Lepide.Tests.Unit.Collector;

/// <summary>TC-COLL-11 for Active Directory: the connection-test evaluator of core-collection.md §9.8.6 against a fake directory.</summary>
public sealed class ConnectionTestEvaluatorTests
{
    private readonly FakeDirectory _directory = new();

    private Task<JsonObject> RunAsync(string account = "svc-lepide@corp.example.com", string? address = null) =>
        ConnectionTestEvaluator.RunAsync(_directory, new ConnectionTestRequest("corp.example.com", account, "p@ss-never-returned", address, "COLLECTOR01"), CancellationToken.None);

    private static JsonObject Check(JsonObject result, string key) => result["checks"]!.AsArray().Select(c => c!.AsObject()).Single(c => c["key"]!.GetValue<string>() == key);

    private static string Status(JsonObject result, string key) => Check(result, key)["status"]!.GetValue<string>();

    [Fact]
    public async Task Every_check_passing_gives_a_passed_result_with_the_domain_and_native_auditing()
    {
        var result = await RunAsync();

        Assert.True(result["passed"]!.GetValue<bool>());
        Assert.Equal(["name_resolution", "reachability", "credentials", "directory_rights", "event_log_rights", "native_auditing"],
            result["checks"]!.AsArray().Select(c => c!["key"]!.GetValue<string>()));
        Assert.All(result["checks"]!.AsArray(), c => Assert.Equal("passed", c!["status"]!.GetValue<string>()));
        Assert.Equal("corp.example.com", result["domain"]!["dnsName"]!.GetValue<string>());
        Assert.Equal("CORP", result["domain"]!["netbiosName"]!.GetValue<string>());
        Assert.Equal("S-1-5-21-1-2-3", result["domain"]!["domainSid"]!.GetValue<string>());
        Assert.Equal("corp.example.com", result["domain"]!["forest"]!.GetValue<string>());
        Assert.Equal("enabled", result["nativeAuditing"]!.GetValue<string>());
    }

    [Fact]
    public async Task The_password_is_never_part_of_the_result()
    {
        _directory.BindSubCode = 52;

        Assert.DoesNotContain("p@ss-never-returned", (await RunAsync()).ToJsonString());
    }

    [Fact]
    public async Task No_controllers_found_fails_name_resolution_on_the_domain_name_and_skips_the_rest()
    {
        _directory.Controllers = [];

        var result = await RunAsync();

        Assert.False(result["passed"]!.GetValue<bool>());
        Assert.Equal("failed", Status(result, "name_resolution"));
        Assert.Equal("The collector could not find domain controllers for corp.example.com. Check the name and the collector's DNS settings.", Check(result, "name_resolution")["message"]!.GetValue<string>());
        Assert.Equal("domainName", Check(result, "name_resolution")["field"]!.GetValue<string>());
        foreach (var key in new[] { "reachability", "credentials", "directory_rights", "event_log_rights", "native_auditing" })
        {
            Assert.Equal("skipped", Status(result, key));
        }
    }

    [Fact]
    public async Task A_typed_address_is_used_and_the_dns_name_is_read_from_it()
    {
        _directory.Controllers = [];
        _directory.RootDseDnsName["192.0.2.10"] = "corp.example.com";

        var result = await RunAsync(address: "192.0.2.10");

        Assert.True(result["passed"]!.GetValue<bool>());
        Assert.Equal("192.0.2.10", _directory.Contacted.First());
    }

    [Fact]
    public async Task A_typed_address_that_does_not_answer_fails_name_resolution()
    {
        _directory.Controllers = [];

        var result = await RunAsync(address: "192.0.2.77");

        Assert.Equal("failed", Status(result, "name_resolution"));
    }

    [Theory]
    [InlineData(88)]
    [InlineData(445)]
    [InlineData(135)]
    public async Task A_closed_required_port_fails_reachability_naming_the_collector_machine(int closed)
    {
        _directory.ClosedPorts.Add(closed);

        var result = await RunAsync();

        Assert.Equal("failed", Status(result, "reachability"));
        Assert.Contains("from COLLECTOR01", Check(result, "reachability")["message"]!.GetValue<string>());
        Assert.StartsWith("No domain controller answered. Allow LDAP (389 or 636), Kerberos (88), SMB (445, for SYSVOL), the RPC endpoint mapper (135)", Check(result, "reachability")["message"]!.GetValue<string>());
        Assert.Equal("domainName", Check(result, "reachability")["field"]!.GetValue<string>());
        Assert.Equal("skipped", Status(result, "credentials"));
    }

    [Fact]
    public async Task Either_ldap_port_is_enough_for_reachability()
    {
        _directory.ClosedPorts.Add(636);

        Assert.Equal("passed", Status(await RunAsync(), "reachability"));

        _directory.ClosedPorts.Add(389);
        Assert.Equal("failed", Status(await RunAsync(), "reachability"));
    }

    [Fact]
    public async Task A_rejected_password_fails_credentials_on_the_password_field()
    {
        _directory.BindSubCode = 52;

        var result = await RunAsync();

        Assert.Equal("failed", Status(result, "credentials"));
        Assert.Equal("The domain rejected this account or password.", Check(result, "credentials")["message"]!.GetValue<string>());
        Assert.Equal("password", Check(result, "credentials")["field"]!.GetValue<string>());
        Assert.Equal("skipped", Status(result, "directory_rights"));
    }

    [Theory]
    [InlineData(775, "This account is locked out.")]
    [InlineData(532, "This account's password has expired.")]
    [InlineData(773, "This account's password has expired.")]
    [InlineData(533, "This account is disabled.")]
    public async Task A_bind_sub_code_gives_its_own_message_on_the_account_field(int subCode, string message)
    {
        _directory.BindSubCode = subCode;

        var result = await RunAsync();

        Assert.Equal(message, Check(result, "credentials")["message"]!.GetValue<string>());
        Assert.Equal("account", Check(result, "credentials")["field"]!.GetValue<string>());
    }

    [Fact]
    public async Task Missing_replication_rights_fail_directory_rights_on_the_account_field()
    {
        _directory.DirSyncAllowed = false;

        var result = await RunAsync();

        Assert.Equal("failed", Status(result, "directory_rights"));
        Assert.Equal("The account needs the 'Replicating Directory Changes' right on the domain.", Check(result, "directory_rights")["message"]!.GetValue<string>());
        Assert.Equal("account", Check(result, "directory_rights")["field"]!.GetValue<string>());
        Assert.Equal("skipped", Status(result, "event_log_rights"));
    }

    [Fact]
    public async Task An_access_denied_security_log_names_the_controller_and_the_event_log_readers_group()
    {
        _directory.SecurityLog = SecurityLogAccess.AccessDenied;

        var result = await RunAsync();

        Assert.Equal("failed", Status(result, "event_log_rights"));
        Assert.Equal("The account cannot read the Security log on dc01.corp.example.com. Add it to the domain's built-in Event Log Readers group (one membership covers every domain controller).",
            Check(result, "event_log_rights")["message"]!.GetValue<string>());
        Assert.Equal("account", Check(result, "event_log_rights")["field"]!.GetValue<string>());
    }

    [Fact]
    public async Task An_unreachable_rpc_service_names_the_remote_event_log_management_rule_group()
    {
        _directory.SecurityLog = SecurityLogAccess.RpcUnavailable;

        var result = await RunAsync();

        Assert.Equal("The Security log on dc01.corp.example.com could not be reached. Allow the 'Remote Event Log Management' firewall rule group (RPC 135 and the dynamic range 49152–65535) on it.",
            Check(result, "event_log_rights")["message"]!.GetValue<string>());
    }

    [Fact]
    public async Task No_recent_change_record_is_a_warning_and_never_blocks()
    {
        _directory.RecentChangeRecord = false;

        var result = await RunAsync();

        Assert.True(result["passed"]!.GetValue<bool>());
        Assert.Equal("warning", Status(result, "native_auditing"));
        Assert.Equal("Lepide has not yet seen a change record from this domain. If native auditing is not enabled, changes will be recorded without who made them. Follow the manual steps.",
            Check(result, "native_auditing")["message"]!.GetValue<string>());
        Assert.Equal("unknown", result["nativeAuditing"]!.GetValue<string>());
    }

    [Fact]
    public async Task A_failure_before_the_end_leaves_native_auditing_skipped_and_unknown()
    {
        _directory.BindSubCode = 52;

        var result = await RunAsync();

        Assert.Equal("skipped", Status(result, "native_auditing"));
        Assert.Equal("unknown", result["nativeAuditing"]!.GetValue<string>());
    }

    [Fact]
    public async Task A_down_level_account_is_converted_to_user_at_domain()
    {
        _directory.Accounts["CORP\\ann"] = ("ann", "corp.example.com");

        var result = await RunAsync("CORP\\ann");

        Assert.Equal("ann@corp.example.com", result["account"]!.GetValue<string>());
    }

    [Fact]
    public async Task A_user_at_domain_account_is_kept_as_typed_with_the_domain_in_lower_case()
    {
        var result = await RunAsync("Svc.Lepide@CORP.Example.COM");

        Assert.Equal("Svc.Lepide@corp.example.com", result["account"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("CORP\\ann", "ann", "corp.example.com", "ann@corp.example.com")]
    [InlineData("ann@CORP.EXAMPLE.COM", null, null, "ann@corp.example.com")]
    [InlineData("ann", null, null, "ann")]
    public void StoredForm_follows_the_account_format_rule(string typed, string? sam, string? dns, string expected) =>
        Assert.Equal(expected, AccountName.StoredForm(typed, sam, dns));

    [Fact]
    public void Down_level_and_upn_forms_are_told_apart()
    {
        Assert.True(AccountName.IsDownLevel("CORP\\ann"));
        Assert.False(AccountName.IsDownLevel("ann@corp.example.com"));
    }

    private sealed class FakeDirectory : IDirectoryEnvironment
    {
        public IReadOnlyList<string> Controllers { get; set; } = ["dc01.corp.example.com", "dc02.corp.example.com"];

        public HashSet<int> ClosedPorts { get; } = [];

        public int? BindSubCode { get; set; }

        public bool DirSyncAllowed { get; set; } = true;

        public SecurityLogAccess SecurityLog { get; set; } = SecurityLogAccess.Readable;

        public bool RecentChangeRecord { get; set; } = true;

        public Dictionary<string, string> RootDseDnsName { get; } = [];

        public Dictionary<string, (string Sam, string Dns)> Accounts { get; } = [];

        public List<string> Contacted { get; } = [];

        public Task<IReadOnlyList<string>> FindControllersAsync(string domainName, CancellationToken ct) => Task.FromResult(Controllers);

        public Task<string?> ReadDnsNameAsync(string address, CancellationToken ct)
        {
            Contacted.Add(address);
            return Task.FromResult(RootDseDnsName.GetValueOrDefault(address));
        }

        public Task<bool> CanConnectAsync(string controller, int port, CancellationToken ct) => Task.FromResult(!ClosedPorts.Contains(port));

        public Task<int?> BindAsync(string controller, string account, string password, CancellationToken ct) => Task.FromResult(BindSubCode);

        public Task<(string Sam, string Dns)?> ReadAccountAsync(string controller, string account, CancellationToken ct) =>
            Task.FromResult<(string, string)?>(Accounts.TryGetValue(account, out var found) ? found : null);

        public Task<bool> CanDirSyncAsync(string controller, CancellationToken ct) => Task.FromResult(DirSyncAllowed);

        public Task<SecurityLogAccess> OpenSecurityLogAsync(string controller, CancellationToken ct) => Task.FromResult(SecurityLog);

        public Task<DomainInfo> ReadDomainAsync(string controller, CancellationToken ct) =>
            Task.FromResult(new DomainInfo("corp.example.com", "CORP", "S-1-5-21-1-2-3", "corp.example.com"));

        public Task<bool> HasRecentChangeRecordAsync(string controller, CancellationToken ct) => Task.FromResult(RecentChangeRecord);
    }
}

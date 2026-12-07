using Lepide.Collector.ActiveDirectory;

namespace Lepide.Tests.Unit.Collector;

/// <summary>core-collection.md §9.8.5: the union of what DNS, LDAP, the configuration naming context and the PDC emulator say.</summary>
public sealed class ControllerDiscoveryTests
{
    private readonly FakeSource _source = new();

    [Fact]
    public async Task The_union_of_dns_and_ldap_is_listed_with_site_address_pdc_and_read_only()
    {
        var result = await ControllerDiscovery.RunAsync(_source, "corp.example.com", CancellationToken.None);

        var names = result.Controllers.Select(c => c.Name).ToArray();
        Assert.Equal(["dc01.corp.example.com", "dc02.corp.example.com", "rodc1.corp.example.com"], names);
        var dc02 = result.Controllers.Single(c => c.Name == "dc02.corp.example.com");
        Assert.Equal("192.0.2.12", dc02.Ip);
        Assert.Equal("Branch", dc02.Site);
        Assert.False(dc02.IsPdc);
        Assert.False(dc02.ReadOnly);
        Assert.True(result.Controllers.Single(c => c.Name == "dc01.corp.example.com").IsPdc);
        Assert.True(result.Controllers.Single(c => c.Name == "rodc1.corp.example.com").ReadOnly);
    }

    [Fact]
    public async Task A_name_in_dns_only_or_ldap_only_is_still_listed_once()
    {
        _source.Srv = ["dc01.corp.example.com", "DC01.corp.example.com", "dc09.corp.example.com"];
        _source.Accounts = [new("dc01.corp.example.com", 8192), new("dc02.corp.example.com", 8192)];

        var result = await ControllerDiscovery.RunAsync(_source, "corp.example.com", CancellationToken.None);

        Assert.Equal(["dc01.corp.example.com", "dc02.corp.example.com", "dc09.corp.example.com"], result.Controllers.Select(c => c.Name));
    }

    [Fact]
    public async Task A_computer_account_that_is_not_a_domain_controller_is_left_out()
    {
        _source.Accounts = [new("dc01.corp.example.com", 8192), new("file01.corp.example.com", 4096)];
        _source.Srv = [];

        var result = await ControllerDiscovery.RunAsync(_source, "corp.example.com", CancellationToken.None);

        Assert.Equal(["dc01.corp.example.com"], result.Controllers.Select(c => c.Name));
    }

    [Fact]
    public async Task The_first_writable_controller_in_the_collectors_site_by_name_is_preferred()
    {
        _source.OwnSite = "Branch";
        _source.Sites["dc01.corp.example.com"] = "Branch";
        _source.Sites["rodc1.corp.example.com"] = "Branch";

        var result = await ControllerDiscovery.RunAsync(_source, "corp.example.com", CancellationToken.None);

        Assert.Equal("dc01.corp.example.com", result.Preferred);
    }

    [Fact]
    public async Task A_read_only_controller_is_never_preferred_even_in_the_collectors_site()
    {
        _source.OwnSite = "Branch";
        _source.Sites["dc01.corp.example.com"] = "Head";
        _source.Sites["dc02.corp.example.com"] = "Head";
        _source.Sites["rodc1.corp.example.com"] = "Branch";

        var result = await ControllerDiscovery.RunAsync(_source, "corp.example.com", CancellationToken.None);

        Assert.Equal("dc01.corp.example.com", result.Preferred);
    }

    [Fact]
    public async Task With_no_writable_controller_in_the_site_the_pdc_emulator_is_preferred()
    {
        _source.OwnSite = "Elsewhere";
        _source.Pdc = "dc02.corp.example.com";

        var result = await ControllerDiscovery.RunAsync(_source, "corp.example.com", CancellationToken.None);

        Assert.Equal("dc02.corp.example.com", result.Preferred);
    }

    [Fact]
    public async Task An_unresolvable_controller_is_listed_with_no_address()
    {
        _source.Addresses.Remove("dc02.corp.example.com");

        var result = await ControllerDiscovery.RunAsync(_source, "corp.example.com", CancellationToken.None);

        Assert.Null(result.Controllers.Single(c => c.Name == "dc02.corp.example.com").Ip);
    }

    [Fact]
    public async Task Upn_suffixes_are_the_forests_plus_the_domain_in_lower_case_without_repeats()
    {
        _source.Suffixes = ["Contoso.Example", "corp.example.com"];

        var result = await ControllerDiscovery.RunAsync(_source, "CORP.example.com", CancellationToken.None);

        Assert.Equal(["contoso.example", "corp.example.com"], result.UpnSuffixes.Order());
    }

    [Fact]
    public async Task The_command_result_is_the_array_of_the_specification()
    {
        var result = await ControllerDiscovery.RunAsync(_source, "corp.example.com", CancellationToken.None);

        var json = result.ToCommandResult();

        Assert.Equal(3, json.Count);
        Assert.Equal(["name", "ip", "site", "isPdc", "readOnly"], json[0]!.AsObject().Select(p => p.Key));
    }

    private sealed class FakeSource : IDiscoverySource
    {
        public IReadOnlyList<string> Srv { get; set; } = ["dc01.corp.example.com", "dc02.corp.example.com"];

        public IReadOnlyList<DomainControllerAccount> Accounts { get; set; } =
            [new("dc01.corp.example.com", 8192), new("dc02.corp.example.com", 8192), new("rodc1.corp.example.com", 8192 | 0x4000000)];

        public Dictionary<string, string> Sites { get; } = new() { ["dc02.corp.example.com"] = "Branch" };

        public string? Pdc { get; set; } = "dc01.corp.example.com";

        public string? OwnSite { get; set; } = "Head";

        public IReadOnlyList<string> Suffixes { get; set; } = [];

        public Dictionary<string, string> Addresses { get; } = new()
        {
            ["dc01.corp.example.com"] = "192.0.2.11", ["dc02.corp.example.com"] = "192.0.2.12", ["rodc1.corp.example.com"] = "192.0.2.13",
        };

        public Task<IReadOnlyList<string>> SrvHostsAsync(string domain, CancellationToken ct) => Task.FromResult(Srv);

        public Task<IReadOnlyList<DomainControllerAccount>> ControllerAccountsAsync(string domain, CancellationToken ct) => Task.FromResult(Accounts);

        public Task<string?> SiteOfAsync(string host, CancellationToken ct) => Task.FromResult<string?>(Sites.GetValueOrDefault(host) ?? "Head");

        public Task<string?> PdcEmulatorAsync(string domain, CancellationToken ct) => Task.FromResult(Pdc);

        public Task<string?> AddressOfAsync(string host, CancellationToken ct) => Task.FromResult(Addresses.GetValueOrDefault(host));

        public Task<string?> CollectorSiteAsync(CancellationToken ct) => Task.FromResult(OwnSite);

        public Task<IReadOnlyList<string>> UpnSuffixesAsync(string domain, CancellationToken ct) => Task.FromResult(Suffixes);
    }
}

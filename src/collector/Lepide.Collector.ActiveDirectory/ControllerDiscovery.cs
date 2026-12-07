using System.Text.Json.Nodes;

namespace Lepide.Collector.ActiveDirectory;

/// <summary>A computer account that may be a domain controller: <c>userAccountControl</c> bit 8192 (server trust) marks one, 0x4000000 a read-only one.</summary>
public sealed record DomainControllerAccount(string DnsHostName, int UserAccountControl);

public sealed record DiscoveredController(string Name, string? Ip, string? Site, bool IsPdc, bool ReadOnly);

public sealed record DiscoveryResult(IReadOnlyList<DiscoveredController> Controllers, string? Preferred, IReadOnlyList<string> UpnSuffixes)
{
    /// <summary>The result of the <c>discover_controllers</c> command: <c>[{ name, ip, site, isPdc, readOnly }]</c> (§9.3).</summary>
    public JsonArray ToCommandResult()
    {
        var array = new JsonArray();
        foreach (var c in Controllers)
        {
            array.Add(new JsonObject { ["name"] = c.Name, ["ip"] = c.Ip, ["site"] = c.Site, ["isPdc"] = c.IsPdc, ["readOnly"] = c.ReadOnly });
        }

        return array;
    }
}

/// <summary>What discovery reads: DNS, LDAP, the configuration naming context, the domain root and the collector's own site (§9.8.5).</summary>
public interface IDiscoverySource
{
    Task<IReadOnlyList<string>> SrvHostsAsync(string domain, CancellationToken ct);

    Task<IReadOnlyList<DomainControllerAccount>> ControllerAccountsAsync(string domain, CancellationToken ct);

    Task<string?> SiteOfAsync(string host, CancellationToken ct);

    /// <summary><c>fSMORoleOwner</c> on the domain root.</summary>
    Task<string?> PdcEmulatorAsync(string domain, CancellationToken ct);

    Task<string?> AddressOfAsync(string host, CancellationToken ct);

    /// <summary><c>DsGetSiteName</c> of the collector's machine.</summary>
    Task<string?> CollectorSiteAsync(CancellationToken ct);

    /// <summary><c>uPNSuffixes</c> on <c>CN=Partitions</c> of the forest's configuration naming context.</summary>
    Task<IReadOnlyList<string>> UpnSuffixesAsync(string domain, CancellationToken ct);
}

/// <summary>
/// §9.8.5: the union of the DNS answer and the LDAP search, each controller with its site, address, PDC flag and read-only flag, and the controller
/// the connector should prefer: a writable one in the collector's own site (the first by name), else the PDC emulator.
/// </summary>
public static class ControllerDiscovery
{
    private const int ServerTrustAccount = 8192;
    private const int ReadOnlyDomainController = 0x4000000;

    public static async Task<DiscoveryResult> RunAsync(IDiscoverySource source, string domain, CancellationToken ct)
    {
        var readOnly = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        foreach (var host in await source.SrvHostsAsync(domain, ct))
        {
            readOnly.TryAdd(host.ToLowerInvariant(), false);
        }

        foreach (var account in await source.ControllerAccountsAsync(domain, ct))
        {
            if ((account.UserAccountControl & ServerTrustAccount) == 0)
            {
                continue;
            }

            readOnly[account.DnsHostName.ToLowerInvariant()] = (account.UserAccountControl & ReadOnlyDomainController) != 0;
        }

        var pdc = (await source.PdcEmulatorAsync(domain, ct))?.ToLowerInvariant();
        var controllers = new List<DiscoveredController>();
        foreach (var name in readOnly.Keys.Order(StringComparer.Ordinal))
        {
            controllers.Add(new DiscoveredController(name, await source.AddressOfAsync(name, ct), await source.SiteOfAsync(name, ct), name == pdc, readOnly[name]));
        }

        var ownSite = await source.CollectorSiteAsync(ct);
        var preferred = controllers.Where(c => !c.ReadOnly && ownSite is not null && string.Equals(c.Site, ownSite, StringComparison.OrdinalIgnoreCase)).Select(c => c.Name).FirstOrDefault()
            ?? controllers.Where(c => c.IsPdc).Select(c => c.Name).FirstOrDefault()
            ?? controllers.Where(c => !c.ReadOnly).Select(c => c.Name).FirstOrDefault();

        var suffixes = (await source.UpnSuffixesAsync(domain, ct)).Append(domain).Select(s => s.ToLowerInvariant()).Distinct().Order(StringComparer.Ordinal).ToList();
        return new DiscoveryResult(controllers, preferred, suffixes);
    }
}

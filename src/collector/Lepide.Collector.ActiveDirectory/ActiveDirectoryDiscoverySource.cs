using System.DirectoryServices.Protocols;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace Lepide.Collector.ActiveDirectory;

/// <summary>The production <see cref="IDiscoverySource"/> (§9.8.5): DNS, an LDAP search of the domain and the configuration naming context, and <c>DsGetSiteName</c>. Verified in the lab.</summary>
public sealed partial class ActiveDirectoryDiscoverySource(string controller, NetworkCredential credential) : IDiscoverySource
{
    public Task<IReadOnlyList<string>> SrvHostsAsync(string domain, CancellationToken ct) =>
        Task.Run(() => DnsSrv.Query($"_ldap._tcp.dc._msdcs.{domain}"), ct);

    public Task<IReadOnlyList<DomainControllerAccount>> ControllerAccountsAsync(string domain, CancellationToken ct) => Task.Run(() =>
    {
        using var connection = LdapAccess.Open(controller, credential);
        var naming = LdapDirectoryEnvironment.RootDse(connection, "defaultNamingContext")!;
        var response = (SearchResponse)connection.SendRequest(new SearchRequest(naming,
            "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))", SearchScope.Subtree, "dNSHostName", "userAccountControl"));
        return (IReadOnlyList<DomainControllerAccount>)response.Entries.Cast<SearchResultEntry>()
            .Where(e => e.Attributes["dNSHostName"] is { Count: > 0 })
            .Select(e => new DomainControllerAccount(e.Attributes["dNSHostName"][0].ToString()!, int.Parse(e.Attributes["userAccountControl"][0].ToString()!, System.Globalization.CultureInfo.InvariantCulture)))
            .ToList();
    }, ct);

    public Task<string?> SiteOfAsync(string host, CancellationToken ct) => Task.Run(() =>
    {
        using var connection = LdapAccess.Open(controller, credential);
        var config = LdapDirectoryEnvironment.RootDse(connection, "configurationNamingContext")!;
        var servers = (SearchResponse)connection.SendRequest(new SearchRequest($"CN=Sites,{config}", $"(&(objectClass=server)(dNSHostName={host}))", SearchScope.Subtree, "distinguishedName"));
        if (servers.Entries.Count == 0)
        {
            return null;
        }

        // CN=<server>,CN=Servers,CN=<site>,CN=Sites,...
        var parts = servers.Entries[0].DistinguishedName.Split(',');
        return parts.Length > 2 && parts[2].StartsWith("CN=", StringComparison.OrdinalIgnoreCase) ? parts[2][3..] : null;
    }, ct);

    public Task<string?> PdcEmulatorAsync(string domain, CancellationToken ct) => Task.Run(() =>
    {
        using var connection = LdapAccess.Open(controller, credential);
        var naming = LdapDirectoryEnvironment.RootDse(connection, "defaultNamingContext")!;
        var root = (SearchResponse)connection.SendRequest(new SearchRequest(naming, "(objectClass=domainDNS)", SearchScope.Base, "fSMORoleOwner"));
        if (root.Entries.Count == 0 || root.Entries[0].Attributes["fSMORoleOwner"] is not { Count: > 0 } owner)
        {
            return null;
        }

        // The owner is the NTDS Settings object of the server: CN=NTDS Settings,CN=<server>,CN=Servers,...
        var serverDn = string.Join(',', owner[0].ToString()!.Split(',').Skip(1));
        var server = (SearchResponse)connection.SendRequest(new SearchRequest(serverDn, "(objectClass=server)", SearchScope.Base, "dNSHostName"));
        return server.Entries.Count > 0 ? server.Entries[0].Attributes["dNSHostName"]?[0]?.ToString()?.ToLowerInvariant() : null;
    }, ct);

    public async Task<string?> AddressOfAsync(string host, CancellationToken ct)
    {
        try
        {
            var addresses = await Dns.GetHostAddressesAsync(host, ct);
            return addresses.FirstOrDefault(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)?.ToString();
        }
        catch (System.Net.Sockets.SocketException)
        {
            return null;
        }
    }

    public Task<string?> CollectorSiteAsync(CancellationToken ct) => Task.Run(() =>
    {
        var status = DsGetSiteName(null, out var site);
        if (status != 0)
        {
            return null;
        }

        try
        {
            return Marshal.PtrToStringUni(site);
        }
        finally
        {
            NetApiBufferFree(site);
        }
    }, ct);

    public Task<IReadOnlyList<string>> UpnSuffixesAsync(string domain, CancellationToken ct) => Task.Run(() =>
    {
        using var connection = LdapAccess.Open(controller, credential);
        var config = LdapDirectoryEnvironment.RootDse(connection, "configurationNamingContext")!;
        var partitions = (SearchResponse)connection.SendRequest(new SearchRequest($"CN=Partitions,{config}", "(objectClass=crossRefContainer)", SearchScope.Base, "uPNSuffixes"));
        var suffixes = new List<string>();
        if (partitions.Entries.Count > 0 && partitions.Entries[0].Attributes["uPNSuffixes"] is { } values)
        {
            suffixes.AddRange(values.Cast<object>().Select(v => v.ToString()!));
        }

        return (IReadOnlyList<string>)suffixes;
    }, ct);

    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int DsGetSiteName(string? computerName, out IntPtr siteName);

    [LibraryImport("netapi32.dll")]
    private static partial int NetApiBufferFree(IntPtr buffer);
}

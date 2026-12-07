namespace Lepide.Collector.ActiveDirectory;

public enum SecurityLogAccess
{
    Readable,
    AccessDenied,
    RpcUnavailable,
}

/// <summary>What rootDSE and the domain object say about the domain (§9.8.6 result).</summary>
public sealed record DomainInfo(string DnsName, string? NetbiosName, string? DomainSid, string? Forest);

/// <summary>
/// Everything the connection test needs from the network and the directory. The production implementation uses LDAP, DNS and the event-log service
/// (§9.8.1) and is verified in the lab; the evaluator and the discovery are tested against fakes of this interface.
/// </summary>
public interface IDirectoryEnvironment
{
    /// <summary>The domain's controllers by DNS (<c>_ldap._tcp.dc._msdcs.&lt;domain&gt;</c>); empty when none resolve.</summary>
    Task<IReadOnlyList<string>> FindControllersAsync(string domainName, CancellationToken ct);

    /// <summary>For a typed address: the DNS name of the domain read from rootDSE, or null when nothing answers.</summary>
    Task<string?> ReadDnsNameAsync(string address, CancellationToken ct);

    Task<bool> CanConnectAsync(string controller, int port, CancellationToken ct);

    /// <summary>An LDAP bind with the account. Null when it succeeded, otherwise the sub-code of the failure (52e data code, e.g. 775).</summary>
    Task<int?> BindAsync(string controller, string account, string password, CancellationToken ct);

    /// <summary>The account's <c>sAMAccountName</c> and the DNS name of its domain, to convert a down-level name.</summary>
    Task<(string Sam, string Dns)?> ReadAccountAsync(string controller, string account, CancellationToken ct);

    /// <summary>A DirSync search limited to one object.</summary>
    Task<bool> CanDirSyncAsync(string controller, CancellationToken ct);

    Task<SecurityLogAccess> OpenSecurityLogAsync(string controller, CancellationToken ct);

    Task<DomainInfo> ReadDomainAsync(string controller, CancellationToken ct);

    /// <summary>§9.8.7: a 5136 to 5141 record dated within the last 24 hours in the newest records of the controller's Security log.</summary>
    Task<bool> HasRecentChangeRecordAsync(string controller, CancellationToken ct);
}

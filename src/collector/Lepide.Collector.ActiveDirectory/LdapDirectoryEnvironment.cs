using System.DirectoryServices.Protocols;
using System.Diagnostics.Eventing.Reader;
using System.Net;
using System.Net.Sockets;
using System.Security.Principal;

namespace Lepide.Collector.ActiveDirectory;

/// <summary>
/// The production <see cref="IDirectoryEnvironment"/>: DNS, TCP, LDAP and the remote event-log service, with the source's account. It is exercised only
/// in the M2 lab (D-M2-21); the evaluator that uses it is tested against fakes.
/// </summary>
public sealed class LdapDirectoryEnvironment : IDirectoryEnvironment
{
    private NetworkCredential? _credential;

    public async Task<IReadOnlyList<string>> FindControllersAsync(string domainName, CancellationToken ct) =>
        await Task.Run(() => DnsSrv.Query($"_ldap._tcp.dc._msdcs.{domainName}"), ct);

    public Task<string?> ReadDnsNameAsync(string address, CancellationToken ct) => Task.Run(() =>
    {
        try
        {
            using var connection = new LdapConnection(new LdapDirectoryIdentifier(address, 389)) { AuthType = AuthType.Anonymous, Timeout = LdapAccess.ConnectTimeout };
            connection.Bind();
            var naming = RootDse(connection, "defaultNamingContext");
            return naming is null ? null : LdapAccess.DnsNameOf(naming);
        }
        catch (Exception e) when (e is LdapException or DirectoryOperationException or SocketException)
        {
            return null;
        }
    }, ct);

    public async Task<bool> CanConnectAsync(string controller, int port, CancellationToken ct)
    {
        using var client = new TcpClient();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(LdapAccess.ConnectTimeout);
        try
        {
            await client.ConnectAsync(controller, port, timeout.Token);
            return true;
        }
        catch (Exception e) when (e is SocketException or OperationCanceledException && !ct.IsCancellationRequested)
        {
            return false;
        }
    }

    public Task<int?> BindAsync(string controller, string account, string password, CancellationToken ct) => Task.Run(() =>
    {
        var credential = new NetworkCredential(account, password);
        try
        {
            LdapAccess.Open(controller, credential).Dispose();
            _credential = credential;
            return (int?)null;
        }
        catch (LdapException e) when (e.ErrorCode == 49)
        {
            return LdapAccess.SubCode(e.ServerErrorMessage) ?? 0;
        }
    }, ct);

    public Task<(string Sam, string Dns)?> ReadAccountAsync(string controller, string account, CancellationToken ct) => Task.Run(() =>
    {
        using var connection = LdapAccess.Open(controller, _credential!);
        var naming = RootDse(connection, "defaultNamingContext")!;
        var sam = account[(account.IndexOf('\\', StringComparison.Ordinal) + 1)..];
        var found = (SearchResponse)connection.SendRequest(new SearchRequest(naming, $"(sAMAccountName={Escape(sam)})", SearchScope.Subtree, "sAMAccountName"));
        return found.Entries.Count == 0 ? ((string, string)?)null : (found.Entries[0].Attributes["sAMAccountName"][0].ToString()!, LdapAccess.DnsNameOf(naming));
    }, ct);

    public Task<bool> CanDirSyncAsync(string controller, CancellationToken ct) => Task.Run(() =>
    {
        using var connection = LdapAccess.Open(controller, _credential!);
        var naming = RootDse(connection, "defaultNamingContext")!;
        var request = new SearchRequest(naming, "(objectClass=domainDNS)", SearchScope.Base, "objectGUID") { SizeLimit = 1 };
        request.Controls.Add(new DirSyncRequestControl(null, DirectorySynchronizationOptions.IncrementalValues, 1_048_576));
        try
        {
            connection.SendRequest(request);
            return true;
        }
        catch (DirectoryOperationException e) when (e.Response.ResultCode == ResultCode.InsufficientAccessRights)
        {
            return false;
        }
    }, ct);

    public Task<SecurityLogAccess> OpenSecurityLogAsync(string controller, CancellationToken ct) => Task.Run(() =>
    {
        try
        {
            using var session = Session(controller);
            using var reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName, "*") { Session = session, ReverseDirection = true });
            reader.ReadEvent()?.Dispose();
            return SecurityLogAccess.Readable;
        }
        catch (UnauthorizedAccessException)
        {
            return SecurityLogAccess.AccessDenied;
        }
        catch (EventLogException)
        {
            return SecurityLogAccess.RpcUnavailable;
        }
    }, ct);

    public Task<DomainInfo> ReadDomainAsync(string controller, CancellationToken ct) => Task.Run(() =>
    {
        using var connection = LdapAccess.Open(controller, _credential!);
        var naming = RootDse(connection, "defaultNamingContext")!;
        var config = RootDse(connection, "configurationNamingContext")!;
        var root = RootDse(connection, "rootDomainNamingContext")!;
        string? sid = null;
        var domainObject = (SearchResponse)connection.SendRequest(new SearchRequest(naming, "(objectClass=domainDNS)", SearchScope.Base, "objectSid"));
        if (domainObject.Entries.Count > 0 && domainObject.Entries[0].Attributes["objectSid"]?[0] is byte[] bytes)
        {
            sid = new SecurityIdentifier(bytes, 0).Value;
        }

        string? netbios = null;
        var cross = (SearchResponse)connection.SendRequest(new SearchRequest($"CN=Partitions,{config}", $"(&(objectClass=crossRef)(nCName={Escape(naming)}))", SearchScope.OneLevel, "nETBIOSName"));
        if (cross.Entries.Count > 0)
        {
            netbios = cross.Entries[0].Attributes["nETBIOSName"]?[0]?.ToString();
        }

        return new DomainInfo(LdapAccess.DnsNameOf(naming), netbios, sid, LdapAccess.DnsNameOf(root));
    }, ct);

    public Task<bool> HasRecentChangeRecordAsync(string controller, CancellationToken ct) => Task.Run(() =>
    {
        try
        {
            using var session = Session(controller);
            const string query = "*[System[(EventID>=5136 and EventID<=5141) and TimeCreated[timeDiff(@SystemTime) <= 86400000]]]";
            using var reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName, query) { Session = session, ReverseDirection = true });
            using var first = reader.ReadEvent();
            return first is not null;
        }
        catch (Exception e) when (e is UnauthorizedAccessException or EventLogException)
        {
            return false;
        }
    }, ct);

    private EventLogSession Session(string controller)
    {
        var user = _credential!.UserName;
        var at = user.IndexOf('@', StringComparison.Ordinal);
        return new EventLogSession(controller, at > 0 ? user[(at + 1)..] : _credential.Domain, at > 0 ? user[..at] : user, _credential.SecurePassword, SessionAuthentication.Negotiate);
    }

    internal static string? RootDse(LdapConnection connection, string attribute)
    {
        var response = (SearchResponse)connection.SendRequest(new SearchRequest("", "(objectClass=*)", SearchScope.Base, attribute));
        return response.Entries.Count > 0 && response.Entries[0].Attributes[attribute] is { Count: > 0 } values ? values[0].ToString() : null;
    }

    private static string Escape(string value) => value.Replace("\\", "\\5c", StringComparison.Ordinal).Replace("*", "\\2a", StringComparison.Ordinal)
        .Replace("(", "\\28", StringComparison.Ordinal).Replace(")", "\\29", StringComparison.Ordinal);
}

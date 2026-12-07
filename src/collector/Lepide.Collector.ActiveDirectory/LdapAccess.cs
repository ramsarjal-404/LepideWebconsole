using System.DirectoryServices.Protocols;
using System.Net;
using System.Text.RegularExpressions;

namespace Lepide.Collector.ActiveDirectory;

/// <summary>
/// LDAP connections to a controller (core-collection.md §9.8.1): Negotiate (Kerberos, falling back to NTLM), LDAPS on 636 when the controller's certificate
/// chains to a root this machine trusts, otherwise 389 with signing and sealing. A simple bind is never used. Time-outs: connect 10 seconds, search 120.
/// </summary>
public static partial class LdapAccess
{
    public static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan SearchTimeout = TimeSpan.FromSeconds(120);

    public static LdapConnection Open(string controller, NetworkCredential credential)
    {
        try
        {
            return Bind(controller, 636, true, credential);
        }
        catch (LdapException e) when (e.ErrorCode == 81 || e.ErrorCode == 91)
        {
            // LDAPS unavailable or its certificate not trusted: fall back to 389 with signing and sealing.
            return Bind(controller, 389, false, credential);
        }
    }

    private static LdapConnection Bind(string controller, int port, bool tls, NetworkCredential credential)
    {
        var connection = new LdapConnection(new LdapDirectoryIdentifier(controller, port), credential, AuthType.Negotiate) { Timeout = SearchTimeout };
        connection.SessionOptions.ProtocolVersion = 3;
        connection.SessionOptions.SecureSocketLayer = tls;
        if (!tls)
        {
            connection.SessionOptions.Signing = true;
            connection.SessionOptions.Sealing = true;
        }

        connection.Bind();
        return connection;
    }

    /// <summary>The Win32 sub-code in a failed bind's message (<c>data 775</c>), or null when the message has none.</summary>
    public static int? SubCode(string? serverMessage)
    {
        var match = SubCodePattern().Match(serverMessage ?? "");
        if (!match.Success)
        {
            return null;
        }

        // The server writes the code as the digits the specification names (775, 533); a code with letters in it (52e) is read as hex and matches none of them.
        var text = match.Groups[1].Value;
        return text.All(char.IsAsciiDigit)
            ? int.Parse(text, System.Globalization.CultureInfo.InvariantCulture)
            : int.Parse(text, System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture);
    }

    /// <summary>The DNS name of the domain a naming context such as <c>DC=corp,DC=example,DC=com</c> names.</summary>
    public static string DnsNameOf(string namingContext) =>
        string.Join('.', namingContext.Split(',').Select(p => p.Trim()).Where(p => p.StartsWith("DC=", StringComparison.OrdinalIgnoreCase)).Select(p => p[3..]));

    [GeneratedRegex(@"\bdata ([0-9a-fA-F]+)\b")]
    private static partial Regex SubCodePattern();
}

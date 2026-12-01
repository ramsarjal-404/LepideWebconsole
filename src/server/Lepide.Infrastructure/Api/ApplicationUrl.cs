using System.Net;
using System.Text.RegularExpressions;

namespace Lepide.Infrastructure.Api;

/// <summary>
/// The rules of core.md §9.8: scheme https only; a DNS host name, IPv4 or bracketed IPv6 address; optional port 1 to 65535; no path, query,
/// fragment or user information; at most 255 characters; a trailing '/' removed; stored in lower case.
/// </summary>
public static partial class ApplicationUrl
{
    /// <summary>The normalised URL, or null when it breaks a rule.</summary>
    public static string? Normalise(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var text = value.Trim();
        if (text.EndsWith('/'))
        {
            text = text[..^1];
        }

        if (text.Length > 255 || !Uri.TryCreate(text, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
        {
            return null;
        }

        if (uri.UserInfo.Length > 0 || uri.AbsolutePath != "/" || uri.Query.Length > 0 || uri.Fragment.Length > 0 || text.Contains('?', StringComparison.Ordinal) || text.Contains('#', StringComparison.Ordinal))
        {
            return null;
        }

        // The text after the scheme must be exactly host[:port]: no path segment at all.
        var authority = text["https://".Length..];
        if (authority.Contains('/', StringComparison.Ordinal))
        {
            return null;
        }

        var host = uri.HostNameType switch
        {
            UriHostNameType.Dns when DnsName().IsMatch(uri.Host) => uri.Host,
            UriHostNameType.IPv4 when IPAddress.TryParse(uri.Host, out _) => uri.Host,
            UriHostNameType.IPv6 => "[" + uri.Host.Trim('[', ']') + "]",
            _ => null,
        };
        if (host is null)
        {
            return null;
        }

        var explicitPort = !uri.IsDefaultPort || authority.EndsWith(":443", StringComparison.Ordinal);
        return ("https://" + host + (explicitPort ? ":" + uri.Port.ToString(System.Globalization.CultureInfo.InvariantCulture) : "")).ToLowerInvariant();
    }

    [GeneratedRegex(@"^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$")]
    private static partial Regex DnsName();
}

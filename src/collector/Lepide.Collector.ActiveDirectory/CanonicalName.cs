using System.Text;

namespace Lepide.Collector.ActiveDirectory;

/// <summary>
/// core-collection.md §9.8.4 "Canonical name": the <c>DC=</c> components joined with dots, then a <c>/</c>, then the remaining components from last to
/// first joined with <c>/</c>, each without its <c>CN=</c> or <c>OU=</c> prefix and with DN escapes removed.
/// </summary>
public static class CanonicalName
{
    public static string FromDistinguishedName(string dn)
    {
        var domain = new List<string>();
        var rest = new List<string>();
        foreach (var component in Split(dn))
        {
            var equals = component.IndexOf('=', StringComparison.Ordinal);
            if (equals < 0)
            {
                continue;
            }

            var (type, value) = (component[..equals].Trim(), Unescape(component[(equals + 1)..]));
            (type.Equals("DC", StringComparison.OrdinalIgnoreCase) ? domain : rest).Add(value);
        }

        rest.Reverse();
        var dns = string.Join('.', domain);
        return rest.Count == 0 ? dns : dns + "/" + string.Join('/', rest);
    }

    /// <summary>The components of a DN, split on commas that are not escaped.</summary>
    public static IReadOnlyList<string> Split(string dn)
    {
        var parts = new List<string>();
        var current = new StringBuilder();
        for (var i = 0; i < dn.Length; i++)
        {
            if (dn[i] == '\\' && i + 1 < dn.Length)
            {
                current.Append(dn[i]).Append(dn[++i]);
            }
            else if (dn[i] == ',')
            {
                parts.Add(current.ToString());
                current.Clear();
            }
            else
            {
                current.Append(dn[i]);
            }
        }

        parts.Add(current.ToString());
        return parts;
    }

    public static string Unescape(string value)
    {
        var bytes = new List<byte>();
        for (var i = 0; i < value.Length; i++)
        {
            if (value[i] == '\\' && i + 1 < value.Length)
            {
                if (i + 2 < value.Length && Uri.IsHexDigit(value[i + 1]) && Uri.IsHexDigit(value[i + 2]))
                {
                    bytes.Add(Convert.ToByte(value.Substring(i + 1, 2), 16));
                    i += 2;
                }
                else
                {
                    bytes.AddRange(Encoding.UTF8.GetBytes(value[++i].ToString()));
                }
            }
            else
            {
                bytes.AddRange(Encoding.UTF8.GetBytes(value[i].ToString()));
            }
        }

        return Encoding.UTF8.GetString(bytes.ToArray());
    }
}

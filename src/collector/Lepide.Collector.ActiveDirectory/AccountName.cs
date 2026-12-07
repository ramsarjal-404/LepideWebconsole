namespace Lepide.Collector.ActiveDirectory;

/// <summary>core-collection.md §9.8.8: <c>user@domain</c> and <c>DOMAIN\user</c> are accepted and stored as <c>user@domain</c>.</summary>
public static class AccountName
{
    public static bool IsDownLevel(string account) => account.Contains('\\', StringComparison.Ordinal);

    /// <summary>
    /// A down-level name becomes <c>sAMAccountName@dnsDomain</c> from what the directory says about it; a <c>user@domain</c> name is kept as typed with its
    /// domain part in lower case. Anything else (no domain part, nothing read) is returned as typed.
    /// </summary>
    public static string StoredForm(string typed, string? samAccountName, string? dnsDomain)
    {
        if (IsDownLevel(typed))
        {
            return samAccountName is { Length: > 0 } && dnsDomain is { Length: > 0 } ? samAccountName + "@" + dnsDomain.ToLowerInvariant() : typed;
        }

        var at = typed.LastIndexOf('@');
        return at > 0 ? typed[..at] + "@" + typed[(at + 1)..].ToLowerInvariant() : typed;
    }
}

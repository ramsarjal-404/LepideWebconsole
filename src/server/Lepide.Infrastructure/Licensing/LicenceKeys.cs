namespace Lepide.Infrastructure.Licensing;

/// <summary>
/// The public keys the product trusts, by key ID (core.md §9.5: a key is rotated by a release). The development key is compiled only into
/// builds that carry the development licence key; a release build trusts the release keys alone.
/// </summary>
public static class LicenceKeys
{
    public const string DevelopmentKeyId = "dev-test-2026";

#if LEPIDE_DEVELOPMENT_LICENCE
    /// <summary>True in builds that accept a development licence (every configuration except Release).</summary>
    public const bool DevelopmentBuild = true;
#else
    public const bool DevelopmentBuild = false;
#endif

    public static IReadOnlyDictionary<string, byte[]> Trusted { get; } = Build();

    private static Dictionary<string, byte[]> Build()
    {
        // The release signing key is issued with the code-signing certificate (A-04) at M11; until then a release build trusts no key.
        var keys = new Dictionary<string, byte[]>(StringComparer.Ordinal);
#if LEPIDE_DEVELOPMENT_LICENCE
        keys[DevelopmentKeyId] = Convert.FromBase64String("GU29rNjWfVwcx9oKMV74Uj4ZgA1uYmo79NdCl7InKtY=");
#endif
        return keys;
    }
}

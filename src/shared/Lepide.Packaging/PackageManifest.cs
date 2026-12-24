using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Lepide.Packaging;

/// <summary>
/// What the release says about one collector installer (core-collection.md §3.3 <c>collector_packages</c>, §9.5). It lies beside the installer as
/// <c>&lt;installer&gt;.json</c>. The signature is Ed25519, made with the Lepide release key, over the version, the hash and the size together, so a
/// genuine old installer cannot be passed off as a new one.
/// </summary>
public sealed record PackageManifest(string Version, string Sha256, long SizeBytes, string MinServerVersion, string Signature)
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    public static string FileNameOf(string version) => $"LepideCollector-{version}-x64.msi";

    /// <summary>The manifest in this JSON, or null when it is not one.</summary>
    public static PackageManifest? Parse(string json)
    {
        try
        {
            var read = JsonSerializer.Deserialize<PackageManifest>(json, Options);
            return read is { Version: not null, Sha256: not null, MinServerVersion: not null, Signature: not null } ? read : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public string ToJson() => JsonSerializer.Serialize(this, Options);

    public static PackageManifest Sign(string version, string sha256, long sizeBytes, string minServerVersion, byte[] privateKey)
    {
        var signer = new Ed25519Signer();
        signer.Init(true, new Ed25519PrivateKeyParameters(privateKey, 0));
        var signed = Statement(version, sha256, sizeBytes);
        signer.BlockUpdate(signed, 0, signed.Length);
        return new PackageManifest(version, sha256, sizeBytes, minServerVersion, Convert.ToBase64String(signer.GenerateSignature()));
    }

    public bool IsSignedBy(byte[] publicKey)
    {
        var signature = new byte[64];
        if (publicKey.Length != 32 || !Convert.TryFromBase64String(Signature, signature, out var length) || length != 64)
        {
            return false;
        }

        var verifier = new Ed25519Signer();
        verifier.Init(false, new Ed25519PublicKeyParameters(publicKey, 0));
        var signed = Statement(Version, Sha256, SizeBytes);
        verifier.BlockUpdate(signed, 0, signed.Length);
        return verifier.VerifySignature(signature);
    }

    /// <summary>True when the file has exactly the size and the hash the manifest names.</summary>
    public bool Describes(string path)
    {
        using var file = File.OpenRead(path);
        return file.Length == SizeBytes && string.Equals(HashOf(file), Sha256, StringComparison.OrdinalIgnoreCase);
    }

    public static string HashOf(Stream content) => Convert.ToHexStringLower(SHA256.HashData(content));

    public static (byte[] Private, byte[] Public) NewKey()
    {
        var key = new Ed25519PrivateKeyParameters(new Org.BouncyCastle.Security.SecureRandom());
        return (key.GetEncoded(), key.GeneratePublicKey().GetEncoded());
    }

    public static byte[] PublicKeyOf(byte[] privateKey) => new Ed25519PrivateKeyParameters(privateKey, 0).GeneratePublicKey().GetEncoded();

    private static byte[] Statement(string version, string sha256, long sizeBytes) =>
        Encoding.UTF8.GetBytes($"Lepide collector package\nversion={version}\nsha256={sha256.ToLowerInvariant()}\nsize={sizeBytes}\n");
}

/// <summary>Product versions as the server and its collectors compare them: <c>major.minor.patch</c>.</summary>
public static class ProductVersions
{
    public static Version? Parse(string? text) =>
        Version.TryParse(text, out var version) && version.Build >= 0 && version.Revision < 0 ? version : null;

    /// <summary>True only when both are versions and the first is lower.</summary>
    public static bool IsOlder(string? version, string? than) => Parse(version) is { } a && Parse(than) is { } b && a < b;

    /// <summary>§9.5 item 1: a server accepts collectors of its own version and of the previous minor version.</summary>
    public static bool IsAccepted(string? collector, string? server) =>
        Parse(collector) is not { } c || Parse(server) is not { } s || c.Major > s.Major || (c.Major == s.Major && c.Minor >= s.Minor - 1);
}

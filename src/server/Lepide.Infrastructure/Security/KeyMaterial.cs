using System.Security.Cryptography;

namespace Lepide.Infrastructure.Security;

/// <summary>AES-256-GCM sealing used for wrapped tenant keys and for secrets. Layout: nonce (12) ‖ tag (16) ‖ ciphertext.</summary>
public static class Aead
{
    private const int NonceSize = 12;
    private const int TagSize = 16;

    public static byte[] Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        var output = new byte[NonceSize + TagSize + plaintext.Length];
        var nonce = output.AsSpan(0, NonceSize);
        RandomNumberGenerator.Fill(nonce);
        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(nonce, plaintext, output.AsSpan(NonceSize + TagSize), output.AsSpan(NonceSize, TagSize), associatedData);
        return output;
    }

    public static byte[] Open(ReadOnlySpan<byte> key, ReadOnlySpan<byte> sealedBytes, ReadOnlySpan<byte> associatedData)
    {
        if (sealedBytes.Length < NonceSize + TagSize)
        {
            throw new CryptographicException("Sealed value is too short.");
        }

        var plaintext = new byte[sealedBytes.Length - NonceSize - TagSize];
        using var aes = new AesGcm(key, TagSize);
        aes.Decrypt(sealedBytes[..NonceSize], sealedBytes[(NonceSize + TagSize)..], sealedBytes.Slice(NonceSize, TagSize), plaintext, associatedData);
        return plaintext;
    }
}

/// <summary>
/// The installation's master key (core.md §9.12): 256 random bits in <c>&lt;keys&gt;\master.key</c>, protected for this machine.
/// It wraps each tenant's data-encryption key and encrypts installation secrets.
/// </summary>
public sealed class MasterKey
{
    public const string FileName = "master.key";

    private readonly byte[] _key;

    private MasterKey(byte[] key) => _key = key;

    public static MasterKey Create(string keysDirectory, IMachineProtector protector)
    {
        var path = Path.Combine(keysDirectory, FileName);
        if (File.Exists(path))
        {
            throw new InvalidOperationException($"A master key already exists at {path}.");
        }

        Directory.CreateDirectory(keysDirectory);
        var key = RandomNumberGenerator.GetBytes(32);
        File.WriteAllBytes(path, protector.Protect(key));
        protector.RestrictFileAccess(path);
        return new MasterKey(key);
    }

    public static MasterKey Load(string keysDirectory, IMachineProtector protector)
    {
        var path = Path.Combine(keysDirectory, FileName);
        if (!File.Exists(path))
        {
            throw new InvalidOperationException($"No master key at {path}. Run Lepide.Admin init.");
        }

        return new MasterKey(protector.Unprotect(File.ReadAllBytes(path)));
    }

    /// <summary>For tests only: a key held in memory.</summary>
    public static MasterKey FromBytes(byte[] key) => key.Length == 32 ? new MasterKey(key) : throw new ArgumentException("Key must be 32 bytes.");

    public byte[] WrapTenantKey(Guid tenantId, byte[] tenantKey) => Aead.Seal(_key, tenantKey, tenantId.ToByteArray());

    public byte[] UnwrapTenantKey(Guid tenantId, byte[] wrapped) => Aead.Open(_key, wrapped, tenantId.ToByteArray());

    public byte[] EncryptInstallationSecret(Guid secretId, byte[] value) => Aead.Seal(_key, value, secretId.ToByteArray());

    public byte[] DecryptInstallationSecret(Guid secretId, byte[] ciphertext) => Aead.Open(_key, ciphertext, secretId.ToByteArray());
}

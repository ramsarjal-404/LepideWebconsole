using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Lepide.Collector.Settings;

public sealed record StoredCommandKey(string KeyId, string PublicKey);

/// <summary>
/// <c>collector.json</c> (core-collection.md §9.1, §9.2): where the server is, the one-time enrolment token until it is used, and after enrolment the
/// collector's ID, tenant, certificate and private key. Held in memory in the clear; on disk the token and the private key are protected.
/// </summary>
public sealed record CollectorSettings
{
    public string ServerUrl { get; init; } = "";

    /// <summary>SHA-256 thumbprint of the server certificate: the only server certificate the collector accepts.</summary>
    public string ServerThumbprint { get; init; } = "";

    public string? EnrolmentToken { get; init; }

    public Guid? CollectorId { get; init; }

    public Guid? TenantId { get; init; }

    public string? CertificatePem { get; init; }

    public string? CaCertificatePem { get; init; }

    public string? PrivateKeyPem { get; init; }

    public IReadOnlyList<StoredCommandKey> CommandKeys { get; init; } = [];

    public int HeartbeatSeconds { get; init; } = 60;

    [JsonIgnore]
    public bool IsEnrolled => CollectorId is not null && CertificatePem is not null && PrivateKeyPem is not null;
}

public interface ISecretProtector
{
    string Protect(string plain);

    string Unprotect(string protectedText);
}

/// <summary>DPAPI with machine scope (§9.2 step 2): the file is useless on any other machine.</summary>
public sealed class DpapiProtector : ISecretProtector
{
    public string Protect(string plain) =>
        Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(plain), null, DataProtectionScope.LocalMachine));

    public string Unprotect(string protectedText) =>
        Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(protectedText), null, DataProtectionScope.LocalMachine));
}

public sealed class CollectorSettingsStore(string path, ISecretProtector protector)
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    public CollectorSettings? Load()
    {
        if (!File.Exists(path))
        {
            return null;
        }

        var stored = JsonSerializer.Deserialize<CollectorSettings>(File.ReadAllText(path), Options)!;
        return stored with
        {
            EnrolmentToken = stored.EnrolmentToken is null ? null : protector.Unprotect(stored.EnrolmentToken),
            PrivateKeyPem = stored.PrivateKeyPem is null ? null : protector.Unprotect(stored.PrivateKeyPem),
        };
    }

    /// <summary>Writes through a temporary file so a crash never leaves half a file.</summary>
    public void Save(CollectorSettings settings)
    {
        var stored = settings with
        {
            EnrolmentToken = settings.EnrolmentToken is null ? null : protector.Protect(settings.EnrolmentToken),
            PrivateKeyPem = settings.PrivateKeyPem is null ? null : protector.Protect(settings.PrivateKeyPem),
        };
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        var temporary = path + ".tmp";
        File.WriteAllText(temporary, JsonSerializer.Serialize(stored, Options));
        File.Move(temporary, path, true);
    }
}

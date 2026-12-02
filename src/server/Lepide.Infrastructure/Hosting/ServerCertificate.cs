using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Lepide.Infrastructure.Security;

namespace Lepide.Infrastructure.Hosting;

/// <summary>
/// The server's TLS certificate (stack §3: the server listens on HTTPS only; self-hosted installs create a self-signed certificate that the
/// administrator can replace). It lives in the keys folder as <c>server-certificate.pfx</c>; the file's password is kept beside it, protected
/// for this machine (<c>server-certificate.pass</c>). To replace it, put another PFX there with its password protected the same way, or let
/// <c>Lepide.Admin</c> do it (M11).
/// </summary>
public static class ServerCertificate
{
    public const string FileName = "server-certificate.pfx";
    public const string PasswordFileName = "server-certificate.pass";

    /// <summary>Loads the certificate, creating a self-signed one for <paramref name="dnsNames"/> on first use.</summary>
    public static X509Certificate2 LoadOrCreate(string keysDirectory, IMachineProtector protector, IReadOnlyList<string> dnsNames, TimeProvider time)
    {
        var pfx = Path.Combine(keysDirectory, FileName);
        var passwordFile = Path.Combine(keysDirectory, PasswordFileName);
        if (!File.Exists(pfx) || !File.Exists(passwordFile))
        {
            Directory.CreateDirectory(keysDirectory);
            var password = RandomText.FromAlphabet(RandomText.Base62, 32);
            using var created = CreateSelfSigned(dnsNames, time.GetUtcNow());
            File.WriteAllBytes(pfx, created.Export(X509ContentType.Pfx, password));
            File.WriteAllText(passwordFile, protector.ProtectString(password));
            protector.RestrictFileAccess(pfx);
            protector.RestrictFileAccess(passwordFile);
        }

        // Not EphemeralKeySet: Windows' TLS stack (Schannel) cannot use an ephemeral private key for a server certificate.
        return X509CertificateLoader.LoadPkcs12FromFile(pfx, protector.UnprotectString(File.ReadAllText(passwordFile).Trim()),
            X509KeyStorageFlags.UserKeySet);
    }

    /// <summary>RSA 2048, SHA-256, server authentication, valid five years, the names as subject alternative names.</summary>
    public static X509Certificate2 CreateSelfSigned(IReadOnlyList<string> dnsNames, DateTimeOffset now)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={dnsNames[0]}, O=Lepide (self-signed)", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        foreach (var name in dnsNames.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            names.AddDnsName(name);
        }

        names.AddIpAddress(System.Net.IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        return request.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(5));
    }
}

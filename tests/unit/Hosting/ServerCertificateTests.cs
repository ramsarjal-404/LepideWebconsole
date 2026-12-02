using System.Security.Cryptography.X509Certificates;
using Lepide.Infrastructure.Hosting;
using Lepide.Infrastructure.Security;

namespace Lepide.Tests.Unit.Hosting;

/// <summary>Stack §3: the self-signed certificate is created once, kept with its password protected, and loaded again unchanged.</summary>
public sealed class ServerCertificateTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "lepide-cert-" + Guid.NewGuid().ToString("N"));

    /// <summary>A stand-in for DPAPI that marks what it protected, so the test can tell the password is not stored as it is.</summary>
    private sealed class MarkingProtector : IMachineProtector
    {
        public byte[] Protect(byte[] plaintext) => [0x7F, .. plaintext.Reverse()];

        public byte[] Unprotect(byte[] protectedBytes) => protectedBytes[0] == 0x7F ? [.. protectedBytes.Skip(1).Reverse()] : throw new InvalidOperationException();

        public void RestrictFileAccess(string path)
        {
        }
    }

    [Fact]
    public void A_self_signed_server_certificate_is_created_once_and_loaded_again()
    {
        var protector = new MarkingProtector();

        using var first = ServerCertificate.LoadOrCreate(_directory, protector, ["lepide.lab.lepide.test", "localhost"], TimeProvider.System);
        using var second = ServerCertificate.LoadOrCreate(_directory, protector, ["other.lab.lepide.test"], TimeProvider.System);

        Assert.Equal(first.Thumbprint, second.Thumbprint);
        Assert.True(first.HasPrivateKey);
        Assert.StartsWith("CN=lepide.lab.lepide.test", first.Subject, StringComparison.Ordinal);
        var names = first.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single().EnumerateDnsNames().ToList();
        Assert.Equal(["lepide.lab.lepide.test", "localhost"], names);
        Assert.Contains(first.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages.Cast<System.Security.Cryptography.Oid>(),
            o => o.Value == "1.3.6.1.5.5.7.3.1");
        Assert.True(first.NotAfter > DateTime.UtcNow.AddYears(4));
        var stored = File.ReadAllText(Path.Combine(_directory, ServerCertificate.PasswordFileName));
        Assert.Throws<System.Security.Cryptography.CryptographicException>(() =>
            X509CertificateLoader.LoadPkcs12FromFile(Path.Combine(_directory, ServerCertificate.FileName), stored));
    }

    public void Dispose()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }
}

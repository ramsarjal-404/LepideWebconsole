using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Lepide.Infrastructure.Configuration;
using Lepide.Infrastructure.Security;

namespace Lepide.Infrastructure.Hosting;

/// <summary>
/// The server's TLS certificate as Kestrel and the collector set-up use it: collectors pin its SHA-256 thumbprint (core-collection.md §9.2
/// item 3, <c>GET /collectors/connection-info</c>). Loaded, or created, once.
/// </summary>
public sealed class ServerIdentity(ServerConfiguration configuration, IMachineProtector protector, TimeProvider time)
{
    private readonly Lazy<X509Certificate2> _certificate = new(() =>
    {
        var host = System.Net.Dns.GetHostEntry(Environment.MachineName).HostName.ToLowerInvariant();
        return ServerCertificate.LoadOrCreate(configuration.KeysDirectory, protector, [host, Environment.MachineName.ToLowerInvariant(), "localhost"], time);
    });

    public X509Certificate2 Certificate => _certificate.Value;

    /// <summary>SHA-256 of the certificate, upper-case hexadecimal.</summary>
    public string Thumbprint => Convert.ToHexString(SHA256.HashData(Certificate.RawData));

    public DateTimeOffset NotAfter => new(Certificate.NotAfter.ToUniversalTime());
}

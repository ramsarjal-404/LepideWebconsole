using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Lepide.Tests.Integration.Infrastructure;

namespace Lepide.Tests.Integration.Collection;

/// <summary>
/// A collector as the server sees it: an RSA 3072 key, a signing request, and its certificate sent as <c>X-Test-Client-Certificate</c>
/// (the in-memory host has no TLS). Talks the collector protocol only.
/// </summary>
public sealed class FakeCollector(ServerFixture server, string host = ServerFixture.HostA) : IDisposable
{
    private readonly HttpClient _http = server.ClientFor(host);

    public RSA Key { get; } = RSA.Create(3072);

    public Guid CollectorId { get; private set; }

    /// <summary>The certificate presented on every call after enrolment; may be replaced to present another.</summary>
    public X509Certificate2? Certificate { get; set; }

    public string CaCertificatePem { get; private set; } = "";

    public string SigningRequest(RSA? key = null) =>
        new CertificateRequest("CN=collector01.lab.lepide.test", key ?? Key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSigningRequestPem();

    public async Task<HttpResponseMessage> EnrolAsync(string token, string? csr = null)
    {
        var response = await _http.PostAsJsonAsync("/collector/v1/enrol", new
        {
            token,
            csr = csr ?? SigningRequest(),
            machine = "collector01.lab.lepide.test",
            version = "1.0.0",
            osVersion = "Windows Server 2022",
            capabilities = new[] { "active_directory" },
            serviceAccount = "NT SERVICE\\LepideCollector",
        });
        if (response.IsSuccessStatusCode)
        {
            var body = await response.Content.ReadFromJsonAsync<JsonElement>();
            CollectorId = body.GetProperty("collectorId").GetGuid();
            CaCertificatePem = body.GetProperty("caCertificate").GetString()!;
            using var issued = X509Certificate2.CreateFromPem(body.GetProperty("certificate").GetString()!);
            Certificate = X509CertificateLoader.LoadCertificate(issued.RawData);
        }

        return response;
    }

    public HttpRequestMessage Request(HttpMethod method, string path, HttpContent? content = null)
    {
        var request = new HttpRequestMessage(method, new Uri("/collector/v1" + path, UriKind.Relative)) { Content = content };
        if (Certificate is not null)
        {
            request.Headers.Add("X-Test-Client-Certificate", Convert.ToBase64String(Certificate.RawData));
        }

        return request;
    }

    public Task<HttpResponseMessage> SendRawAsync(HttpMethod method, string path, HttpContent content) => _http.SendAsync(Request(method, path, content));

    public Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, object? body = null) =>
        _http.SendAsync(Request(method, path, body is null ? (method == HttpMethod.Get ? null : JsonContent.Create(new { })) : JsonContent.Create(body)));

    public Task<HttpResponseMessage> HeartbeatAsync(object? body = null) =>
        SendAsync(HttpMethod.Post, "/heartbeat", body ?? new { version = "1.0.0", capabilities = new[] { "active_directory" }, bufferBytes = 0L, bufferLimitBytes = 10737418240L });

    /// <summary>A certificate for the same subject from a certificate authority the server has never seen.</summary>
    public static X509Certificate2 FromAnotherAuthority(Guid collectorId)
    {
        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var caRequest = new CertificateRequest("CN=Lepide Collector CA", caKey, HashAlgorithmName.SHA256);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        using var key = RSA.Create(3072);
        var request = new CertificateRequest($"CN={collectorId:D}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var signed = request.Create(ca.SubjectName, X509SignatureGenerator.CreateForECDsa(caKey), DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddYears(1), [1, 2, 3, 4]);
        return X509CertificateLoader.LoadCertificate(signed.RawData);
    }

    public void Dispose()
    {
        Key.Dispose();
        Certificate?.Dispose();
        _http.Dispose();
    }
}

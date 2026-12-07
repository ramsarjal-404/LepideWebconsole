using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Lepide.Collector.Settings;
using Lepide.Collector.Transport;

namespace Lepide.Tests.Unit.Collector;

/// <summary>core-collection.md §9.2: the collector side of enrolment, and what it keeps on disk.</summary>
public sealed class EnrolmentTests : IDisposable
{
    private const string Token = "lpe_abc123_0123456789012345678901234567890123456789012";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "collector-" + Guid.NewGuid().ToString("N"));

    public EnrolmentTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, true);

    private CollectorSettingsStore Store() => new(Path.Combine(_dir, "collector.json"), new ReverseProtector());

    private static CollectorSettings Fresh() => new() { ServerUrl = "https://server.example.test", ServerThumbprint = "AA:BB", EnrolmentToken = Token };

    [Fact]
    public void The_token_and_the_private_key_are_protected_on_disk_and_read_back_in_the_clear()
    {
        var store = Store();
        store.Save(Fresh() with { PrivateKeyPem = "-----BEGIN PRIVATE KEY-----SECRETKEY" });

        var text = File.ReadAllText(Path.Combine(_dir, "collector.json"));

        Assert.DoesNotContain(Token, text);
        Assert.DoesNotContain("SECRETKEY", text);
        var loaded = store.Load()!;
        Assert.Equal(Token, loaded.EnrolmentToken);
        Assert.Equal("-----BEGIN PRIVATE KEY-----SECRETKEY", loaded.PrivateKeyPem);
        Assert.Equal("https://server.example.test", loaded.ServerUrl);
    }

    [Fact]
    public void No_file_means_no_settings()
    {
        Assert.Null(Store().Load());
    }

    [Fact]
    public async Task Enrolling_sends_a_valid_request_and_keeps_the_certificate_and_key_but_not_the_token()
    {
        var handler = new Handler(request =>
        {
            var body = JsonNode.Parse(request.Body)!;
            // The signing request must be a PKCS#10 for an RSA 3072-bit key with subject CN=<machine>.
            var csr = CertificateRequest.LoadSigningRequestPem(body["csr"]!.GetValue<string>(), HashAlgorithmName.SHA256);
            Assert.Equal("CN=collector01.corp.example.com", csr.SubjectName.Name);
            using var rsa = csr.PublicKey.GetRSAPublicKey()!;
            Assert.Equal(3072, rsa.KeySize);
            Assert.Equal(Token, body["token"]!.GetValue<string>());
            Assert.Equal("collector01.corp.example.com", body["machine"]!.GetValue<string>());
            return Json(new JsonObject
            {
                ["collectorId"] = "00000000-0000-7000-8000-0000000000c1", ["tenantId"] = "00000000-0000-7000-8000-000000000001",
                ["certificate"] = "CERT-PEM", ["caCertificate"] = "CA-PEM", ["heartbeatSeconds"] = 45,
                ["commandKeys"] = new JsonArray(new JsonObject { ["keyId"] = "ck_1", ["publicKey"] = Convert.ToBase64String(new byte[32]) }),
            });
        });
        var client = new EnrolmentClient(_ => new HttpClient(handler) { BaseAddress = new Uri("https://server.example.test/collector/v1/") });

        var enrolled = await client.EnrolAsync(Fresh(), "collector01.corp.example.com", "1.0.0", "Windows Server 2025", "NT SERVICE\\LepideCollector", CancellationToken.None);

        Assert.Null(enrolled.EnrolmentToken);
        Assert.Equal(Guid.Parse("00000000-0000-7000-8000-0000000000c1"), enrolled.CollectorId);
        Assert.Equal(Guid.Parse("00000000-0000-7000-8000-000000000001"), enrolled.TenantId);
        Assert.Equal("CERT-PEM", enrolled.CertificatePem);
        Assert.Equal(45, enrolled.HeartbeatSeconds);
        Assert.Equal("ck_1", enrolled.CommandKeys.Single().KeyId);
        Assert.Contains("PRIVATE KEY", enrolled.PrivateKeyPem);
        Assert.Equal("/collector/v1/enrol", handler.Requests.Single().Path);
    }

    [Fact]
    public async Task A_refused_token_leaves_the_settings_as_they_were()
    {
        var handler = new Handler(_ => new HttpResponseMessage(HttpStatusCode.Unauthorized));
        var client = new EnrolmentClient(_ => new HttpClient(handler) { BaseAddress = new Uri("https://server.example.test/collector/v1/") });

        await Assert.ThrowsAsync<EnrolmentRefusedException>(() => client.EnrolAsync(Fresh(), "m", "1", "os", "svc", CancellationToken.None));
    }

    [Fact]
    public async Task A_collector_that_holds_a_certificate_ignores_a_new_token()
    {
        var handler = new Handler(_ => throw new InvalidOperationException("must not call the server"));
        var client = new EnrolmentClient(_ => new HttpClient(handler) { BaseAddress = new Uri("https://server.example.test/collector/v1/") });
        var enrolled = Fresh() with { CollectorId = Guid.NewGuid(), CertificatePem = "CERT", PrivateKeyPem = "KEY" };

        var result = await client.EnrolAsync(enrolled, "m", "1", "os", "svc", CancellationToken.None);

        Assert.Same(enrolled, result);
    }

    [Theory]
    [InlineData("AA:BB:CC", "aabbcc", true)]
    [InlineData("aabbcc", "AABBCC", true)]
    [InlineData("aabbcc", "aabbcd", false)]
    [InlineData("", "aabbcc", false)]
    public void The_server_certificate_is_trusted_only_when_its_sha256_thumbprint_matches(string pinned, string actual, bool expected) =>
        Assert.Equal(expected, ServerPinning.Matches(pinned, actual));

    [Fact]
    public void The_identity_comes_from_the_configuration_document()
    {
        var settings = Fresh() with { CollectorId = Guid.NewGuid(), TenantId = Guid.NewGuid() };
        var source = Guid.NewGuid();
        var config = new JsonObject
        {
            ["commandKeys"] = new JsonArray(new JsonObject { ["keyId"] = "ck_2", ["publicKey"] = Convert.ToBase64String(new byte[32]) }),
            ["sources"] = new JsonArray(new JsonObject { ["dataSourceId"] = source.ToString() }),
            ["heartbeatSeconds"] = 60,
        };

        var identity = CollectorIdentityLoader.FromConfig(settings, config);

        Assert.Equal(settings.TenantId, identity.TenantId);
        Assert.Equal(settings.CollectorId, identity.CollectorId);
        Assert.Contains(source, identity.AssignedSources);
        Assert.True(identity.CommandKeys.ContainsKey("ck_2"));
    }

    [Fact]
    public void Without_a_configuration_the_identity_trusts_the_keys_from_enrolment_and_no_source()
    {
        var settings = Fresh() with
        {
            CollectorId = Guid.NewGuid(), TenantId = Guid.NewGuid(), CommandKeys = [new StoredCommandKey("ck_1", Convert.ToBase64String(new byte[32]))],
        };

        var identity = CollectorIdentityLoader.FromSettings(settings);

        Assert.True(identity.CommandKeys.ContainsKey("ck_1"));
        Assert.Empty(identity.AssignedSources);
    }

    private static HttpResponseMessage Json(JsonObject body) => new(HttpStatusCode.OK) { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json") };

    private sealed class ReverseProtector : ISecretProtector
    {
        public string Protect(string plain) => Convert.ToBase64String(Encoding.UTF8.GetBytes(new string(plain.Reverse().ToArray())));

        public string Unprotect(string protectedText) => new(Encoding.UTF8.GetString(Convert.FromBase64String(protectedText)).Reverse().ToArray());
    }

    private sealed class Handler(Func<(string Body, Uri Uri), HttpResponseMessage> reply) : HttpMessageHandler
    {
        public List<(string Body, string Path)> Requests { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);
            Requests.Add((body, request.RequestUri!.AbsolutePath));
            return reply((body, request.RequestUri));
        }
    }
}

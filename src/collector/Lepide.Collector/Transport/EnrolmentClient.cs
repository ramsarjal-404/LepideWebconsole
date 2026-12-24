using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Lepide.Collector.Commands;
using Lepide.Collector.Settings;

namespace Lepide.Collector.Transport;

public sealed class EnrolmentRefusedException(string message) : Exception(message);

/// <summary>core-collection.md §9.2 step 3 and 5: makes the key pair and the signing request, calls <c>POST /enrol</c>, and returns the settings with the certificate in place of the token.</summary>
public sealed class EnrolmentClient(Func<CollectorSettings, HttpClient> clientFor)
{
    public static readonly TimeSpan RetryDelay = TimeSpan.FromMinutes(1);

    /// <summary>
    /// Enrols, and tries again every minute while the server cannot be reached: a freshly installed service is started once, and must not need a
    /// restart because the server was. A refused token is final and is thrown on.
    /// </summary>
    public static async Task<CollectorSettings> RetryAsync(Func<CancellationToken, Task<CollectorSettings>> enrol, Action<Exception> unreachable, TimeProvider time, CancellationToken ct)
    {
        while (true)
        {
            try
            {
                return await enrol(ct);
            }
            catch (Exception e) when (e is HttpRequestException || (e is TaskCanceledException && !ct.IsCancellationRequested))
            {
                unreachable(e);
            }

            await Task.Delay(RetryDelay, time, ct);
        }
    }

    public async Task<CollectorSettings> EnrolAsync(CollectorSettings settings, string machine, string version, string osVersion, string serviceAccount, CancellationToken ct)
    {
        // A machine that already holds a certificate ignores a new token.
        if (settings.IsEnrolled || settings.EnrolmentToken is not { Length: > 0 } token)
        {
            return settings;
        }

        using var rsa = RSA.Create(3072);
        var request = new CertificateRequest($"CN={machine}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var body = new JsonObject
        {
            ["token"] = token,
            ["csr"] = request.CreateSigningRequestPem(),
            ["machine"] = machine,
            ["version"] = version,
            ["osVersion"] = osVersion,
            ["capabilities"] = new JsonArray(CollectorReport.Default.Select(c => (JsonNode)c).ToArray()),
            ["serviceAccount"] = serviceAccount,
        };

        using var http = clientFor(settings);
        using var response = await http.PostAsJsonAsync("enrol", body, ct);
        if (response.StatusCode == HttpStatusCode.Unauthorized)
        {
            throw new EnrolmentRefusedException("The server refused the enrolment token.");
        }

        response.EnsureSuccessStatusCode();
        var reply = (await response.Content.ReadFromJsonAsync<JsonObject>(ct))!;
        return settings with
        {
            EnrolmentToken = null,
            CollectorId = Guid.Parse(reply["collectorId"]!.GetValue<string>()),
            TenantId = Guid.Parse(reply["tenantId"]!.GetValue<string>()),
            CertificatePem = reply["certificate"]!.GetValue<string>(),
            CaCertificatePem = reply["caCertificate"]?.GetValue<string>(),
            PrivateKeyPem = rsa.ExportPkcs8PrivateKeyPem(),
            HeartbeatSeconds = reply["heartbeatSeconds"]?.GetValue<int>() ?? 60,
            CommandKeys = reply["commandKeys"]!.AsArray().Select(k => new StoredCommandKey(k!["keyId"]!.GetValue<string>(), k["publicKey"]!.GetValue<string>())).ToList(),
        };
    }
}

/// <summary>The collector trusts one server certificate: the one whose SHA-256 thumbprint it was installed with (§9.2 step 3, §9.2 item 9).</summary>
public static class ServerPinning
{
    public static bool Matches(string pinned, string actual) =>
        Normalise(pinned).Length > 0 && string.Equals(Normalise(pinned), Normalise(actual), StringComparison.OrdinalIgnoreCase);

    private static string Normalise(string thumbprint) => thumbprint.Replace(":", "", StringComparison.Ordinal).Replace(" ", "", StringComparison.Ordinal);

    /// <summary>An <see cref="HttpClient"/> for <c>{server}/collector/v1/</c> that accepts only the pinned server certificate and, once enrolled, presents the collector's own.</summary>
    public static HttpClient CreateClient(CollectorSettings settings)
    {
        var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (_, certificate, _, _) =>
                certificate is not null && Matches(settings.ServerThumbprint, Convert.ToHexString(SHA256.HashData(certificate.RawData))),
        };
        if (settings.IsEnrolled)
        {
            // A key made from PEM is ephemeral and cannot be used for TLS on Windows until it is exported and imported again.
            using var pem = X509Certificate2.CreateFromPem(settings.CertificatePem!, settings.PrivateKeyPem!);
            handler.ClientCertificates.Add(X509CertificateLoader.LoadPkcs12(pem.Export(X509ContentType.Pfx), null));
        }

        return new HttpClient(handler) { BaseAddress = new Uri(settings.ServerUrl.TrimEnd('/') + "/collector/v1/"), Timeout = TimeSpan.FromSeconds(60) };
    }
}

/// <summary>Who the collector is, for the command checks (§9.3): from the last configuration document, or from enrolment before the first one arrives.</summary>
public static class CollectorIdentityLoader
{
    public static CollectorIdentity FromSettings(CollectorSettings settings) =>
        new(settings.TenantId!.Value, settings.CollectorId!.Value, Keys(settings.CommandKeys.Select(k => (k.KeyId, k.PublicKey))), new HashSet<Guid>());

    public static CollectorIdentity FromConfig(CollectorSettings settings, JsonObject config) => new(
        settings.TenantId!.Value, settings.CollectorId!.Value,
        Keys(config["commandKeys"]!.AsArray().Select(k => (k!["keyId"]!.GetValue<string>(), k["publicKey"]!.GetValue<string>()))),
        config["sources"]!.AsArray().Select(s => Guid.Parse(s!["dataSourceId"]!.GetValue<string>())).ToHashSet());

    private static Dictionary<string, byte[]> Keys(IEnumerable<(string KeyId, string PublicKey)> keys) => keys.ToDictionary(k => k.KeyId, k => Convert.FromBase64String(k.PublicKey));
}

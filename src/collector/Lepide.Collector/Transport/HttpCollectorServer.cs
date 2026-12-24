using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Lepide.Collector.Commands;
using Lepide.Collector.Update;

namespace Lepide.Collector.Transport;

/// <summary>
/// The collector's client of <c>/collector/v1</c> for commands and credentials. The <see cref="HttpClient"/> is built with the collector's client
/// certificate and a base address that ends in <c>/collector/v1/</c>; the private key of the certificate opens the credentials.
/// </summary>
public sealed class HttpCollectorServer(HttpClient http, Func<RSA> privateKey) : ICollectorServer, ICredentialReader, IPackageDownload
{
    public async Task<IReadOnlyList<JsonObject>> PollCommandsAsync(int waitSeconds, CancellationToken ct)
    {
        using var response = await http.GetAsync($"commands?waitSeconds={waitSeconds}", ct);
        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<JsonObject>(ct);
        return body?["commands"] is JsonArray array ? array.OfType<JsonObject>().ToList() : [];
    }

    public async Task PostResultAsync(Guid commandId, CommandOutcome outcome, CancellationToken ct)
    {
        var body = new JsonObject { ["status"] = outcome.Status };
        if (outcome.Status == "refused")
        {
            body["reason"] = outcome.Reason;
        }
        else
        {
            body["result"] = outcome.Result?.DeepClone();
        }

        using var response = await http.PostAsJsonAsync($"commands/{commandId}/result", body, ct);
        response.EnsureSuccessStatusCode();
    }

    public async Task<string?> DownloadPackageAsync(string version, string path, long sizeBytes, CancellationToken ct)
    {
        using var response = await http.GetAsync($"packages/{Uri.EscapeDataString(version)}", HttpCompletionOption.ResponseHeadersRead, ct);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }

        response.EnsureSuccessStatusCode();
        await using var content = await response.Content.ReadAsStreamAsync(ct);
        await using var file = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
        var buffer = new byte[81920];
        for (long total = 0; await content.ReadAsync(buffer, ct) is > 0 and var read;)
        {
            if ((total += read) > sizeBytes)
            {
                throw new IOException("The server sent more than the update command named.");
            }

            await file.WriteAsync(buffer.AsMemory(0, read), ct);
        }

        return response.Headers.TryGetValues("X-Lepide-Package-Signature", out var signature) ? signature.Single() : "";
    }

    /// <summary>Null for the server's one refusal (404): nothing says why, so nothing is retried.</summary>
    public async Task<string?> ReadAsync(Guid commandId, Guid reference, CancellationToken ct)
    {
        using var response = await http.GetAsync($"credentials/{reference}?commandId={commandId}", ct);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }

        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<JsonObject>(ct);
        return body?["credential"] is JsonObject envelope ? CredentialDecryptor.Decrypt(envelope, privateKey()) : null;
    }
}

/// <summary><c>RSA-OAEP-256+A256GCM</c>: the data key is opened with the collector's private key, then the value with AES-GCM. The result lives in memory only.</summary>
public static class CredentialDecryptor
{
    public static string Decrypt(JsonObject envelope, RSA privateKey)
    {
        if (envelope["alg"]?.GetValue<string>() != "RSA-OAEP-256+A256GCM")
        {
            throw new CryptographicException("Unknown credential encryption.");
        }

        var key = privateKey.Decrypt(Convert.FromBase64String(envelope["encryptedKey"]!.GetValue<string>()), RSAEncryptionPadding.OaepSHA256);
        try
        {
            var ciphertext = Convert.FromBase64String(envelope["ciphertext"]!.GetValue<string>());
            var plain = new byte[ciphertext.Length];
            using var aes = new AesGcm(key, 16);
            aes.Decrypt(Convert.FromBase64String(envelope["iv"]!.GetValue<string>()), ciphertext, Convert.FromBase64String(envelope["tag"]!.GetValue<string>()), plain);
            try
            {
                return Encoding.UTF8.GetString(plain);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plain);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }
}

/// <summary>The batch and checkpoint calls of core-collection.md §4.6 and §9.7.2.</summary>
public sealed class HttpBatchTransport(HttpClient http) : IBatchTransport
{
    public async Task<BatchAnswer> SendBatchAsync(byte[] gzipNdjson, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "batches") { Content = new ByteArrayContent(gzipNdjson) };
        request.Headers.ExpectContinue = true;
        request.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/x-ndjson");
        using var response = await http.SendAsync(request, ct);
        return response.StatusCode switch
        {
            HttpStatusCode.OK => BatchAnswer.Accepted,
            HttpStatusCode.Forbidden => BatchAnswer.NotAssigned,
            HttpStatusCode.RequestEntityTooLarge => BatchAnswer.TooLarge,
            _ => BatchAnswer.Retry,
        };
    }

    public async Task PostCheckpointAsync(Guid source, string stream, long throughSequence, JsonObject position, CancellationToken ct)
    {
        using var response = await http.PostAsJsonAsync("checkpoints", new JsonObject
        {
            ["dataSourceId"] = source.ToString(), ["stream"] = stream, ["throughSequence"] = throughSequence, ["position"] = position,
        }, ct);
        response.EnsureSuccessStatusCode();
    }
}

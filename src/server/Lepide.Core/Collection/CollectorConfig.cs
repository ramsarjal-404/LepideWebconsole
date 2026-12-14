using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Core.Settings;
using Lepide.Infrastructure.Collection;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Hosting;
using Lepide.Infrastructure.Tenancy;
using Microsoft.AspNetCore.Http;
using Npgsql;

namespace Lepide.Core.Collection;

/// <summary>
/// §9.3 configuration (built by <see cref="CollectorConfigService"/>): the sources assigned to the collector, their options and the server's checkpoints, the next batch sequence per
/// stream, and each source's credential encrypted to the collector's certificate. <c>If-None-Match</c> with the current entity tag
/// answers 304.
/// </summary>
public static partial class CollectorProtocolEndpoints
{
    public static readonly string[] AllStreams = ["identities", "memberships", "resources", "permissions", "events", "health"];
    public const long DefaultBufferLimitBytes = 10L * 1024 * 1024 * 1024;

    private static async Task<IResult> ConfigAsync(HttpContext http, TenantSession session, CollectorCaller caller, CollectorConfigService configs, ISecretVault vault,
        ControlPlane controlPlane, CancellationToken ct)
    {
        var collectorId = caller.CollectorId!.Value;
        var (document, secrets, etag) = await configs.BuildAsync(collectorId, ct);
        await session.ExecuteAsync("update core.collectors set config_etag = $2 where id = $1 and config_etag is distinct from $2", ct, collectorId, etag);
        if (http.Request.Headers.IfNoneMatch.ToString() == etag)
        {
            http.Response.Headers.ETag = etag;
            return Results.StatusCode(StatusCodes.Status304NotModified);
        }

        if (secrets.Count > 0)
        {
            using var certificate = await CurrentCertificateAsync(controlPlane, caller.Thumbprint!, ct);
            using var rsa = certificate.GetRSAPublicKey()!;
            foreach (var (source, reference) in secrets)
            {
                var value = await vault.RevealAsync(reference, ct);
                if (value is not null)
                {
                    source["credential"] = EncryptTo(rsa, value);
                    CryptographicOperations.ZeroMemory(value);
                }
            }
        }

        document["etag"] = etag;
        http.Response.Headers.ETag = etag;
        return Results.Text(document.ToJsonString(), "application/json");
    }

    private static async Task<X509Certificate2> CurrentCertificateAsync(ControlPlane controlPlane, string thumbprint, CancellationToken ct)
    {
        await using var db = await controlPlane.OpenAsync(ct);
        await using var command = new NpgsqlCommand("select certificate from collector_certificates where thumbprint = $1", db);
        command.Parameters.AddWithValue(thumbprint);
        return X509Certificate2.CreateFromPem((string)(await command.ExecuteScalarAsync(ct))!);
    }

    /// <summary>
    /// <c>RSA-OAEP-256+A256GCM</c>: a fresh 256-bit key encrypts the value with AES-GCM; the key is encrypted with RSA-OAEP (SHA-256) to the
    /// collector's certificate. Only the collector's non-exportable private key can open it.
    /// </summary>
    public static JsonObject EncryptTo(RSA publicKey, byte[] value)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var iv = RandomNumberGenerator.GetBytes(12);
        var ciphertext = new byte[value.Length];
        var tag = new byte[16];
        using (var aes = new AesGcm(key, 16))
        {
            aes.Encrypt(iv, value, ciphertext, tag);
        }

        var encryptedKey = publicKey.Encrypt(key, RSAEncryptionPadding.OaepSHA256);
        CryptographicOperations.ZeroMemory(key);
        return new JsonObject
        {
            ["alg"] = "RSA-OAEP-256+A256GCM",
            ["encryptedKey"] = Convert.ToBase64String(encryptedKey),
            ["iv"] = Convert.ToBase64String(iv),
            ["ciphertext"] = Convert.ToBase64String(ciphertext),
            ["tag"] = Convert.ToBase64String(tag),
        };
    }
}

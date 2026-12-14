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
/// §9.3 configuration: the sources assigned to the collector, their options and the server's checkpoints, the next batch sequence per
/// stream, and each source's credential encrypted to the collector's certificate. <c>If-None-Match</c> with the current entity tag
/// answers 304.
/// </summary>
public static partial class CollectorProtocolEndpoints
{
    public static readonly string[] AllStreams = ["identities", "memberships", "resources", "permissions", "events", "health"];
    public const long DefaultBufferLimitBytes = 10L * 1024 * 1024 * 1024;

    private static async Task<IResult> ConfigAsync(HttpContext http, TenantSession session, CollectorCaller caller, ISettings settings, ISecretVault vault,
        ControlPlane controlPlane, ServerIdentity server, Commands.CommandSigner signer, TenantContext tenant, CancellationToken ct)
    {
        var collectorId = caller.CollectorId!.Value;
        var sources = new JsonArray();
        var secrets = new List<(JsonObject Source, Guid Reference)>();

        await using (var command = await session.CommandAsync(
            """
            select s.id, s.kind, s.status, s.audit_options::text, s.secret_ref, d.dns_name, d.account_upn,
                   coalesce((select json_agg(json_build_object('name', c.name, 'address', coalesce(c.ip_override, c.ip), 'preferred', c.preferred) order by c.name)
                             from core.domain_controllers c where c.data_source_id = s.id and c.included), '[]')::text,
                   coalesce((select json_object_agg(k.stream, k.position) from core.collection_checkpoints k where k.data_source_id = s.id), '{}')::text,
                   coalesce((select json_object_agg(b.stream, b.next) from (select stream, max(sequence) + 1 as next from core.ingestion_batches
                                                                            where data_source_id = s.id group by stream) b), '{}')::text,
                   d.domain_sid, f.host, f.mode, f.account_upn
            from core.data_sources s left join core.directory_domains d on d.data_source_id = s.id left join core.file_servers f on f.data_source_id = s.id
            where s.collector_id = $1
            order by s.id
            """, ct, collectorId))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                var next = JsonNode.Parse(reader.GetString(9))!.AsObject();
                var sequences = new JsonObject();
                foreach (var stream in AllStreams)
                {
                    sequences[stream] = next[stream]?.GetValue<long>() ?? 1;
                }

                var source = new JsonObject
                {
                    ["dataSourceId"] = reader.GetGuid(0).ToString(),
                    ["kind"] = reader.GetString(1),
                    ["state"] = reader.GetString(2) == "stopped" ? "stopped" : "started",
                    ["connection"] = !reader.IsDBNull(11)
                        ? new JsonObject { ["host"] = reader.GetString(11), ["mode"] = reader.GetString(12), ["account"] = reader.IsDBNull(13) ? null : reader.GetString(13) }
                        : reader.IsDBNull(5) ? new JsonObject() : new JsonObject { ["domainName"] = reader.GetString(5), ["account"] = reader.GetString(6), ["domainSid"] = reader.IsDBNull(10) ? null : reader.GetString(10) },
                    ["credential"] = null,
                    // The entity tag leaves the credential out, so a new secret must still change it for the collector to fetch the configuration again.
                    ["credentialVersion"] = reader.IsDBNull(4) ? null : Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(reader.GetString(4))))[..16].ToLowerInvariant(),
                    ["options"] = new JsonObject
                    {
                        ["auditOptions"] = JsonNode.Parse(reader.GetString(3)),
                        ["controllers"] = JsonNode.Parse(reader.GetString(7)),
                        ["filters"] = new JsonObject(),
                    },
                    ["checkpoints"] = JsonNode.Parse(reader.GetString(8)),
                    ["nextSequence"] = sequences,
                    ["modules"] = new JsonObject(),
                };
                if (!reader.IsDBNull(4) && Guid.TryParse(reader.GetString(4), out var reference))
                {
                    secrets.Add((source, reference));
                }

                sources.Add(source);
            }
        }

        var document = new JsonObject
        {
            ["tenantId"] = tenant.TenantId.ToString(),
            ["collectorId"] = collectorId.ToString(),
            ["heartbeatSeconds"] = await settings.GetAsync<int>(CoreSettings.HeartbeatSeconds, ct),
            ["bufferLimitBytes"] = DefaultBufferLimitBytes,
            ["autoUpdate"] = false,
            ["latestVersion"] = ProductVersion.Current,
            ["serverThumbprints"] = new JsonArray(server.Thumbprint),
            ["commandKeys"] = new JsonArray((await signer.PublicKeysAsync(ct)).Select(k => (JsonNode)new JsonObject { ["keyId"] = k.KeyId, ["publicKey"] = k.PublicKey }).ToArray()),
            ["sources"] = sources,
        };

        // The entity tag covers everything except the credentials, which are encrypted afresh on each call.
        var etag = "\"" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(document.ToJsonString())))[..32].ToLowerInvariant() + "\"";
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

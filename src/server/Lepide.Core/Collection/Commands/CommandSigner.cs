using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Audit;
using Lepide.Infrastructure.Data;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Lepide.Core.Collection.Commands;

/// <summary>
/// The tenant's command key (core-collection.md §9.3, core-actions.md §9.6): an Ed25519 key whose private half is a vault secret of purpose
/// <c>command_signing</c>. It signs the RFC 8785 canonical JSON of every envelope field except <c>signature</c>. The key is made on first use.
/// </summary>
public sealed class CommandSigner(TenantSession session, ISecretVault vault, TimeProvider time)
{
    public const string Purpose = "command_signing";

    public static readonly string[] EnvelopeFields = ["id", "kind", "tenantId", "dataSourceId", "collectorId", "issuedAt", "notAfter", "payload", "keyId"];

    /// <summary>Every key a collector may verify with: the current one and any not yet retired.</summary>
    public async Task<IReadOnlyList<CommandKey>> PublicKeysAsync(CancellationToken ct)
    {
        await CurrentAsync(ct);
        var keys = new List<CommandKey>();
        await using var command = await session.CommandAsync("select key_id, public_key from core.command_keys where retired_at is null order by created_at", ct);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            keys.Add(new CommandKey(reader.GetString(0), reader.GetString(1)));
        }

        return keys;
    }

    /// <summary>Fills <c>keyId</c> and <c>signature</c> on an envelope that has the other eight fields.</summary>
    public async Task SignAsync(JsonObject envelope, CancellationToken ct)
    {
        var (keyId, secretRef) = await CurrentAsync(ct);
        var privateKey = await vault.RevealAsync(secretRef, ct) ?? throw new InvalidOperationException("The command signing key is missing from the vault.");
        try
        {
            envelope["keyId"] = keyId;
            envelope["signature"] = Sign(envelope, privateKey);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(privateKey);
        }
    }

    public static string Sign(JsonObject envelope, byte[] privateKey)
    {
        var signer = new Ed25519Signer();
        signer.Init(true, new Ed25519PrivateKeyParameters(privateKey, 0));
        var bytes = SignedBytes(envelope);
        signer.BlockUpdate(bytes, 0, bytes.Length);
        return Convert.ToBase64String(signer.GenerateSignature());
    }

    /// <summary>The collector's check 1 (§9.3): the signature over the nine signed fields, with the key the envelope names.</summary>
    public static bool Verify(JsonObject envelope, IReadOnlyDictionary<string, byte[]> publicKeys)
    {
        if (envelope["keyId"]?.GetValueKind() != System.Text.Json.JsonValueKind.String || envelope["signature"]?.GetValueKind() != System.Text.Json.JsonValueKind.String
            || !publicKeys.TryGetValue(envelope["keyId"]!.GetValue<string>(), out var publicKey))
        {
            return false;
        }

        byte[] signature;
        try
        {
            signature = Convert.FromBase64String(envelope["signature"]!.GetValue<string>());
        }
        catch (FormatException)
        {
            return false;
        }

        var verifier = new Ed25519Signer();
        verifier.Init(false, new Ed25519PublicKeyParameters(publicKey, 0));
        var bytes = SignedBytes(envelope);
        verifier.BlockUpdate(bytes, 0, bytes.Length);
        return verifier.VerifySignature(signature);
    }

    private static byte[] SignedBytes(JsonObject envelope)
    {
        var signed = new JsonObject();
        foreach (var field in EnvelopeFields)
        {
            signed[field] = envelope[field]?.DeepClone();
        }

        return Encoding.UTF8.GetBytes(AuditCanonicalWriter.Canonicalize(signed));
    }

    /// <summary>Envelope times: UTC to the millisecond, so the text rebuilt from the stored row is the text that was signed.</summary>
    public static string FormatTime(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);

    public static DateTimeOffset Truncate(DateTimeOffset value) => new(value.UtcTicks - value.UtcTicks % TimeSpan.TicksPerMillisecond, TimeSpan.Zero);

    private async Task<(string KeyId, Guid SecretRef)> CurrentAsync(CancellationToken ct)
    {
        var current = await ReadCurrentAsync(ct);
        if (current is not null)
        {
            return current.Value;
        }

        var (privateKey, publicKey) = Lepide.Infrastructure.Licensing.LicenceCodec.NewKeyPair();
        var secretRef = await vault.StoreAsync(Purpose, privateKey, ct);
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(privateKey);
        var keyId = "ck_" + Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(8)).ToLowerInvariant();
        var inserted = await session.ExecuteAsync(
            "insert into core.command_keys (key_id, secret_ref, public_key, created_at) values ($1, $2, $3, $4) on conflict do nothing",
            ct, keyId, secretRef, Convert.ToBase64String(publicKey), time.GetUtcNow());
        if (inserted == 0)
        {
            // Another request made the key first: keep theirs.
            await vault.DeleteAsync(secretRef, ct);
            return (await ReadCurrentAsync(ct))!.Value;
        }

        return (keyId, secretRef);
    }

    private async Task<(string, Guid)?> ReadCurrentAsync(CancellationToken ct)
    {
        await using var command = await session.CommandAsync("select key_id, secret_ref from core.command_keys where retired_at is null", ct);
        await using var reader = await command.ExecuteReaderAsync(ct);
        return await reader.ReadAsync(ct) ? (reader.GetString(0), reader.GetGuid(1)) : null;
    }
}

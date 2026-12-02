using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Infrastructure.Audit;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Lepide.Infrastructure.Licensing;

/// <summary>The signed licence document (core.md §9.5).</summary>
public sealed record LicenceDocument(
    int SchemaVersion,
    string LicenceId,
    long Serial,
    string CustomerName,
    string? AccountId,
    string Kind,
    string Deployment,
    Guid? InstallationId,
    Guid? TenantId,
    DateTimeOffset IssuedAt,
    DateTimeOffset ValidFrom,
    DateTimeOffset ValidTo,
    int GraceDays,
    IReadOnlyList<string> Modules,
    IReadOnlyList<string> Features,
    IReadOnlyDictionary<string, long?> Limits);

/// <summary>A licence as carried in a <c>.lic</c> file: the document, the signing key's ID and the Ed25519 signature (base64).</summary>
public sealed record SignedLicence(JsonObject Licence, string KeyId, string Signature)
{
    public string ToFileJson() => new JsonObject { ["licence"] = Licence.DeepClone(), ["keyId"] = KeyId, ["signature"] = Signature }.ToJsonString();
}

/// <summary>A licence that cannot be accepted, with the code and message of core.md §9.5.</summary>
public sealed class LicenceException(string code, string message) : Exception(message)
{
    public string Code { get; } = code;

    public static LicenceException Signature() => new("validation.licence_signature", "This file is not a valid Lepide licence.");
}

/// <summary>Reading, signing and checking the signature of licence files. Ed25519 over the RFC 8785 form of <c>licence</c>.</summary>
public static class LicenceCodec
{
    public static readonly string[] ModuleKeys = ["auditor", "trust", "identify", "protect", "detect", "ai"];
    public static readonly string[] Kinds = ["trial", "poc", "subscription", "development"];

    public static SignedLicence Parse(ReadOnlySpan<byte> file)
    {
        try
        {
            var root = JsonNode.Parse(Encoding.UTF8.GetString(file))!.AsObject();
            return new SignedLicence(root["licence"]!.AsObject().DeepClone().AsObject(), root["keyId"]!.GetValue<string>(), root["signature"]!.GetValue<string>());
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or NullReferenceException or ArgumentException)
        {
            throw LicenceException.Signature();
        }
    }

    private static byte[] SignedBytes(JsonObject licence) => Encoding.UTF8.GetBytes(AuditCanonicalWriter.Canonicalize(licence));

    public static SignedLicence Sign(JsonObject licence, string keyId, byte[] privateKey)
    {
        var signer = new Ed25519Signer();
        signer.Init(true, new Ed25519PrivateKeyParameters(privateKey, 0));
        var bytes = SignedBytes(licence);
        signer.BlockUpdate(bytes, 0, bytes.Length);
        return new SignedLicence(licence, keyId, Convert.ToBase64String(signer.GenerateSignature()));
    }

    public static bool SignatureValid(SignedLicence licence, IReadOnlyDictionary<string, byte[]> publicKeys)
    {
        if (!publicKeys.TryGetValue(licence.KeyId, out var publicKey))
        {
            return false;
        }

        byte[] signature;
        try
        {
            signature = Convert.FromBase64String(licence.Signature);
        }
        catch (FormatException)
        {
            return false;
        }

        var verifier = new Ed25519Signer();
        verifier.Init(false, new Ed25519PublicKeyParameters(publicKey, 0));
        var bytes = SignedBytes(licence.Licence);
        verifier.BlockUpdate(bytes, 0, bytes.Length);
        return verifier.VerifySignature(signature);
    }

    /// <summary>A new Ed25519 key pair: (private, public), 32 bytes each.</summary>
    public static (byte[] Private, byte[] Public) NewKeyPair()
    {
        var privateKey = new Ed25519PrivateKeyParameters(new Org.BouncyCastle.Security.SecureRandom());
        return (privateKey.GetEncoded(), privateKey.GeneratePublicKey().GetEncoded());
    }

    public static byte[] PublicKeyOf(byte[] privateKey) => new Ed25519PrivateKeyParameters(privateKey, 0).GeneratePublicKey().GetEncoded();

    /// <summary>Reads the document's fields; anything missing or of the wrong type makes the file invalid.</summary>
    public static LicenceDocument Read(JsonObject o)
    {
        try
        {
            static DateTimeOffset Time(JsonNode? n) => DateTimeOffset.Parse(n!.GetValue<string>(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
            static Guid? OptionalGuid(JsonNode? n) => n is null ? null : Guid.Parse(n.GetValue<string>());
            var customer = o["customer"]!.AsObject();
            var limits = new Dictionary<string, long?>(StringComparer.Ordinal);
            foreach (var (metric, value) in o["limits"]?.AsObject() ?? [])
            {
                limits[metric] = value is null ? null : value.GetValue<long>();
            }

            var document = new LicenceDocument(
                o["schemaVersion"]!.GetValue<int>(),
                o["licenceId"]!.GetValue<string>(),
                o["serial"]!.GetValue<long>(),
                customer["name"]!.GetValue<string>(),
                customer["accountId"]?.GetValue<string>(),
                o["kind"]!.GetValue<string>(),
                o["deployment"]!.GetValue<string>(),
                OptionalGuid(o["installationId"]),
                OptionalGuid(o["tenantId"]),
                Time(o["issuedAt"]),
                Time(o["validFrom"]),
                Time(o["validTo"]),
                o["graceDays"]?.GetValue<int>() ?? 30,
                o["modules"]!.AsArray().Select(m => m!.GetValue<string>()).ToList(),
                (o["features"]?.AsArray() ?? []).Select(f => f!.GetValue<string>()).ToList(),
                limits);
            if (document.LicenceId.Length is 0 or > 64 || !Kinds.Contains(document.Kind) || document.Modules.Any(m => !ModuleKeys.Contains(m))
                || document.Deployment is not ("self_hosted" or "saas" or "any") || document.ValidTo < document.ValidFrom)
            {
                throw LicenceException.Signature();
            }

            return document;
        }
        catch (Exception e) when (e is not LicenceException)
        {
            throw LicenceException.Signature();
        }
    }

    /// <summary>Builds a document (used by Lepide.LicenceIssuer and by tests).</summary>
    public static JsonObject Build(LicenceDocument d)
    {
        static string T(DateTimeOffset t) => t.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
        var limits = new JsonObject();
        foreach (var (metric, value) in d.Limits)
        {
            limits[metric] = value;
        }

        return new JsonObject
        {
            ["schemaVersion"] = d.SchemaVersion,
            ["licenceId"] = d.LicenceId,
            ["serial"] = d.Serial,
            ["customer"] = new JsonObject { ["name"] = d.CustomerName, ["accountId"] = d.AccountId },
            ["kind"] = d.Kind,
            ["deployment"] = d.Deployment,
            ["installationId"] = d.InstallationId?.ToString(),
            ["tenantId"] = d.TenantId?.ToString(),
            ["issuedAt"] = T(d.IssuedAt),
            ["validFrom"] = T(d.ValidFrom),
            ["validTo"] = T(d.ValidTo),
            ["graceDays"] = d.GraceDays,
            ["modules"] = new JsonArray(d.Modules.Select(m => (JsonNode)m!).ToArray()),
            ["features"] = new JsonArray(d.Features.Select(f => (JsonNode)f!).ToArray()),
            ["limits"] = limits,
        };
    }
}

/// <summary>What the licence must match on this server.</summary>
public sealed record LicenceCheckContext(DateTimeOffset Now, Guid InstallationId, Guid TenantId, string Deployment, bool AllowDevelopment,
    LicenceDocument? Active);

/// <summary>
/// The checks every provider's licence goes through (core.md §9.5): signature and known key, schema version, kind (a development licence only
/// in a build that carries the development licence key), deployment, installation, tenant, start date and the serial rule.
/// </summary>
public static class LicenceVerifier
{
    public static LicenceDocument Verify(SignedLicence licence, IReadOnlyDictionary<string, byte[]> publicKeys, LicenceCheckContext context)
    {
        if (!LicenceCodec.SignatureValid(licence, publicKeys))
        {
            throw LicenceException.Signature();
        }

        var document = LicenceCodec.Read(licence.Licence);
        if (document.SchemaVersion != 1 || (document.Kind == "development" && !context.AllowDevelopment))
        {
            throw LicenceException.Signature();
        }

        if (document.Deployment != "any" && document.Deployment != context.Deployment)
        {
            throw new LicenceException("validation.licence_deployment", "This licence is for a different deployment type.");
        }

        if ((document.InstallationId is { } installation && installation != context.InstallationId)
            || (document.TenantId is { } tenant && tenant != context.TenantId))
        {
            throw new LicenceException("validation.licence_installation", "This licence was issued for a different installation.");
        }

        if (document.ValidFrom > context.Now)
        {
            throw new LicenceException("validation.licence_not_yet_valid",
                $"This licence starts on {document.ValidFrom.ToString("d MMM yyyy", CultureInfo.GetCultureInfo("en-GB"))}.");
        }

        if (context.Active is { } active && active.LicenceId == document.LicenceId && document.Serial <= active.Serial)
        {
            throw new LicenceException("validation.licence_superseded", "A newer version of this licence is already active.");
        }

        return document;
    }
}

/// <summary>A licence's status on a date (core.md §9.5): none, active, expiring (30 days or fewer left), grace, expired.</summary>
public sealed record LicenceStatus(string Status, DateTimeOffset? GraceEndsOn, int? DaysRemaining)
{
    /// <summary><c>IEntitlements.GetState()</c>: none, active and expiring all answer active.</summary>
    public string State => Status is "grace" or "expired" ? Status : "active";

    public static LicenceStatus Of(LicenceDocument? licence, DateTimeOffset now)
    {
        if (licence is null)
        {
            return new LicenceStatus("none", null, null);
        }

        var graceEnds = licence.ValidTo.AddDays(licence.GraceDays);
        var days = (int)Math.Ceiling((licence.ValidTo - now).TotalDays);
        var status = now <= licence.ValidTo
            ? (licence.ValidTo - now <= TimeSpan.FromDays(30) ? "expiring" : "active")
            : now <= graceEnds ? "grace" : "expired";
        return new LicenceStatus(status, graceEnds, Math.Max(days, 0));
    }
}

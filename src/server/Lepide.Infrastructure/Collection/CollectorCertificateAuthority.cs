using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Lepide.Infrastructure.Security;
using Lepide.Infrastructure.Tenancy;
using Npgsql;

namespace Lepide.Infrastructure.Collection;

/// <summary>A collector certificate as the control plane records it.</summary>
public sealed record CollectorCertificateRecord(Guid CollectorId, Guid TenantId, string Thumbprint, DateTimeOffset NotAfter, DateTimeOffset? RevokedAt);

/// <summary>An issued collector certificate (PEM) with the authority's own certificate.</summary>
public sealed record IssuedCertificate(string CertificatePem, string CaCertificatePem, string Thumbprint, DateTimeOffset NotAfter);

/// <summary>
/// The installation's private certificate authority for collector certificates (core-collection.md §3.3, §9.2). Created once per
/// installation, valid 10 years; its private key is an installation secret encrypted with the master key. Issues client certificates
/// (subject <c>CN=&lt;collector ID&gt;</c>, client authentication, valid 1 year) and maps a presented certificate to its collector and tenant.
/// </summary>
public sealed class CollectorCertificateAuthority(ControlPlane controlPlane, MasterKey masterKey, TimeProvider time)
{
    public const int MinimumRsaBits = 3072;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private (X509Certificate2 Certificate, ECDsa Key)? _loaded;

    /// <summary>The authority's certificate and key, created on first use (the installer creates it at install).</summary>
    public async Task<(X509Certificate2 Certificate, ECDsa Key)> GetAsync(CancellationToken ct)
    {
        if (_loaded is { } loaded)
        {
            return loaded;
        }

        await _gate.WaitAsync(ct);
        try
        {
            _loaded ??= await LoadOrCreateAsync(ct);
            return _loaded.Value;
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<(X509Certificate2, ECDsa)> LoadOrCreateAsync(CancellationToken ct)
    {
        await using var db = await controlPlane.OpenAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);
        // One authority per installation, even when two servers start together.
        await using (var lockCommand = new NpgsqlCommand("select pg_advisory_xact_lock(hashtextextended('lepide.collector_ca', 0))", db, tx))
        {
            await lockCommand.ExecuteNonQueryAsync(ct);
        }

        await using (var read = new NpgsqlCommand(
            """
            select c.certificate, s.id, s.ciphertext from collector_ca c join installation_secrets s on s.id = c.private_key_secret_ref::uuid
            order by c.created_at desc limit 1
            """, db, tx))
        await using (var reader = await read.ExecuteReaderAsync(ct))
        {
            if (await reader.ReadAsync(ct))
            {
                var pem = reader.GetString(0);
                var keyBytes = masterKey.DecryptInstallationSecret(reader.GetGuid(1), (byte[])reader[2]);
                var key = ECDsa.Create();
                key.ImportPkcs8PrivateKey(keyBytes, out _);
                return (X509Certificate2.CreateFromPem(pem), key);
            }
        }

        var now = time.GetUtcNow();
        var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var request = new CertificateRequest("CN=Lepide Collector CA", caKey, HashAlgorithmName.SHA384);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        using var created = request.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(10));
        var caPem = created.ExportCertificatePem();

        var secretId = Guid.CreateVersion7(now);
        await using (var insertSecret = new NpgsqlCommand(
            "insert into installation_secrets (id, purpose, ciphertext, key_version, created_at) values ($1, 'collector_ca_key', $2, 1, $3)", db, tx))
        {
            insertSecret.Parameters.AddWithValue(secretId);
            insertSecret.Parameters.AddWithValue(masterKey.EncryptInstallationSecret(secretId, caKey.ExportPkcs8PrivateKey()));
            insertSecret.Parameters.AddWithValue(now);
            await insertSecret.ExecuteNonQueryAsync(ct);
        }

        await using (var insertCa = new NpgsqlCommand(
            "insert into collector_ca (id, certificate, private_key_secret_ref, not_after, created_at) values ($1, $2, $3, $4, $5)", db, tx))
        {
            insertCa.Parameters.AddWithValue(Guid.CreateVersion7(now));
            insertCa.Parameters.AddWithValue(caPem);
            insertCa.Parameters.AddWithValue(secretId.ToString());
            insertCa.Parameters.AddWithValue(created.NotAfter.ToUniversalTime());
            insertCa.Parameters.AddWithValue(now);
            await insertCa.ExecuteNonQueryAsync(ct);
        }

        await tx.CommitAsync(ct);
        return (X509Certificate2.CreateFromPem(caPem), caKey);
    }

    /// <summary>
    /// Signs a PKCS#10 request (PEM or base64 DER) for <paramref name="collectorId"/>. Only the public key is taken from the request: the
    /// subject, usage and validity are the authority's. Throws <see cref="CryptographicException"/> for a request that is unreadable,
    /// not self-signed correctly, or whose key is not RSA of at least 3072 bits.
    /// </summary>
    public async Task<IssuedCertificate> IssueAsync(Guid tenantId, Guid collectorId, string signingRequest, NpgsqlConnection? control, CancellationToken ct)
    {
        var (caCertificate, caKey) = await GetAsync(ct);
        var request = ReadRequest(signingRequest);
        using var rsa = request.PublicKey.GetRSAPublicKey() ?? throw new CryptographicException("The signing request's key is not RSA.");
        if (rsa.KeySize < MinimumRsaBits)
        {
            throw new CryptographicException($"The signing request's key has {rsa.KeySize} bits; {MinimumRsaBits} are required.");
        }

        var now = time.GetUtcNow();
        var issued = new CertificateRequest(new X500DistinguishedName($"CN={collectorId:D}"), request.PublicKey, HashAlgorithmName.SHA384);
        issued.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        issued.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        issued.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], true));
        issued.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(caCertificate, true, false));
        var notAfter = now.AddYears(1);
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        var generator = X509SignatureGenerator.CreateForECDsa(caKey);
        using var certificate = issued.Create(caCertificate.SubjectName, generator, now.AddMinutes(-5), notAfter, serial);
        var thumbprint = Thumbprint(certificate);

        var own = control is null;
        var db = control ?? await controlPlane.OpenAsync(ct);
        try
        {
            await using var insert = new NpgsqlCommand(
                """
                insert into collector_certificates (id, collector_id, tenant_id, thumbprint, not_after, certificate, created_at)
                values ($1, $2, $3, $4, $5, $6, $7)
                """, db);
            insert.Parameters.AddWithValue(Guid.CreateVersion7(now));
            insert.Parameters.AddWithValue(collectorId);
            insert.Parameters.AddWithValue(tenantId);
            insert.Parameters.AddWithValue(thumbprint);
            insert.Parameters.AddWithValue(new DateTimeOffset(certificate.NotAfter.ToUniversalTime()));
            insert.Parameters.AddWithValue(certificate.ExportCertificatePem());
            insert.Parameters.AddWithValue(now);
            await insert.ExecuteNonQueryAsync(ct);
        }
        finally
        {
            if (own)
            {
                await db.DisposeAsync();
            }
        }

        return new IssuedCertificate(certificate.ExportCertificatePem(), caCertificate.ExportCertificatePem(), thumbprint,
            new DateTimeOffset(certificate.NotAfter.ToUniversalTime()));
    }

    private static CertificateRequest ReadRequest(string text)
    {
        var trimmed = text.Trim();
        try
        {
            return trimmed.StartsWith("-----BEGIN", StringComparison.Ordinal)
                ? CertificateRequest.LoadSigningRequestPem(trimmed, HashAlgorithmName.SHA384, CertificateRequestLoadOptions.Default)
                : CertificateRequest.LoadSigningRequest(Convert.FromBase64String(trimmed), HashAlgorithmName.SHA384, CertificateRequestLoadOptions.Default);
        }
        catch (FormatException e)
        {
            throw new CryptographicException("The signing request is not readable.", e);
        }
    }

    /// <summary>The SHA-256 thumbprint, upper-case hexadecimal.</summary>
    public static string Thumbprint(X509Certificate2 certificate) => Convert.ToHexString(SHA256.HashData(certificate.RawData));

    /// <summary>
    /// The collector a presented certificate belongs to, when it chains to this authority and is on record; otherwise null. Revoked and
    /// expired certificates are returned with their state, for the caller to refuse with the right code.
    /// </summary>
    public async Task<CollectorCertificateRecord?> IdentifyAsync(X509Certificate2 presented, CancellationToken ct)
    {
        var (caCertificate, _) = await GetAsync(ct);
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(caCertificate);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationTime = time.GetUtcNow().UtcDateTime;
        // Expiry is judged against the record below, with the server's clock; the chain check proves who issued it.
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.IgnoreNotTimeValid;
        if (!chain.Build(presented))
        {
            return null;
        }

        await using var db = await controlPlane.OpenAsync(ct);
        await using var command = new NpgsqlCommand(
            "select collector_id, tenant_id, thumbprint, not_after, revoked_at from collector_certificates where thumbprint = $1", db);
        command.Parameters.AddWithValue(Thumbprint(presented));
        await using var reader = await command.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            return null;
        }

        return new CollectorCertificateRecord(reader.GetGuid(0), reader.GetGuid(1), reader.GetString(2), reader.GetFieldValue<DateTimeOffset>(3),
            reader.IsDBNull(4) ? null : reader.GetFieldValue<DateTimeOffset>(4));
    }
}

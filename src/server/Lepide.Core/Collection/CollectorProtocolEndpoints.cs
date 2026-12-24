using System.Security.Cryptography;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Collection;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Tenancy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Lepide.Core.Collection;

public sealed record EnrolRequest(string? Token, string? Csr, string? Machine, string? Version, string? OsVersion, string[]? Capabilities, string? ServiceAccount);

public sealed record CommandKey(string KeyId, string PublicKey);

public sealed record EnrolResponse(Guid CollectorId, string Certificate, string CaCertificate, IReadOnlyList<CommandKey> CommandKeys, int HeartbeatSeconds, Guid TenantId);

/// <summary>The collector protocol (API §4, core-collection.md §4.6, §9.2, §9.3), under <c>/collector/v1</c>.</summary>
public static partial class CollectorProtocolEndpoints
{
    public const int HeartbeatSeconds = 60;

    public static void Map(IEndpointRouteBuilder collector)
    {
        collector.MapPost("/enrol", EnrolAsync).AllowAnonymousAccess();
        MapRunning(collector);
    }

    static partial void MapRunning(IEndpointRouteBuilder collector);

    /// <summary>
    /// <c>lpe_&lt;shortId&gt;_&lt;secret&gt;</c>: the secret is 43 base64url characters and may itself contain <c>_</c>, so only the first two
    /// separators count.
    /// </summary>
    public static bool TryParseToken(string token, out string shortId)
    {
        var parts = token.Split('_', 3);
        shortId = parts.Length == 3 ? parts[1] : "";
        return parts.Length == 3 && parts[0] == "lpe" && parts[1].Length > 0 && parts[2].Length == 43
            && parts[2].All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
    }

    private static IResult InvalidToken() => ApiProblem.Create(StatusCodes.Status401Unauthorized, "auth.enrolment_token_invalid", "Enrolment refused",
        "The enrolment token is not valid. Create a new token in the console.");

    /// <summary>
    /// §9.2 item 4. The token must carry this host's tenant's short ID and match an unused, unexpired token of that tenant; every other case
    /// is the same 401. Signs the collector's certificate and marks the token used in one tenant transaction.
    /// </summary>
    private static async Task<IResult> EnrolAsync(EnrolRequest body, TenantSession session, TenantContext tenant, CollectorCertificateAuthority authority,
        TimeProvider time, Commands.CommandSigner signer, CollectorConfigService configs, ISecretVault vault, CancellationToken ct)
    {
        var token = body.Token ?? "";
        if (!TryParseToken(token, out var shortId) || shortId != tenant.Tenant.ShortId)
        {
            return InvalidToken();
        }

        if (string.IsNullOrWhiteSpace(body.Csr) || string.IsNullOrWhiteSpace(body.Machine) || body.Machine.Length > 255 || (body.Version?.Length ?? 0) > 50)
        {
            return AccessDataValidation();
        }

        var now = time.GetUtcNow();
        await session.BeginAsync(ct);
        await using (var find = await session.CommandAsync(
            """
            select t.id, t.collector_id, t.data_source_id, c.name from core.collector_enrolment_tokens t join core.collectors c on c.id = t.collector_id
            where t.token_hash = $1 and t.used_at is null and t.expires_at > $2 and c.status = 'pending'
            for update of t, c
            """, ct, CollectorsEndpoints.HashToken(token), now))
        await using (var reader = await find.ExecuteReaderAsync(ct))
        {
            if (!await reader.ReadAsync(ct))
            {
                await reader.DisposeAsync();
                await session.RollbackAsync(ct);
                return InvalidToken();
            }

            var (tokenId, collectorId, sourceId, name) = (reader.GetGuid(0), reader.GetGuid(1), reader.IsDBNull(2) ? (Guid?)null : reader.GetGuid(2), reader.GetString(3));
            await reader.DisposeAsync();

            IssuedCertificate issued;
            try
            {
                issued = await authority.IssueAsync(tenant.TenantId, collectorId, body.Csr, null, ct);
            }
            catch (CryptographicException)
            {
                await session.RollbackAsync(ct);
                return AccessDataValidation("csr", "The certificate signing request is not valid.");
            }

            await session.ExecuteAsync("update core.collector_enrolment_tokens set used_at = $2 where id = $1", ct, tokenId, now);
            await session.ExecuteAsync(
                """
                update core.collectors set machine = $2, version = $3, os_version = $4, capabilities = $5, service_account = $6, enrolled_at = $7,
                    updated_at = $7, row_version = row_version + 1
                where id = $1
                """, ct, collectorId, body.Machine.Trim(), body.Version, body.OsVersion, body.Capabilities ?? [], body.ServiceAccount, now);
            string? replacedSecret = null;
            if (sourceId is { } source)
            {
                // A file server read remotely until now: its account is no longer needed, and the collector that read it lets go of it.
                var before = (await session.ScalarAsync<string>("select coalesce(collector_id::text, '') || '|' || coalesce(secret_ref, '') from core.data_sources where id = $1 for update",
                    ct, source))!.Split('|');
                replacedSecret = before[1];
                await session.ExecuteAsync(
                    """
                    update core.data_sources set collector_id = $2, secret_ref = null, collector_state = null, collector_state_detail = null, unreachable_beats = 0,
                        updated_at = $3, version = version + 1,
                        status_detail = case when status_detail = $4 then null else status_detail end
                    where id = $1
                    """, ct, source, collectorId, now, DataSources.DataSourcesEndpoints.WaitingForCollector);
                await session.ExecuteAsync(
                    "update core.file_servers set agent_status = 'installed', agent_status_detail = null, installed_collector_id = $2, mode = 'local', account_upn = null where data_source_id = $1",
                    ct, source, collectorId);
                await configs.RefreshForSourceAsync(source, Guid.TryParse(before[0], out var previous) ? previous : null, ct);
            }

            session.Append(new AuditEntry("core.collector.enrolled", $"Collector {name} on {body.Machine.Trim()} enrolled", TargetKind: "collector",
                TargetId: collectorId.ToString(), TargetName: name, Actor: AuditActor.Service("Collector")));
            session.Publish("core.collector.status_changed.v1", new { collectorId, status = "pending", enrolled = true }, "collector", collectorId.ToString());
            await session.CommitAsync(ct);
            if (Guid.TryParse(replacedSecret, out var secret))
            {
                await vault.DeleteAsync(secret, ct);
            }

            return Results.Ok(new EnrolResponse(collectorId, issued.CertificatePem, issued.CaCertificatePem, await signer.PublicKeysAsync(ct), HeartbeatSeconds, tenant.TenantId));
        }
    }

    private static IResult AccessDataValidation(string field = "machine", string message = "Send the machine name, version and signing request.") =>
        Lepide.Core.Access.AccessData.Validation(field, message);
}

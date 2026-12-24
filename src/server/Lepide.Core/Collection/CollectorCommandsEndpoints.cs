using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Core.Collection.Commands;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Collection;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Tenancy;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace Lepide.Core.Collection;

public sealed record CommandResultRequest(string? Status, JsonElement? Result, string? Reason);

/// <summary>
/// §9.3 commands and §4.6 credentials: <c>GET /commands</c> (30-second long poll, at most 10, marks them delivered),
/// <c>POST /commands/{id}/result</c>, and <c>GET /credentials/{reference}?commandId=</c> (released once, to the command's collector).
/// </summary>
public static partial class CollectorProtocolEndpoints
{
    public const int MaxCommandsPerPoll = 10;
    public const int LongPollSeconds = 30;

    /// <summary>The vault purpose of a remediation account's secret (core-actions.md): released only for <c>action_step</c> and <c>action_account_test</c>.</summary>
    public const string WriteCredentialPurpose = "data_source_write";

    private static async Task<IResult> CommandsAsync(TenantSession session, TenantContext tenant, CollectorCaller caller, TimeProvider time,
        [FromQuery] int? waitSeconds, CancellationToken ct)
    {
        var collectorId = caller.CollectorId!.Value;
        var wait = TimeSpan.FromSeconds(Math.Clamp(waitSeconds ?? LongPollSeconds, 0, LongPollSeconds));
        var waited = Stopwatch.StartNew();
        while (true)
        {
            var now = time.GetUtcNow();
            await session.ExecuteAsync(
                "update core.collector_commands set status = 'expired' where collector_id = $1 and status = 'queued' and not_after <= $2", ct, collectorId, now);
            var commands = new List<(DateTimeOffset Issued, JsonObject Envelope)>();
            await using (var claim = await session.CommandAsync(
                """
                update core.collector_commands set status = 'delivered', delivered_at = $2
                where id in (select id from core.collector_commands where collector_id = $1 and status = 'queued' and not_after > $2
                             order by issued_at limit $3 for update skip locked)
                returning id, kind, data_source_id, issued_at, not_after, payload::text, key_id, signature
                """, ct, collectorId, now, MaxCommandsPerPoll))
            await using (var reader = await claim.ExecuteReaderAsync(ct))
            {
                while (await reader.ReadAsync(ct))
                {
                    var issued = reader.GetFieldValue<DateTimeOffset>(3);
                    commands.Add((issued, new JsonObject
                    {
                        ["id"] = reader.GetGuid(0).ToString(),
                        ["kind"] = reader.GetString(1),
                        ["tenantId"] = tenant.TenantId.ToString(),
                        ["dataSourceId"] = reader.IsDBNull(2) ? null : reader.GetGuid(2).ToString(),
                        ["collectorId"] = collectorId.ToString(),
                        ["issuedAt"] = CommandSigner.FormatTime(issued),
                        ["notAfter"] = CommandSigner.FormatTime(reader.GetFieldValue<DateTimeOffset>(4)),
                        ["payload"] = JsonNode.Parse(reader.GetString(5)),
                        ["keyId"] = reader.GetString(6),
                        ["signature"] = reader.GetString(7),
                    }));
                }
            }

            if (commands.Count > 0 || waited.Elapsed >= wait)
            {
                var items = new JsonArray(commands.OrderBy(c => c.Issued).Select(c => (JsonNode)c.Envelope).ToArray());
                return Results.Text(new JsonObject { ["commands"] = items }.ToJsonString(), "application/json");
            }

            try
            {
                await Task.Delay(TimeSpan.FromMilliseconds(500), ct);
            }
            catch (OperationCanceledException)
            {
                return Results.Text("""{"commands":[]}""", "application/json");
            }
        }
    }

    private static async Task<IResult> CommandResultAsync(Guid id, CommandResultRequest body, TenantSession session, CollectorCaller caller, CollectorUpdates updates,
        TimeProvider time, CancellationToken ct)
    {
        var collectorId = caller.CollectorId!.Value;
        if (body.Status is not ("completed" or "failed" or "refused"))
        {
            return Lepide.Core.Access.AccessData.Validation("status", "Send completed, failed or refused.");
        }

        var result = body.Status == "refused"
            ? new JsonObject { ["refused"] = true, ["reason"] = body.Reason ?? "" }.ToJsonString()
            : body.Result is { } r ? r.GetRawText() : "null";
        await session.BeginAsync(ct);
        var kind = await session.ScalarAsync<string>(
            """
            update core.collector_commands set status = $3, result = $4::jsonb, completed_at = $5
            where id = $1 and collector_id = $2 and status in ('delivered', 'expired')
            returning kind
            """, ct, id, collectorId, body.Status == "completed" ? "completed" : "failed", result, time.GetUtcNow());
        if (kind == "update" && body.Status != "completed")
        {
            // §9.5: the collector did not start installing. A completed command means only that it did; the heartbeat says how that ended.
            await updates.FailAsync(collectorId, body.Result is { ValueKind: JsonValueKind.Object } failed && failed.TryGetProperty("reason", out var reason) ? reason.ToString() : null, ct);
        }

        await session.CommitAsync(ct);
        if (kind is null)
        {
            // A result sent again for a command that already has one is accepted and changes nothing; anything else is not this collector's.
            var status = await session.ScalarAsync<string>("select status from core.collector_commands where id = $1 and collector_id = $2", ct, id, collectorId);
            if (status is not ("completed" or "failed"))
            {
                return NotFound();
            }
        }

        return Results.NoContent();
    }

    /// <summary>
    /// §4.6. One read, by the collector the command was issued to, while the command is delivered and before its <c>notAfter</c>, for the
    /// reference that command names. A write credential only for <c>action_step</c> and <c>action_account_test</c>. Every refusal is the same 404.
    /// </summary>
    private static async Task<IResult> CredentialAsync(string reference, [FromQuery] Guid? commandId, TenantSession session, CollectorCaller caller,
        ISecretVault vault, ControlPlane controlPlane, TimeProvider time, CancellationToken ct)
    {
        if (commandId is null || !Guid.TryParse(reference, out var secretRef))
        {
            return NotFound();
        }

        var now = time.GetUtcNow();
        await session.BeginAsync(ct);
        var kind = await session.ScalarAsync<string>(
            """
            update core.collector_commands set credential_released_at = $4
            where id = $1 and collector_id = $2 and credential_ref = $3 and status = 'delivered' and not_after > $4 and credential_released_at is null
            returning kind
            """, ct, commandId.Value, caller.CollectorId!.Value, secretRef, now);
        var purpose = kind is null ? null : await session.ScalarAsync<string>("select purpose from core.secrets where id = $1", ct, secretRef);
        if (kind is null || purpose is null || (purpose == WriteCredentialPurpose && kind is not ("action_step" or "action_account_test")))
        {
            await session.RollbackAsync(ct);
            return NotFound();
        }

        var value = await vault.RevealAsync(secretRef, ct);
        if (value is null)
        {
            await session.RollbackAsync(ct);
            return NotFound();
        }

        JsonObject encrypted;
        try
        {
            using var certificate = await CurrentCertificateAsync(controlPlane, caller.Thumbprint!, ct);
            using var rsa = certificate.GetRSAPublicKey()!;
            encrypted = EncryptTo(rsa, value);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(value);
        }

        await session.CommitAsync(ct);
        return Results.Text(new JsonObject { ["credential"] = encrypted }.ToJsonString(), "application/json");
    }

    private static IResult NotFound() => ApiProblem.Create(StatusCodes.Status404NotFound, "not_found.command", "Not found", "There is nothing to read for this command.");
}

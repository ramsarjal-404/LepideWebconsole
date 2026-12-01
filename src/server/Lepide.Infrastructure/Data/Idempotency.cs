using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Security;
using Microsoft.AspNetCore.Http;

namespace Lepide.Infrastructure.Data;

/// <summary>What a request's <c>Idempotency-Key</c> means for it (core.md §9.11, API §1.5).</summary>
public abstract record IdempotencyCheck
{
    /// <summary>No key was sent: the request runs as usual.</summary>
    public sealed record None : IdempotencyCheck;

    /// <summary>First use of the key: run the request, then call <see cref="IdempotencyStore.CompleteAsync"/> in the same transaction.</summary>
    public sealed record First : IdempotencyCheck;

    /// <summary>A repeat of a completed request: answer with the resource as it is now, without any secret.</summary>
    public sealed record Replay(string ResourceKind, string ResourceId) : IdempotencyCheck;

    /// <summary>A repeat that cannot be answered: the key was used for another request, or the first is still running.</summary>
    public sealed record Refused(IResult Answer) : IdempotencyCheck;
}

/// <summary>
/// <c>core.idempotency_keys</c>: unique per caller and key, kept 24 hours. The row is written in the request's own transaction, so a request
/// that fails leaves no row, and a second request with the same key waits on the first one's row and then sees it completed.
/// </summary>
public sealed class IdempotencyStore(TenantSession session, Caller caller, TimeProvider time)
{
    public const string Header = "Idempotency-Key";
    private const string ReplayItem = "lepide.idempotent_replay";
    private static readonly TimeSpan Life = TimeSpan.FromHours(24);
    private string? _key;

    /// <summary>True when the request was answered from an earlier one: it changed nothing, so the audit-entry rule does not apply.</summary>
    public static bool IsReplay(HttpContext http) => http.Items.ContainsKey(ReplayItem);

    /// <summary>Checks the key inside the request's open transaction.</summary>
    public async Task<IdempotencyCheck> BeginAsync(HttpContext http, object body, CancellationToken ct)
    {
        var key = http.Request.Headers[Header].ToString();
        if (key.Length == 0)
        {
            return new IdempotencyCheck.None();
        }

        if (key.Length > 200)
        {
            return new IdempotencyCheck.Refused(ApiProblem.Create(StatusCodes.Status400BadRequest, "request.idempotency_key_invalid", "Bad request",
                "The Idempotency-Key header must be 1 to 200 characters."));
        }

        var actor = caller.UserId ?? caller.ApiKeyId ?? throw new InvalidOperationException("Idempotency needs a signed-in caller.");
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(http.Request.Method + " " + http.Request.Path + "\n" + JsonSerializer.Serialize(body)));
        var now = time.GetUtcNow();
        await session.ExecuteAsync("delete from core.idempotency_keys where actor_id = $1 and key = $2 and created_at < $3", ct, actor, key, now - Life);
        var inserted = await session.ExecuteAsync("""
            insert into core.idempotency_keys (actor_id, key, request_hash, status, created_at) values ($1, $2, $3, 'in_progress', $4)
            on conflict (actor_id, key) do nothing
            """, ct, actor, key, hash, now);
        if (inserted == 1)
        {
            _key = key;
            return new IdempotencyCheck.First();
        }

        await using var command = await session.CommandAsync(
            "select request_hash, status, resource_kind, resource_id from core.idempotency_keys where actor_id = $1 and key = $2", ct, actor, key);
        await using var reader = await command.ExecuteReaderAsync(ct);
        await reader.ReadAsync(ct);
        if (!((byte[])reader[0]).AsSpan().SequenceEqual(hash))
        {
            return new IdempotencyCheck.Refused(ApiProblem.Create(StatusCodes.Status409Conflict, "conflict.idempotency_key_reused", "Conflict",
                "This Idempotency-Key was already used for a different request."));
        }

        if (reader.GetString(1) != "completed" || reader.IsDBNull(2))
        {
            return new IdempotencyCheck.Refused(ApiProblem.Create(StatusCodes.Status409Conflict, "conflict.request_in_progress", "Conflict",
                "The first request with this Idempotency-Key is still running."));
        }

        http.Items[ReplayItem] = true;
        return new IdempotencyCheck.Replay(reader.GetString(2), reader.GetString(3));
    }

    /// <summary>Records what the first request created, in the same transaction.</summary>
    public async Task CompleteAsync(string resourceKind, string resourceId, CancellationToken ct)
    {
        if (_key is null)
        {
            return;
        }

        await session.ExecuteAsync(
            "update core.idempotency_keys set status = 'completed', resource_kind = $3, resource_id = $4 where actor_id = $1 and key = $2",
            ct, caller.UserId ?? caller.ApiKeyId, _key, resourceKind, resourceId);
    }
}

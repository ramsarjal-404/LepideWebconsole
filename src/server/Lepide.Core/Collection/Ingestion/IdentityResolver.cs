using System.Collections.Frozen;
using System.Text.Json.Nodes;
using Lepide.Infrastructure.Data;

namespace Lepide.Core.Collection.Ingestion;

/// <summary>
/// Finds the identity a collector names (core-collection.md §9.7.3 step 4): by its key within the source, else by SID across the tenant.
/// A SID that matches nothing becomes a placeholder: kind <c>well_known</c> for the well-known SIDs, otherwise <c>unresolved</c>, one per
/// SID per tenant and in no source, so that the identity a real row later takes over keeps its ID. Works in the session's transaction.
/// </summary>
public sealed class IdentityResolver(TenantSession session)
{
    /// <summary>Broad principals (§9.14.4 step 3): Everyone, Authenticated Users, BUILTIN\Users.</summary>
    public static readonly FrozenSet<string> BroadSids = new[] { "S-1-1-0", "S-1-5-11", "S-1-5-32-545" }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    public static readonly FrozenDictionary<string, string> WellKnownNames = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["S-1-1-0"] = "Everyone",
        ["S-1-5-11"] = "Authenticated Users",
        ["S-1-5-32-545"] = "BUILTIN\\Users",
        ["S-1-5-32-544"] = "BUILTIN\\Administrators",
        ["S-1-5-18"] = "Local System",
        ["S-1-5-19"] = "Local Service",
        ["S-1-5-20"] = "Network Service",
        ["S-1-3-0"] = "Creator Owner",
        ["S-1-3-4"] = "Owner Rights",
        ["S-1-5-4"] = "Interactive",
        ["S-1-5-2"] = "Network",
    }.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// A SID that names the same principal on every machine: everything except the machine- and domain-relative SIDs
    /// (<c>S-1-5-21-…</c>) and Entra object SIDs (<c>S-1-12-1-…</c>).
    /// </summary>
    public static bool IsWellKnown(string sid) =>
        sid.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase)
        && !sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase)
        && !sid.StartsWith("S-1-12-1-", StringComparison.OrdinalIgnoreCase);

    public Task<Guid?> ByKeyAsync(Guid sourceId, string sourceKey, CancellationToken ct) =>
        session.ScalarAsync<Guid?>("select id from core.identities where data_source_id = $1 and source_key = $2", ct, sourceId, sourceKey);

    /// <summary>The tenant's identity with this SID: a real one before a placeholder, a live one before a deleted one.</summary>
    public Task<Guid?> BySidAsync(string sid, CancellationToken ct) =>
        session.ScalarAsync<Guid?>(
            """
            select id from core.identities where sid = $1
            order by (kind in ('unresolved', 'well_known') and data_source_id is null), deleted_at is not null, first_seen_at
            limit 1
            """, ct, sid);

    /// <summary>
    /// By key within the source, else by SID within the source, else by SID across the tenant, else a placeholder for the SID. Null when
    /// neither is given. The source comes first because a SID such as BUILTIN\Administrators names a different group on every server.
    /// </summary>
    public async Task<Guid?> ResolveAsync(Guid sourceId, string? sourceKey, string? sid, DateTimeOffset seenAt, CancellationToken ct)
    {
        if (!string.IsNullOrEmpty(sourceKey) && await ByKeyAsync(sourceId, sourceKey, ct) is { } byKey)
        {
            return byKey;
        }

        if (string.IsNullOrEmpty(sid))
        {
            return null;
        }

        if (await session.ScalarAsync<Guid?>(
                "select id from core.identities where data_source_id = $1 and sid = $2 order by deleted_at is not null, first_seen_at limit 1", ct, sourceId, sid) is { } inSource)
        {
            return inSource;
        }

        return await BySidAsync(sid, ct) ?? await PlaceholderAsync(sid, seenAt, ct);
    }

    /// <summary>The <c>well_known</c> or <c>unresolved</c> row for a SID, created when missing.</summary>
    public async Task<Guid> PlaceholderAsync(string sid, DateTimeOffset seenAt, CancellationToken ct)
    {
        var wellKnown = IsWellKnown(sid);
        var attributes = new JsonObject();
        if (BroadSids.Contains(sid))
        {
            attributes["broad"] = true;
        }

        var kind = wellKnown ? "well_known" : "unresolved";
        var name = wellKnown && WellKnownNames.TryGetValue(sid, out var known) ? known : sid;
        await session.ExecuteAsync(
            """
            insert into core.identities (id, data_source_id, source_key, kind, sid, name, attributes, first_seen_at, last_seen_at)
            values ($1, null, $2, $3, $4, $5, $6::jsonb, $7, $7)
            on conflict do nothing
            """, ct, Guid.CreateVersion7(), (wellKnown ? "wellknown:" : "sid:") + sid, kind, sid, name, attributes.ToJsonString(), seenAt);
        return (await session.ScalarAsync<Guid?>(
            "select id from core.identities where sid = $1 and kind = $2 and data_source_id is null", ct, sid, kind))!.Value;
    }

    /// <summary>
    /// A directory object named by an event before the state lane collected it: a stub row with its key and kind, filled when the object
    /// arrives (§9.7.3 step 5).
    /// </summary>
    public async Task<Guid> StubAsync(Guid sourceId, string sourceKey, string kind, string? sid, string name, DateTimeOffset seenAt, CancellationToken ct)
    {
        await session.ExecuteAsync(
            """
            insert into core.identities (id, data_source_id, source_key, kind, sid, name, first_seen_at, last_seen_at)
            values ($1, $2, $3, $4, $5, $6, $7, $7)
            on conflict do nothing
            """, ct, Guid.CreateVersion7(), sourceId, sourceKey, kind, sid, name, seenAt);
        return (await ByKeyAsync(sourceId, sourceKey, ct))!.Value;
    }
}

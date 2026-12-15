using System.Text;
using Lepide.Core.Access;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Data;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Lepide.Core.Collection;

public sealed record IdentityListItem(
    Guid Id,
    Guid? DataSourceId,
    string Kind,
    string Name,
    string? DisplayName,
    string? Upn,
    string? Email,
    string? Sid,
    bool? Enabled,
    bool Privileged,
    DateTimeOffset? LastLogonAt,
    bool Deleted);

public sealed record IdentityPage(IReadOnlyList<IdentityListItem> Items, int Page, int PageSize, long Total);

/// <summary>
/// <c>GET /identities</c> and <c>GET /identities/{id}</c> (core-collection.md §4.5): find identities by source, kind and state, with
/// <c>q</c> over name, display name, UPN, email and SID. Used by the user group pickers of the file server screens.
/// </summary>
public static class IdentitiesEndpoints
{
    private static readonly string[] IdentityKinds = ["user", "group", "service_account", "computer", "application", "guest", "well_known", "unresolved"];

    /// <summary>The ORDER BY of each sort key (core-collection.md §4.5), or null for a key the list does not sort by.</summary>
    private static string? OrderOf(string sort) => sort switch
    {
        "displayName" => "lower(coalesce(i.display_name, i.name)), i.id",
        "-displayName" => "lower(coalesce(i.display_name, i.name)) desc, i.id",
        "name" => "lower(i.name), i.id",
        "-name" => "lower(i.name) desc, i.id",
        "lastLogonAt" => "i.last_logon_at nulls first, i.id",
        "-lastLogonAt" => "i.last_logon_at desc nulls last, i.id",
        _ => null,
    };

    private const string Select = """
        select i.id, i.data_source_id, i.kind, i.name, i.display_name, i.upn, i.email, i.sid, i.enabled, i.privileged, i.last_logon_at, i.deleted_at is not null
        from core.identities i
        """;

    public static void Map(IEndpointRouteBuilder api)
    {
        var group = api.MapGroup("/identities").WithTags("Identities");
        group.MapGet("", ListAsync).RequirePermission(CorePermissions.IdentitiesView).Produces<IdentityPage>();
        group.MapGet("/{id:guid}", GetAsync).RequirePermission(CorePermissions.IdentitiesView).Produces<IdentityListItem>();
    }

    private static IResult BadRequest(string detail) => ApiProblem.Create(StatusCodes.Status400BadRequest, "request.filter_value_invalid", "Bad request", detail);

    private static bool? Flag(string text) => text switch { "true" => true, "false" => false, _ => null };

    private static async Task<IResult> ListAsync(HttpContext http, TenantSession session, CancellationToken ct)
    {
        var query = http.Request.Query;
        var where = new StringBuilder(" where true");
        var values = new List<object?>();
        string Add(object? value)
        {
            values.Add(value);
            return "$" + values.Count;
        }

        var source = query["filter[dataSourceId]"].ToString();
        if (source.Length > 0)
        {
            if (!Guid.TryParse(source, out var sourceId))
            {
                return BadRequest("filter[dataSourceId] must be an ID.");
            }

            where.Append($" and i.data_source_id = {Add(sourceId)}");
        }

        var kinds = string.Join(',', query["filter[kind][in]"].ToString(), query["filter[kind]"].ToString())
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (kinds.FirstOrDefault(k => !IdentityKinds.Contains(k)) is { } unknown)
        {
            return BadRequest($"There is no identity kind {unknown}.");
        }

        if (kinds.Length > 0)
        {
            where.Append($" and i.kind = any({Add(kinds)}::text[])");
        }

        foreach (var (key, column) in new[] { ("enabled", "i.enabled"), ("privileged", "i.privileged") })
        {
            var text = query[$"filter[{key}]"].ToString();
            if (text.Length == 0)
            {
                continue;
            }

            if (Flag(text) is not { } flag)
            {
                return BadRequest($"filter[{key}] must be true or false.");
            }

            where.Append($" and {column} = {Add(flag)}");
        }

        var deletedText = query["filter[deleted]"].ToString();
        var deleted = deletedText.Length == 0 ? false : Flag(deletedText);
        if (deleted is null)
        {
            return BadRequest("filter[deleted] must be true or false.");
        }

        where.Append(deleted.Value ? " and i.deleted_at is not null" : " and i.deleted_at is null");

        var q = query["q"].ToString().Trim();
        if (q.Length > 0)
        {
            var like = Add("%" + q.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_") + "%");
            where.Append($" and (i.name ilike {like} or i.display_name ilike {like} or i.upn ilike {like} or i.email ilike {like} or i.sid ilike {like})");
        }

        var sortKey = query["sort"].ToString();
        if (sortKey.Length == 0)
        {
            sortKey = "displayName";
        }

        if (OrderOf(sortKey) is not { } order)
        {
            return BadRequest($"The list can't be sorted by {sortKey}.");
        }

        var page = 1;
        var size = 50;
        if (query.ContainsKey("page") && (!int.TryParse(query["page"], out page) || page < 1))
        {
            return BadRequest("page must be a whole number from 1.");
        }

        if (query.ContainsKey("pageSize") && (!int.TryParse(query["pageSize"], out size) || size is < 1 or > 100))
        {
            return BadRequest("pageSize must be a whole number from 1 to 100.");
        }

        var total = await session.ScalarAsync<long>("select count(*) from core.identities i" + where, ct, [.. values]);
        var items = await ReadAsync(session, Select + where + $" order by {order} limit {size} offset {(page - 1) * size}", values, ct);
        return Results.Ok(new IdentityPage(items, page, size, total));
    }

    private static async Task<IResult> GetAsync(Guid id, TenantSession session, CancellationToken ct) =>
        (await ReadAsync(session, Select + " where i.id = $1", [id], ct)).FirstOrDefault() is { } item
            ? Results.Ok(item)
            : ApiProblem.Create(StatusCodes.Status404NotFound, "not_found.identity", "Not found", "No identity has that ID.");

    private static async Task<List<IdentityListItem>> ReadAsync(TenantSession session, string sql, IEnumerable<object?> values, CancellationToken ct)
    {
        var items = new List<IdentityListItem>();
        await using var command = await session.CommandAsync(sql, ct, [.. values]);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            string? S(int i) => reader.IsDBNull(i) ? null : reader.GetString(i);
            items.Add(new IdentityListItem(reader.GetGuid(0), reader.IsDBNull(1) ? null : reader.GetGuid(1), reader.GetString(2), reader.GetString(3), S(4), S(5), S(6),
                S(7), reader.IsDBNull(8) ? null : reader.GetBoolean(8), reader.GetBoolean(9), reader.IsDBNull(10) ? null : reader.GetFieldValue<DateTimeOffset>(10),
                reader.GetBoolean(11)));
        }

        return items;
    }
}

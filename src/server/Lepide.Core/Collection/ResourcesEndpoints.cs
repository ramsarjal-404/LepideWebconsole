using System.Text;
using Lepide.Core.Access;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Data;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Lepide.Core.Collection;

public sealed record ResourceListItem(
    Guid Id,
    Guid DataSourceId,
    string Kind,
    string Name,
    string Path,
    Guid? ParentId,
    bool PermissionRoot,
    Guid? OwnerIdentityId,
    long? SizeBytes,
    DateTimeOffset? ModifiedAt,
    DateTimeOffset LastSeenAt);

public sealed record ResourcePage(IReadOnlyList<ResourceListItem> Items, int Page, int PageSize, long Total);

/// <summary>
/// <c>GET /resources</c> and <c>GET /resources/{id}</c> (core-collection.md §4.5): find resources by source, kind, parent and permission
/// root, with <c>q</c> over name and path. Deleted resources are left out.
/// </summary>
public static class ResourcesEndpoints
{
    private static readonly string[] ResourceKinds = ["file", "folder", "share", "site", "library", "mailbox", "team", "channel", "drive", "ou", "gpo", "domain", "container"];

    private const string Select = """
        select r.id, r.data_source_id, r.kind, r.name, r.path, r.parent_id, r.permission_root_id = r.id, r.owner_identity_id, r.size_bytes, r.modified_at,
               r.last_seen_at
        from core.resources r
        """;

    /// <summary>The ORDER BY of each sort key, or null for a key the list does not sort by.</summary>
    private static string? OrderOf(string sort) => sort switch
    {
        "path" => "lower(r.path), r.id",
        "-path" => "lower(r.path) desc, r.id",
        "name" => "lower(r.name), r.id",
        "-name" => "lower(r.name) desc, r.id",
        "modifiedAt" => "r.modified_at nulls first, r.id",
        "-modifiedAt" => "r.modified_at desc nulls last, r.id",
        _ => null,
    };

    public static void Map(IEndpointRouteBuilder api)
    {
        var group = api.MapGroup("/resources").WithTags("Resources");
        group.MapGet("", ListAsync).RequirePermission(CorePermissions.ResourcesView).Produces<ResourcePage>();
        group.MapGet("/{id:guid}", GetAsync).RequirePermission(CorePermissions.ResourcesView).Produces<ResourceListItem>();
    }

    private static IResult BadRequest(string detail) => ApiProblem.Create(StatusCodes.Status400BadRequest, "request.filter_value_invalid", "Bad request", detail);

    private static async Task<IResult> ListAsync(HttpContext http, TenantSession session, CancellationToken ct)
    {
        var query = http.Request.Query;
        var where = new StringBuilder(" where r.deleted_at is null");
        var values = new List<object?>();
        string Add(object? value)
        {
            values.Add(value);
            return "$" + values.Count;
        }

        foreach (var (key, column) in new[] { ("filter[dataSourceId]", "r.data_source_id"), ("filter[parentId]", "r.parent_id") })
        {
            var text = query[key].ToString();
            if (text.Length == 0)
            {
                continue;
            }

            if (!Guid.TryParse(text, out var id))
            {
                return BadRequest($"{key} must be an ID.");
            }

            where.Append($" and {column} = {Add(id)}");
        }

        var kinds = string.Join(',', query["filter[kind][in]"].ToString(), query["filter[kind]"].ToString())
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (kinds.FirstOrDefault(k => !ResourceKinds.Contains(k)) is { } unknown)
        {
            return BadRequest($"There is no resource kind {unknown}.");
        }

        if (kinds.Length > 0)
        {
            where.Append($" and r.kind = any({Add(kinds)}::text[])");
        }

        var root = query["filter[permissionRoot]"].ToString();
        if (root.Length > 0)
        {
            if (root is not ("true" or "false"))
            {
                return BadRequest("filter[permissionRoot] must be true or false.");
            }

            where.Append(root == "true" ? " and r.permission_root_id = r.id" : " and r.permission_root_id is distinct from r.id");
        }

        var q = query["q"].ToString().Trim();
        if (q.Length > 0)
        {
            var like = Add("%" + q.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_") + "%");
            where.Append($" and (r.name ilike {like} or r.path ilike {like})");
        }

        var sortKey = query["sort"].ToString();
        if (OrderOf(sortKey.Length == 0 ? "path" : sortKey) is not { } order)
        {
            return BadRequest($"The list can't be sorted by {sortKey}.");
        }

        var page = 1;
        var size = 50;
        if (query.ContainsKey("page") && (!int.TryParse(query["page"], out page) || page < 1))
        {
            return BadRequest("page must be a whole number from 1.");
        }

        if (query.ContainsKey("pageSize") && (!int.TryParse(query["pageSize"], out size) || size is < 1 or > 500))
        {
            return BadRequest("pageSize must be a whole number from 1 to 500.");
        }

        var total = await session.ScalarAsync<long>("select count(*) from core.resources r" + where, ct, [.. values]);
        var items = await ReadAsync(session, Select + where + $" order by {order} limit {size} offset {(page - 1) * size}", values, ct);
        return Results.Ok(new ResourcePage(items, page, size, total));
    }

    private static async Task<IResult> GetAsync(Guid id, TenantSession session, CancellationToken ct) =>
        (await ReadAsync(session, Select + " where r.id = $1 and r.deleted_at is null", [id], ct)).FirstOrDefault() is { } item
            ? Results.Ok(item)
            : ApiProblem.Create(StatusCodes.Status404NotFound, "not_found.resource", "Not found", "No resource has that ID.");

    private static async Task<List<ResourceListItem>> ReadAsync(TenantSession session, string sql, IEnumerable<object?> values, CancellationToken ct)
    {
        var items = new List<ResourceListItem>();
        await using var command = await session.CommandAsync(sql, ct, [.. values]);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            items.Add(new ResourceListItem(reader.GetGuid(0), reader.GetGuid(1), reader.GetString(2), reader.GetString(3), reader.GetString(4),
                reader.IsDBNull(5) ? null : reader.GetGuid(5), !reader.IsDBNull(6) && reader.GetBoolean(6), reader.IsDBNull(7) ? null : reader.GetGuid(7),
                reader.IsDBNull(8) ? null : reader.GetInt64(8), reader.IsDBNull(9) ? null : reader.GetFieldValue<DateTimeOffset>(9), reader.GetFieldValue<DateTimeOffset>(10)));
        }

        return items;
    }
}

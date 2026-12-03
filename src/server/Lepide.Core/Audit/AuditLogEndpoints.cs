using System.Globalization;
using System.Text;
using System.Text.Json;
using Lepide.Core.Access;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Data;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using static Lepide.Core.Access.AccessData;

namespace Lepide.Core.Audit;

public sealed record AuditLogItem(long Seq, DateTimeOffset OccurredAt, string Summary, string ActorKind, string ActorName, string Action, string Outcome);

public sealed record AuditLogPage(IReadOnlyList<AuditLogItem> Items, int Page, int PageSize, long Total, bool TotalIsEstimate);

public sealed record AuditLogEntry(long Seq, DateTimeOffset OccurredAt, string Summary, string ActorKind, string ActorName, string Action, string Outcome,
    Guid? ActorId, string? TargetKind, string? TargetId, string? TargetName, JsonElement? Details, string? Ip, string? CorrelationId, string PrevHash, string Hash);

/// <summary>The platform audit log (core.md §4.5, §9.4): a data list paged on the server, and one entry in full.</summary>
public static class AuditLogEndpoints
{
    private static readonly int[] PageSizes = [10, 25, 50, 100];

    // filter[field][operator] → the column and the operators it accepts.
    private static readonly Dictionary<string, (string Column, string[] Operators)> Filters = new(StringComparer.Ordinal)
    {
        ["occurredAt"] = ("occurred_at", ["gte", "lte"]),
        ["summary"] = ("summary", ["contains"]),
        ["actorName"] = ("actor_name", ["contains"]),
        ["action"] = ("action", ["in", ""]),
        ["outcome"] = ("outcome", [""]),
        ["actorKind"] = ("actor_kind", [""]),
    };

    public static void Map(IEndpointRouteBuilder api)
    {
        var group = api.MapGroup("/audit-log").WithTags("Audit log");
        group.MapGet("", ListAsync).RequirePermission(CorePermissions.AuditLogView).Produces<AuditLogPage>();
        group.MapGet("/{seq:long}", GetAsync).RequirePermission(CorePermissions.AuditLogView).Produces<AuditLogEntry>();
    }

    private static IResult BadRequest(string code, string detail) => ApiProblem.Create(StatusCodes.Status400BadRequest, code, "Bad request", detail);

    private static string Escape(string text) => text.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_");

    private static async Task<IResult> ListAsync(HttpContext http, TenantSession session, CancellationToken ct)
    {
        var query = http.Request.Query;
        var where = new StringBuilder(" where true");
        var values = new List<object?>();
        DateTimeOffset? from = null, to = null;

        foreach (var key in query.Keys.Where(k => k.StartsWith("filter[", StringComparison.Ordinal)))
        {
            var parts = key["filter[".Length..].TrimEnd(']').Split("][");
            var field = parts[0];
            var op = parts.Length > 1 ? parts[1] : "";
            if (!Filters.TryGetValue(field, out var filter))
            {
                return BadRequest("request.filter_unknown_field", $"The log can't be filtered by {field}.");
            }

            if (!filter.Operators.Contains(op))
            {
                return BadRequest("request.filter_operator_invalid", $"{field} can't be filtered with '{op}'.");
            }

            var value = query[key].ToString();
            switch (op)
            {
                case "gte" or "lte":
                    if (!DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time))
                    {
                        return BadRequest("request.filter_value_invalid", $"{field} must be an RFC 3339 time.");
                    }

                    values.Add(time);
                    where.Append($" and {filter.Column} {(op == "gte" ? ">=" : "<=")} ${values.Count}");
                    if (op == "gte")
                    {
                        from = time;
                    }
                    else
                    {
                        to = time;
                    }
                    break;
                case "contains":
                    values.Add("%" + Escape(value) + "%");
                    where.Append($" and {filter.Column} ilike ${values.Count}");
                    break;
                case "in":
                    values.Add(value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                    where.Append($" and {filter.Column} = any(${values.Count})");
                    break;
                default:
                    values.Add(value);
                    where.Append($" and {filter.Column} = ${values.Count}");
                    break;
            }
        }

        // A query spans at most 366 days, and the range is required (§4.5, §9.4).
        if (from is null || to is null)
        {
            return BadRequest("request.filter_required", "Choose a date range: filter[occurredAt][gte] and filter[occurredAt][lte].");
        }

        if (to < from || to - from > TimeSpan.FromDays(366))
        {
            return BadRequest("request.range_too_long", "Choose a date range of up to 366 days.");
        }

        var page = 1;
        var pageSize = 50;
        if (query.TryGetValue("page", out var pageText) && (!int.TryParse(pageText, out page) || page < 1))
        {
            return BadRequest("request.page_invalid", "page must be a whole number from 1.");
        }

        if (query.TryGetValue("pageSize", out var sizeText) && (!int.TryParse(sizeText, out pageSize) || !PageSizes.Contains(pageSize)))
        {
            return BadRequest("request.page_size_invalid", "pageSize must be 10, 25, 50 or 100.");
        }

        if ((long)page * pageSize > 10_000)
        {
            return BadRequest("request.page_out_of_range", "Only the first 10,000 rows can be paged through. Narrow the filters.");
        }

        var order = query["sort"].ToString() switch
        {
            "" or "-occurredAt" => "occurred_at desc, seq desc",
            "occurredAt" => "occurred_at, seq",
            _ => null,
        };
        if (order is null)
        {
            return BadRequest("request.sort_invalid", "sort must be occurredAt or -occurredAt.");
        }

        var total = await session.ScalarAsync<long>($"select count(*) from core.audit_log{where}", ct, [.. values]);
        var items = new List<AuditLogItem>();
        await using (var command = await session.CommandAsync(
            $"select seq, occurred_at, summary, actor_kind, actor_name, action, outcome from core.audit_log{where} order by {order} limit {pageSize} offset {(page - 1) * pageSize}",
            ct, [.. values]))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                items.Add(new AuditLogItem(reader.GetInt64(0), reader.GetFieldValue<DateTimeOffset>(1), reader.GetString(2), reader.GetString(3), reader.GetString(4),
                    reader.GetString(5), reader.GetString(6)));
            }
        }

        return Results.Ok(new AuditLogPage(items, page, pageSize, total, false));
    }

    private static async Task<IResult> GetAsync(long seq, TenantSession session, CancellationToken ct)
    {
        await using var command = await session.CommandAsync("""
            select seq, occurred_at, summary, actor_kind, actor_name, action, outcome, actor_id, target_kind, target_id, target_name, details::text, ip,
                   correlation_id, prev_hash, hash
            from core.audit_log where seq = $1
            """, ct, seq);
        await using var reader = await command.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            return NotFound("not_found.audit_entry", "There is no such entry in the audit log.");
        }

        return Results.Ok(new AuditLogEntry(reader.GetInt64(0), reader.GetFieldValue<DateTimeOffset>(1), reader.GetString(2), reader.GetString(3), reader.GetString(4),
            reader.GetString(5), reader.GetString(6), reader.IsDBNull(7) ? null : reader.GetGuid(7), reader.IsDBNull(8) ? null : reader.GetString(8),
            reader.IsDBNull(9) ? null : reader.GetString(9), reader.IsDBNull(10) ? null : reader.GetString(10),
            reader.IsDBNull(11) ? null : JsonDocument.Parse(reader.GetString(11)).RootElement.Clone(), reader.IsDBNull(12) ? null : reader.GetString(12),
            reader.IsDBNull(13) ? null : reader.GetString(13), Convert.ToHexStringLower((byte[])reader[14]), Convert.ToHexStringLower((byte[])reader[15])));
    }
}

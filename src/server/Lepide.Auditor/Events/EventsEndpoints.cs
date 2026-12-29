using System.Globalization;
using System.Text;
using System.Text.Json;
using Lepide.Contracts.Collection;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Data;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Npgsql;

namespace Lepide.Auditor.Events;

public sealed record EventSource(Guid Id, string Name, string Kind);

public sealed record EventActor(Guid? IdentityId, string? Name);

public sealed record EventTarget(string? Kind, Guid? IdentityId, Guid? ResourceId, string? Class, string? Path, string? Name);

public sealed record AuditEventItem(Guid Id, DateTimeOffset OccurredAt, DateTimeOffset ReceivedAt, EventSource DataSource, string Category, string Operation,
    string Outcome, bool TimeSuspect, string What, string Statement, EventActor Actor, EventTarget Target, string? Where, string? FromHost, string? FromIp);

public sealed record AuditEventPage(IReadOnlyList<AuditEventItem> Items, int Page, int PageSize, long Total, bool TotalIsEstimate);

public sealed record AuditEventDetail(AuditEventItem Event, IReadOnlyList<EventChange> Changes, string? Process, JsonElement? Raw, IReadOnlyList<string> SourceRecords);

public sealed record AuditedSourceGap(DateTimeOffset From, DateTimeOffset To, string Reason);

public sealed record AuditedSource(Guid DataSourceId, string Name, string Kind, string Status, string? StatusDetail, bool Audited, DateTimeOffset? EventsFrom,
    DateTimeOffset? ActivityFrom, DateTimeOffset? StateFrom, DateTimeOffset? LastEventAt, IReadOnlyList<AuditedSourceGap> Gaps);

public sealed record AuditedSourceList(IReadOnlyList<AuditedSource> Items, int Total);

/// <summary>Auditor's own endpoints (auditor.md §4.2): audit events as a data list, one event in full, and the audited sources.</summary>
public static class EventsEndpoints
{
    private const int CountCap = 100_000;
    private static readonly int[] PageSizes = [10, 25, 50, 100];

    // The filters that compare one column with one value, or with any of several through filter[field][in].
    private static (string Column, bool IsId)? FilterOf(string field) => field switch
    {
        "dataSourceId" => ("data_source_id", true),
        "sourceKind" => ("source_kind", false),
        "category" => ("category", false),
        "operation" => ("operation", false),
        "targetClass" => ("target_class", false),
        "actorIdentityId" => ("actor_identity_id", true),
        "targetIdentityId" => ("target_identity_id", true),
        "targetResourceId" => ("target_resource_id", true),
        "outcome" => ("outcome", false),
        "workload" => ("what->'extra'->>'workload'", false),
        _ => null,
    };

    private const string Columns = """
        id, occurred_at, received_at, data_source_id, source_kind, category, operation, outcome, time_suspect, actor_identity_id, actor_name,
        target_kind, target_identity_id, target_resource_id, target_class, target_path, where_host, from_host, from_ip, what::text
        """;

    public static void Map(IEndpointRouteBuilder api)
    {
        var group = api.MapGroup("/auditor").WithTags("Auditor");
        group.MapGet("/events", ListAsync).RequirePermission(AuditorPermissions.EventsView).Produces<AuditEventPage>();
        group.MapGet("/events/{id:guid}", GetAsync).RequirePermission(AuditorPermissions.EventsView).Produces<AuditEventDetail>();
        group.MapGet("/sources", SourcesAsync).RequirePermission(AuditorPermissions.ReportsView).Produces<AuditedSourceList>();
    }

    private static IResult BadRequest(string code, string detail) => ApiProblem.Create(StatusCodes.Status400BadRequest, code, "Bad request", detail);

    private static IResult Invalid(string field, string message) =>
        ApiProblem.Create(StatusCodes.Status422UnprocessableEntity, "validation.failed", "Validation failed", message, new Dictionary<string, string[]> { [field] = [message] });

    private static string Contains(string text) => "%" + text.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_") + "%";

    private static async Task<IResult> ListAsync(HttpContext http, TenantSession session, IDataSourceDirectory sources, CancellationToken ct)
    {
        var query = http.Request.Query;
        var where = new StringBuilder(" where true");
        var values = new List<object?>();
        DateTimeOffset? from = null, to = null;

        foreach (var key in query.Keys.Where(k => k.StartsWith("filter[", StringComparison.Ordinal)))
        {
            var parts = key["filter[".Length..].TrimEnd(']').Split("][");
            var (field, op) = (parts[0], parts.Length > 1 ? parts[1] : "");
            var text = query[key].ToString();
            if (field == "occurredAt" && op is "gte" or "lte")
            {
                if (!DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time))
                {
                    return BadRequest("request.filter_value_invalid", "occurredAt must be an RFC 3339 time.");
                }

                values.Add(time.ToUniversalTime());
                where.Append($" and occurred_at {(op == "gte" ? ">=" : "<=")} ${values.Count}");
                from = op == "gte" ? time : from;
                to = op == "lte" ? time : to;
            }
            else if (field == "actorName" && op == "contains")
            {
                values.Add(Contains(text));
                where.Append($" and actor_name ilike ${values.Count}");
            }
            else if (FilterOf(field) is not { } filter)
            {
                return BadRequest("request.filter_unknown_field", $"Events can't be filtered by {field}.");
            }
            else if (op is not ("" or "in"))
            {
                return BadRequest("request.filter_operator_invalid", $"{field} can't be filtered with '{op}'.");
            }
            else
            {
                string[] wanted = op == "in" ? text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) : [text];
                if (filter.IsId)
                {
                    var ids = new List<Guid>();
                    foreach (var value in wanted)
                    {
                        if (!Guid.TryParse(value, out var id))
                        {
                            return BadRequest("request.filter_value_invalid", $"{field} must be an ID.");
                        }

                        ids.Add(id);
                    }

                    values.Add(ids.ToArray());
                }
                else
                {
                    values.Add(wanted);
                }

                where.Append($" and {filter.Column} = any(${values.Count})");
            }
        }

        if (from is null || to is null)
        {
            return BadRequest("request.filter_required", "Choose a date range: filter[occurredAt][gte] and filter[occurredAt][lte].");
        }

        if (to < from || to - from > TimeSpan.FromDays(366))
        {
            return Invalid("occurredAt", "Choose a range of 366 days or less.");
        }

        if (query["q"].ToString().Trim() is { Length: > 0 } q)
        {
            if (q.Length < 3)
            {
                return Invalid("q", "Enter at least 3 characters.");
            }

            if (to - from > TimeSpan.FromDays(31))
            {
                return Invalid("q", "Choose a range of 31 days or less to search paths.");
            }

            values.Add(Contains(q));
            where.Append($" and lower(target_path) like lower(${values.Count})");
        }

        var (page, pageSize) = (1, 50);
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

        var direction = query["sort"].ToString() switch { "" or "-occurredAt" => "desc", "occurredAt" => "asc", _ => null };
        if (direction is null)
        {
            return BadRequest("request.sort_invalid", "sort must be occurredAt or -occurredAt.");
        }

        object?[] parameters = [.. values];
        var rows = new List<Row>();
        await session.BeginAsync(ct);
        try
        {
            await session.ExecuteAsync("set local statement_timeout = '25s'", ct);
            await using var command = await session.CommandAsync(
                $"select {Columns} from auditor.audit_events{where} order by occurred_at {direction}, id {direction} limit {pageSize} offset {(page - 1) * pageSize}", ct, parameters);
            await using var reader = await command.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                rows.Add(Read(reader));
            }
        }
        catch (PostgresException e) when (e.SqlState == PostgresErrorCodes.QueryCanceled && !ct.IsCancellationRequested)
        {
            return ApiProblem.Create(StatusCodes.Status503ServiceUnavailable, "unavailable.report_timeout", "Report timed out",
                "This report took too long to run. Narrow the date range or add a filter, then try again.");
        }

        var (total, estimate) = await CountAsync(session, where.ToString(), parameters, ct);
        var names = await sources.GetManyAsync(rows.Select(r => r.DataSourceId).Distinct().ToList(), ct);
        return Results.Ok(new AuditEventPage(rows.Select(r => Item(r, names)).ToList(), page, pageSize, total, estimate));
    }

    /// <summary>Exact up to 100,000; past that, or after 10 seconds, the planner's estimate (core-reporting.md §9.3).</summary>
    private static async Task<(long Total, bool IsEstimate)> CountAsync(TenantSession session, string where, object?[] values, CancellationToken ct)
    {
        await session.ExecuteAsync("savepoint counting", ct);
        try
        {
            await session.ExecuteAsync("set local statement_timeout = '10s'", ct);
            var count = await session.ScalarAsync<long>($"select count(*) from (select 1 from auditor.audit_events{where} limit {CountCap + 1}) c", ct, values);
            if (count <= CountCap)
            {
                return (count, false);
            }
        }
        catch (PostgresException e) when (e.SqlState == PostgresErrorCodes.QueryCanceled && !ct.IsCancellationRequested)
        {
            await session.ExecuteAsync("rollback to savepoint counting", ct);
        }

        var plan = await session.ScalarAsync<string>($"explain (format json) select 1 from auditor.audit_events{where}", ct, values);
        using var document = JsonDocument.Parse(plan!);
        return (Math.Max(CountCap, (long)document.RootElement[0].GetProperty("Plan").GetProperty("Plan Rows").GetDouble()), true);
    }

    private static async Task<IResult> GetAsync(Guid id, DateTimeOffset? occurredAt, TenantSession session, IDataSourceDirectory sources, CancellationToken ct)
    {
        Row row;
        await using (var command = await session.CommandAsync(
            $"select {Columns} from auditor.audit_events where id = $1{(occurredAt is null ? "" : " and occurred_at = $2")}", ct,
            occurredAt is { } at ? [id, at.ToUniversalTime()] : [id]))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            if (!await reader.ReadAsync(ct))
            {
                return ApiProblem.Create(StatusCodes.Status404NotFound, "not_found.event", "Not found",
                    "This event is no longer available. It may have been removed because it is older than the retention period.");
            }

            row = Read(reader);
        }

        var extra = row.Facts.Extra;
        return Results.Ok(new AuditEventDetail(
            Item(row, await sources.GetManyAsync([row.DataSourceId], ct)),
            row.Facts.Changes,
            extra.TryGetProperty("process", out var process) ? process.GetString() : null,
            extra.TryGetProperty("raw", out var raw) && raw.ValueKind == JsonValueKind.Object ? raw : null,
            row.SourceRecords));
    }

    private static async Task<IResult> SourcesAsync(TenantSession session, IDataSourceDirectory sources, CancellationToken ct)
    {
        var coverage = new Dictionary<Guid, (bool Audited, DateTimeOffset? EventsFrom, DateTimeOffset? ActivityFrom, DateTimeOffset? StateFrom, DateTimeOffset? Last, string Gaps)>();
        await using (var command = await session.CommandAsync(
            "select data_source_id, audited, events_from, activity_from, state_from, last_event_at, gaps::text from auditor.source_coverage", ct))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            DateTimeOffset? Time(int i) => reader.IsDBNull(i) ? null : reader.GetFieldValue<DateTimeOffset>(i);
            while (await reader.ReadAsync(ct))
            {
                coverage[reader.GetGuid(0)] = (reader.GetBoolean(1), Time(2), Time(3), Time(4), Time(5), reader.GetString(6));
            }
        }

        var items = (await sources.ListAsync(ct)).Select(s =>
        {
            var c = coverage.GetValueOrDefault(s.Id);
            return new AuditedSource(s.Id, s.Name, s.Kind, s.Status, s.StatusDetail, c.Audited, c.EventsFrom, c.ActivityFrom, c.StateFrom, c.Last,
                c.Gaps is null ? [] : JsonSerializer.Deserialize<List<AuditedSourceGap>>(c.Gaps, JsonSerializerOptions.Web) ?? []);
        }).ToList();
        return Results.Ok(new AuditedSourceList(items, items.Count));
    }

    private sealed record Row(AuditEventItem Item, Guid DataSourceId, EventFacts Facts, IReadOnlyList<string> SourceRecords);

    private static AuditEventItem Item(Row row, IReadOnlyDictionary<Guid, DataSourceInfo> names) =>
        names.TryGetValue(row.DataSourceId, out var source) ? row.Item with { DataSource = new EventSource(source.Id, source.Name, source.Kind) } : row.Item;

    private static Row Read(NpgsqlDataReader r)
    {
        string? Text(int i) => r.IsDBNull(i) ? null : r.GetString(i);
        Guid? Id(int i) => r.IsDBNull(i) ? null : r.GetGuid(i);

        using var document = JsonDocument.Parse(r.GetString(19));
        var what = document.RootElement.Clone();
        var changes = what.GetProperty("changes").EnumerateArray().Select(c =>
        {
            var attribute = c.GetProperty("attribute").GetString() ?? "";
            return new EventChange(attribute, EventText.AttributeLabel(attribute), c.GetProperty("old").GetString(), c.GetProperty("new").GetString());
        }).ToList();
        // A file event's class is its kind when the connector sent no class of its own.
        var (kind, @class, path) = (Text(11), Text(14) ?? Text(11), Text(15));
        var facts = new EventFacts(r.GetString(5), r.GetString(6), r.GetString(7), Text(10), @class, path, changes, what.GetProperty("extra"));
        var source = r.GetGuid(3);
        var item = new AuditEventItem(r.GetGuid(0), r.GetFieldValue<DateTimeOffset>(1), r.GetFieldValue<DateTimeOffset>(2), new EventSource(source, "Removed source", r.GetString(4)),
            facts.Category, facts.Operation, facts.Outcome, r.GetBoolean(8), EventText.What(facts), EventText.Statement(facts), new EventActor(Id(9), facts.ActorName),
            new EventTarget(kind, Id(12), Id(13), @class, path, EventText.Name(path)), Text(16), Text(17), Text(18));
        return new Row(item, source, facts, what.GetProperty("sourceRecords").EnumerateArray().Select(s => s.GetString()!).ToList());
    }
}

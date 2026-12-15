using Lepide.Contracts.Graph;
using Lepide.Core.Access;
using Lepide.Infrastructure.Api;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Lepide.Core.Graph;

/// <summary>The graph endpoints (core-collection.md §4.5), each a thin call to <see cref="IGraphService"/>. All need <c>core.graph.query</c>.</summary>
public static class GraphEndpoints
{
    private static readonly int[] PageSizes = [10, 25, 50, 100, 500];

    public static void Map(IEndpointRouteBuilder api)
    {
        var group = api.MapGroup("/graph").WithTags("Graph");
        group.MapGet("/effective-access", EffectiveAccessAsync).RequirePermission(CorePermissions.GraphQuery).Produces<GraphPage<AccessibleResource>>();
        group.MapGet("/who-can-access", WhoCanAccessAsync).RequirePermission(CorePermissions.GraphQuery).Produces<GraphPage<AccessHolder>>();
        group.MapGet("/access-path", AccessPathAsync).RequirePermission(CorePermissions.GraphQuery).Produces<AccessPaths>();
        group.MapGet("/resource-grants", ResourceGrantsAsync).RequirePermission(CorePermissions.GraphQuery).Produces<ResourceGrants>();
        group.MapGet("/nested-members", NestedMembersAsync).RequirePermission(CorePermissions.GraphQuery).Produces<GraphPage<NestedMember>>();
        group.MapGet("/group-memberships", GroupMembershipsAsync).RequirePermission(CorePermissions.GraphQuery).Produces<GraphPage<GroupMembership>>();
        group.MapGet("/blast-radius", BlastRadiusAsync).RequirePermission(CorePermissions.GraphQuery).Produces<BlastRadius>();
        group.MapGet("/reachable-roots", ReachableRootsAsync).RequirePermission(CorePermissions.GraphQuery).Produces<GraphPage<ReachableRoot>>();
        group.MapGet("/reporting-lines", ReportingLinesAsync).RequirePermission(CorePermissions.GraphQuery).Produces<GraphPage<ReportingLine>>();
    }

    public sealed record AccessPaths(IReadOnlyList<AccessPath> Paths);

    private static IResult BadRequest(string detail) => ApiProblem.Create(StatusCodes.Status400BadRequest, "request.parameter_invalid", "Bad request", detail);

    private static IResult NotFound(string detail) => ApiProblem.Create(StatusCodes.Status404NotFound, "resource.not_found", "Not found", detail);

    /// <summary>A required ID parameter, or the problem to answer with.</summary>
    private static bool TryId(HttpContext http, string name, out Guid id, out IResult? problem)
    {
        problem = null;
        if (Guid.TryParse(http.Request.Query[name].ToString(), out id))
        {
            return true;
        }

        problem = BadRequest($"{name} must be an ID.");
        return false;
    }

    private static PageRequest? Page(HttpContext http, out IResult? problem)
    {
        problem = null;
        var query = http.Request.Query;
        var page = 1;
        var size = 50;
        if (query.ContainsKey("page") && (!int.TryParse(query["page"], out page) || page < 1))
        {
            problem = BadRequest("page must be a whole number from 1.");
            return null;
        }

        if (query.ContainsKey("pageSize") && (!int.TryParse(query["pageSize"], out size) || !PageSizes.Contains(size)))
        {
            problem = BadRequest($"pageSize must be one of {string.Join(", ", PageSizes)}.");
            return null;
        }

        return new PageRequest(page, size);
    }

    private static List<string>? List(HttpContext http, params string[] keys)
    {
        var values = keys.SelectMany(k => http.Request.Query[k].SelectMany(v => (v ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)))
            .ToList();
        return values.Count == 0 ? null : values;
    }

    private static bool TryIds(HttpContext http, out List<Guid>? ids, out IResult? problem, params string[] keys)
    {
        ids = null;
        problem = null;
        if (List(http, keys) is not { } values)
        {
            return true;
        }

        ids = [];
        foreach (var v in values)
        {
            if (!Guid.TryParse(v, out var id))
            {
                problem = BadRequest($"{keys[0]} must hold IDs.");
                return false;
            }

            ids.Add(id);
        }

        return true;
    }

    private static bool TryLevel(HttpContext http, string key, out RightsLevel level, out IResult? problem)
    {
        level = RightsLevel.Read;
        problem = null;
        var text = http.Request.Query[key].ToString();
        if (text.Length == 0)
        {
            return true;
        }

        if (text is "read" or "write" or "full" && Enum.TryParse(text, true, out level))
        {
            return true;
        }

        problem = BadRequest($"{key} must be read, write or full.");
        return false;
    }

    private static bool TryAsOf(HttpContext http, out DateTimeOffset? asOf, out IResult? problem)
    {
        asOf = null;
        problem = null;
        var text = http.Request.Query["asOf"].ToString();
        if (text.Length == 0)
        {
            return true;
        }

        if (DateTimeOffset.TryParse(text, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var at))
        {
            // History of effective access is not kept yet: only the current answer can be given.
            problem = ApiProblem.Create(StatusCodes.Status422UnprocessableEntity, "graph.as_of_unavailable", "Not available",
                "Access at a past time is not available yet.");
            asOf = at;
            return false;
        }

        problem = BadRequest("asOf must be an RFC 3339 time.");
        return false;
    }

    private static bool Flag(HttpContext http, string key) => string.Equals(http.Request.Query[key].ToString(), "true", StringComparison.OrdinalIgnoreCase);

    private static async Task<IResult> EffectiveAccessAsync(HttpContext http, IGraphService graph, CancellationToken ct)
    {
        if (!TryId(http, "identityId", out var id, out var problem) || !TryAsOf(http, out _, out problem)
            || !TryIds(http, out var sources, out problem, "filter[dataSourceId]", "filter[dataSourceId][in]")
            || !TryLevel(http, "filter[right]", out var level, out problem) || Page(http, out problem) is not { } page)
        {
            return problem!;
        }

        return Results.Ok(await graph.EffectiveAccess(id, new EffectiveAccessQuery(sources, List(http, "filter[kind]", "filter[kind][in]"), level, null, page), ct));
    }

    private static async Task<IResult> WhoCanAccessAsync(HttpContext http, IGraphService graph, CancellationToken ct)
    {
        if (!TryId(http, "resourceId", out var id, out var problem) || !TryAsOf(http, out _, out problem) || Page(http, out problem) is not { } page)
        {
            return problem!;
        }

        return Results.Ok(await graph.WhoCanAccess(id, new WhoCanAccessQuery(Flag(http, "expandBroad"), null, page), ct));
    }

    private static async Task<IResult> AccessPathAsync(HttpContext http, IGraphService graph, CancellationToken ct)
    {
        if (!TryId(http, "identityId", out var identity, out var problem) || !TryId(http, "resourceId", out var resource, out problem))
        {
            return problem!;
        }

        return Results.Ok(new AccessPaths(await graph.AccessPath(identity, resource, ct)));
    }

    private static async Task<IResult> ResourceGrantsAsync(HttpContext http, IGraphService graph, CancellationToken ct)
    {
        if (!TryId(http, "resourceId", out var id, out var problem))
        {
            return problem!;
        }

        return await graph.ResourceGrants(id, ct) is { } grants ? Results.Ok(grants) : NotFound("No resource has that ID.");
    }

    private static async Task<IResult> NestedMembersAsync(HttpContext http, IGraphService graph, CancellationToken ct)
    {
        if (!TryId(http, "groupId", out var id, out var problem) || Page(http, out problem) is not { } page)
        {
            return problem!;
        }

        int? maxDepth = null;
        var depthText = http.Request.Query["filter[maxDepth]"].ToString();
        if (depthText.Length > 0)
        {
            if (!int.TryParse(depthText, out var depth) || depth < 1)
            {
                return BadRequest("filter[maxDepth] must be a whole number from 1.");
            }

            maxDepth = depth;
        }

        return Results.Ok(await graph.NestedMembers(id, new NestedMembersQuery(List(http, "filter[kind]", "filter[kind][in]"), maxDepth, Flag(http, "directOnly"), page), ct));
    }

    private static async Task<IResult> GroupMembershipsAsync(HttpContext http, IGraphService graph, CancellationToken ct)
    {
        if (!TryId(http, "identityId", out var id, out var problem) || Page(http, out problem) is not { } page)
        {
            return problem!;
        }

        return Results.Ok(await graph.GroupMemberships(id, page, ct));
    }

    private static async Task<IResult> BlastRadiusAsync(HttpContext http, IGraphService graph, CancellationToken ct)
    {
        if (!TryId(http, "identityId", out var id, out var problem))
        {
            return problem!;
        }

        return await graph.BlastRadius(id, new BlastRadiusQuery(List(http, "filter[dataSourceKind]", "filter[dataSourceKind][in]")), ct) is { } blast
            ? Results.Ok(blast)
            : NotFound("No identity has that ID.");
    }

    private static async Task<IResult> ReachableRootsAsync(HttpContext http, IGraphService graph, CancellationToken ct)
    {
        if (!TryId(http, "identityId", out var id, out var problem)
            || !TryIds(http, out var sources, out problem, "filter[dataSourceId]", "filter[dataSourceId][in]")
            || !TryLevel(http, "filter[minimumLevel]", out var level, out problem) || Page(http, out problem) is not { } page)
        {
            return problem!;
        }

        var filter = new ReachableRootsFilter(sources, List(http, "filter[dataSourceKind]", "filter[dataSourceKind][in]"), List(http, "filter[kind]", "filter[kind][in]"),
            level, Flag(http, "viaBroadOnly"), Flag(http, "directOnly"));
        return Results.Ok(await graph.ReachableRoots(id, filter, page, ct));
    }

    private static async Task<IResult> ReportingLinesAsync(HttpContext http, IGraphService graph, CancellationToken ct)
    {
        if (!TryIds(http, out var sources, out var problem, "dataSourceIds") || Page(http, out problem) is not { } page)
        {
            return problem!;
        }

        return Results.Ok(await graph.ReportingLines(sources ?? [], page, ct));
    }
}

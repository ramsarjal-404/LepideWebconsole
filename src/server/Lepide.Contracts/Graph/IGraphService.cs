namespace Lepide.Contracts.Graph;

/// <summary>
/// The graph's read side (core-collection.md §9.14.6). Every function takes the tenant from the ambient tenant context and returns nothing
/// for an ID of another tenant. No module reads the graph tables itself.
/// </summary>
public interface IGraphService
{
    Task<GraphPage<AccessibleResource>> EffectiveAccess(Guid identityId, EffectiveAccessQuery query, CancellationToken ct);

    Task<GraphPage<AccessHolder>> WhoCanAccess(Guid resourceId, WhoCanAccessQuery query, CancellationToken ct);

    Task<ResourceGrants?> ResourceGrants(Guid resourceId, CancellationToken ct);

    Task<IReadOnlyList<AccessPath>> AccessPath(Guid identityId, Guid resourceId, CancellationToken ct);

    Task<GraphPage<NestedMember>> NestedMembers(Guid groupId, NestedMembersQuery query, CancellationToken ct);

    Task<GraphPage<GroupMembership>> GroupMemberships(Guid identityId, PageRequest page, CancellationToken ct);

    Task<BlastRadius?> BlastRadius(Guid identityId, BlastRadiusQuery query, CancellationToken ct);

    Task<GraphPage<ReachableRoot>> ReachableRoots(Guid identityId, ReachableRootsFilter filter, PageRequest page, CancellationToken ct);

    Task<GraphPage<ReportingLine>> ReportingLines(IReadOnlyList<Guid> dataSourceIds, PageRequest page, CancellationToken ct);
}

public sealed record PageRequest(int Page = 1, int PageSize = 50);

public sealed record GraphPage<T>(IReadOnlyList<T> Items, int Page, int PageSize, long Total);

public sealed record IdentityRef(Guid Id, string Name, string? DisplayName, string Kind, string? Sid, Guid? DataSourceId);

public sealed record ResourceRef(Guid Id, string Kind, string Path, string Name, Guid DataSourceId);

/// <summary>Filters of <see cref="IGraphService.EffectiveAccess"/>. <c>AsOf</c> asks for the answer at a past instant.</summary>
public sealed record EffectiveAccessQuery(
    IReadOnlyList<Guid>? DataSourceIds = null,
    IReadOnlyList<string>? ResourceKinds = null,
    RightsLevel MinimumLevel = RightsLevel.Read,
    DateTimeOffset? AsOf = null,
    PageRequest? Page = null);

/// <summary>A resource an identity can reach: a root, or a resource it owns beneath one. <c>Via</c> is <c>owner</c> when owner rights contributed.</summary>
public sealed record AccessibleResource(ResourceRef Resource, string[] Rights, IReadOnlyList<Guid>? BroadVia, string? Via, DateTimeOffset? ComputedAt);

public sealed record WhoCanAccessQuery(bool ExpandBroad = false, DateTimeOffset? AsOf = null, PageRequest? Page = null);

/// <summary>An identity with its rights, or (<c>Broad</c>) a signature row with its principals and how many identities it covers.</summary>
public sealed record AccessHolder(IdentityRef? Identity, string[] Rights, bool Broad, IReadOnlyList<IdentityRef>? Principals, int MemberCount, string? Via,
    DateTimeOffset? ComputedAt);

/// <summary>One entry as granted. <c>PrincipalKind</c> is identity, broad_principal, link or unresolved.</summary>
public sealed record GrantEntry(
    int Ordinal,
    string PrincipalKind,
    Guid? IdentityId,
    string? Sid,
    string? Name,
    string[] Rights,
    long? RawMask,
    int? InheritanceFlags,
    int? PropagationFlags,
    string[] EffectiveRights,
    bool Allow,
    bool Inherited,
    string Source,
    DateTimeOffset GrantedAt,
    int? MemberCount);

public sealed record ResourceGrants(Guid ResourceId, Guid? RootId, IReadOnlyList<GrantEntry> Entries, IReadOnlyList<GrantEntry> ShareEntries,
    IReadOnlyList<IdentityRef> Owners, bool InheritanceBroken, Guid? ParentId, bool IsPermissionRoot);

public sealed record PathEntry(Guid ResourceId, Guid TrusteeId, string[] Rights, bool Allow, bool Inherited, int Ordinal);

/// <summary>One way in: the entry, the groups from its trustee to the identity, the share entry it was intersected with, and denies that took rights away.</summary>
public sealed record AccessPath(PathEntry Entry, IReadOnlyList<Guid> Groups, bool Inherited, PathEntry? Share, IReadOnlyList<PathEntry> DeniedBy);

public sealed record NestedMembersQuery(IReadOnlyList<string>? Kinds = null, int? MaxDepth = null, bool DirectOnly = false, PageRequest? Page = null);

public sealed record NestedMember(IdentityRef Identity, int Depth);

public sealed record GroupMembership(IdentityRef Group, int Depth);

public sealed record BlastRadiusQuery(IReadOnlyList<string>? DataSourceKinds = null);

public sealed record DataSourceRoots(Guid Id, int Roots);

public sealed record RightCounts(int Read, int Write, int Full);

public sealed record GroupCounts(int Direct, int Nested);

public sealed record BlastRadius(
    int ReachableRoots,
    IReadOnlyDictionary<string, int> ByKind,
    IReadOnlyList<DataSourceRoots> ByDataSource,
    RightCounts ByRight,
    IReadOnlyDictionary<string, int>? BySensitivity,
    int ViaBroadOnly,
    int DirectEntries,
    GroupCounts Groups,
    int Manages,
    int Owns,
    bool Privileged);

public sealed record ReachableRootsFilter(
    IReadOnlyList<Guid>? DataSourceIds = null,
    IReadOnlyList<string>? DataSourceKinds = null,
    IReadOnlyList<string>? ResourceKinds = null,
    RightsLevel MinimumLevel = RightsLevel.Read,
    bool ViaBroadOnly = false,
    bool DirectOnly = false);

public sealed record ReachableRoot(Guid ResourceId, Guid DataSourceId, string Kind, string Path, string[] Rights, string Level, IReadOnlyList<Guid>? BroadVia, bool Direct);

public sealed record ReportingLine(Guid IdentityId, Guid ManagerIdentityId, string? DisplayName, string? Department, string? JobTitle, string? Email, Guid? DataSourceId);

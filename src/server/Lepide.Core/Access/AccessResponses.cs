namespace Lepide.Core.Access;

/// <summary>The answers of the members, roles and API key endpoints (core.md §4.2), named so the API description carries their shapes.</summary>
public sealed record IdName(Guid Id, string Name);

public sealed record IdDisplayName(Guid Id, string DisplayName);

public sealed record MemberItem(Guid Id, Guid UserId, string PrincipalKind, Guid PrincipalId, string DisplayName, string Login, string? Domain, string Type,
    IdName Role, ScopeBody? Scope, IReadOnlyList<string> ThroughGroups, string Status, bool BuiltIn, bool MfaEnrolled, DateTimeOffset AddedAt,
    DateTimeOffset? LastSignInAt, DateTimeOffset? CanApproveFrom, int Version);

public sealed record MemberPage(IReadOnlyList<MemberItem> Items, int Page, int PageSize, long Total, bool TotalIsEstimate);

public sealed record UserItem(Guid Id, string DisplayName, string Login, string? Email, string Kind, string Status, bool BuiltIn, int Version);

public sealed record AddUserResponse(UserItem User, MemberItem? Assignment, string? TemporaryPassword, bool? Reactivated, bool? SecretAlreadyReturned);

public sealed record TemporaryPasswordResponse(string? TemporaryPassword, bool? SecretAlreadyReturned);

public sealed record ItemError(string Code, string Detail);

public sealed record ItemResult(Guid Id, string Status, ItemError? Error);

public sealed record BulkResults(IReadOnlyList<ItemResult> Results);

public sealed record RoleItem(Guid Id, string Name, string Description, bool BuiltIn, long MemberCount, IReadOnlyList<string> PermissionKeys, int Version);

public sealed record RoleList(IReadOnlyList<RoleItem> Items, string? NextCursor, int? Total);

public sealed record PermissionItem(string Key, string Module, string Description, bool HighImpact);

public sealed record PermissionList(IReadOnlyList<PermissionItem> Items, string? NextCursor, int? Total);

public sealed record ApiKeyItem(Guid Id, string Name, string Prefix, IdName? Role, IdDisplayName CreatedBy, DateTimeOffset CreatedAt, IdDisplayName? LastRotatedBy,
    DateTimeOffset? LastRotatedAt, DateTimeOffset? ExpiresAt, DateTimeOffset? LastUsedAt, string Status);

public sealed record ApiKeyList(IReadOnlyList<ApiKeyItem> Items, string? NextCursor, int? Total);

public sealed record ApiKeyWithSecret(ApiKeyItem? ApiKey, string? Key, bool? SecretAlreadyReturned);

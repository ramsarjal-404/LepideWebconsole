using System.Text.Json.Nodes;

namespace Lepide.Contracts.Collection.V1;

// Schema version 1 of the collector's record streams (core-collection.md §9.7.1). Every field is nullable so that a record missing one is
// read and then judged by the server's rules, never refused by the parser. Unknown fields are ignored.

/// <summary>An actor, a member or a trustee as the collector names it: by its key in the source, by SID, or both.</summary>
public sealed record PrincipalRef(string? SourceKey, string? Sid, string? Name);

public sealed record EventTarget(string? Kind, string? SourceKey, string? Sid, string? Path, string? Class, string? Name);

/// <summary>One attribute change; <c>old</c> and <c>new</c> are kept as the collector sent them.</summary>
public sealed record EventChangeV1(string? Attribute, JsonNode? Old, JsonNode? New);

/// <summary>A record of the <c>events</c> stream.</summary>
public sealed record EventRecordV1(
    string? SourceEventId,
    DateTimeOffset? OccurredAt,
    string? Category,
    string? Operation,
    string? Outcome,
    PrincipalRef? Actor,
    EventTarget? Target,
    EventChangeV1[]? What,
    string? WhereHost,
    string? FromHost,
    string? FromIp,
    string? DedupeKey,
    string[]? SourceRecords,
    JsonObject? Extra);

/// <summary>A record of the <c>health</c> stream: a health event, or one of the scan markers.</summary>
public sealed record HealthRecordV1(
    string? Kind,
    string? State,
    string? Severity,
    string? Detail,
    string? OccurrenceKey,
    DateTimeOffset? ObservedAt,
    Guid? ScanRunId,
    string? ScanKind,
    string? Outcome,
    bool? Complete,
    JsonObject? Counts,
    JsonObject? Error,
    Dictionary<string, long>? LastSequences,
    DateTimeOffset? GapFrom,
    DateTimeOffset? GapTo,
    string? Host);

/// <summary>A record of the <c>identities</c> stream.</summary>
public sealed record IdentityRecordV1(
    string? Op,
    string? SourceKey,
    string? Kind,
    string? Sid,
    string? Name,
    string? DisplayName,
    string? Upn,
    string? Email,
    string? DistinguishedName,
    bool? Enabled,
    DateTimeOffset? LastLogonAt,
    DateTimeOffset? PasswordLastSetAt,
    JsonObject? Attributes,
    DateTimeOffset? ObservedAt);

public sealed record MemberRef(string? SourceKey, string? Sid);

/// <summary>A record of the <c>memberships</c> stream. <c>replace</c> carries the whole member list of one group.</summary>
public sealed record MembershipRecordV1(string? Op, string? GroupKey, MemberRef? Member, MemberRef[]? Members, bool? Primary, DateTimeOffset? ObservedAt);

/// <summary>The trustee of a permission entry: a SID, a key in the source, or a sharing link.</summary>
public sealed record TrusteeRefV1(string? Sid, string? SourceKey, string? LinkId);

/// <summary>One entry of a <c>permissions</c> record (§9.9.3 step 4).</summary>
public sealed record PermissionEntryV1(
    int? Ordinal,
    string? EntryKey,
    TrusteeRefV1? Trustee,
    string[]? Rights,
    long? RawMask,
    int? InheritanceFlags,
    int? PropagationFlags,
    bool? Allow,
    bool? Inherited,
    string[]? AppliesTo,
    string? Scope,
    DateTimeOffset? ExpiresAt);

/// <summary>A record of the <c>permissions</c> stream: it replaces every entry of that <c>source</c> on the resource.</summary>
public sealed record PermissionRecordV1(
    string? Op,
    string? ResourceKey,
    string? Source,
    bool? Protected,
    string? OwnerSid,
    bool? PermissionRoot,
    PermissionEntryV1[]? Entries,
    DateTimeOffset? ObservedAt);

/// <summary>A record of the <c>resources</c> stream.</summary>
public sealed record ResourceRecordV1(
    string? Op,
    string? SourceKey,
    string? Kind,
    string? ParentKey,
    string? Path,
    string? Name,
    string? OwnerSid,
    long? SizeBytes,
    DateTimeOffset? ModifiedAt,
    JsonObject? Attributes,
    DateTimeOffset? ObservedAt);

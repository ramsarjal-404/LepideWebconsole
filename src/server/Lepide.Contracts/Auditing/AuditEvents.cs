using System.Collections.Frozen;
using System.Text.Json.Nodes;

namespace Lepide.Contracts.Auditing;

/// <summary>One attribute change of an audit event: <c>{ attribute, old, new }</c> (auditor.md §3.2).</summary>
public sealed record AuditEventChange(string Attribute, string? Old, string? New);

/// <summary>
/// A normalised audit event as Core's ingestion hands it to Auditor (core-collection.md §3.4, §9.7.3; auditor.md §3.2). The connector
/// decides <see cref="Category"/> and <see cref="Operation"/>; ingestion resolves actor and target to identity and resource IDs.
/// <see cref="OccurredAt"/> is the source's time and is never replaced. <see cref="MemberIdentityId"/> is the member of an
/// <c>add_member</c> or <c>remove_member</c>, when ingestion resolved it.
/// </summary>
public sealed record AuditEventRecord
{
    public required Guid DataSourceId { get; init; }

    public required DateTimeOffset OccurredAt { get; init; }

    public required string Category { get; init; }

    public required string Operation { get; init; }

    public required string Outcome { get; init; }

    public required string DedupeKey { get; init; }

    public Guid? ActorIdentityId { get; init; }

    public string? ActorName { get; init; }

    public string? TargetKind { get; init; }

    public Guid? TargetResourceId { get; init; }

    public Guid? TargetIdentityId { get; init; }

    public string? TargetPath { get; init; }

    public string? TargetClass { get; init; }

    public IReadOnlyList<AuditEventChange> Changes { get; init; } = [];

    public JsonObject? Extra { get; init; }

    public IReadOnlyList<string> SourceRecords { get; init; } = [];

    public string? WhereHost { get; init; }

    public string? FromHost { get; init; }

    public string? FromIp { get; init; }

    public string? SourceEventId { get; init; }

    public Guid? MemberIdentityId { get; init; }
}

/// <summary>The sink's answer for one record (auditor.md §3.3): <c>stored</c>, <c>duplicate</c>, <c>older_than_retention</c> or
/// <c>invalid</c> with the sink's <see cref="Reason"/> and, where it applies, the <see cref="Field"/>.</summary>
public sealed record AuditEventOutcome(string Status, string? Reason = null, string? Field = null)
{
    public static AuditEventOutcome Stored { get; } = new("stored");

    public static AuditEventOutcome Duplicate { get; } = new("duplicate");

    public static AuditEventOutcome OlderThanRetention { get; } = new("older_than_retention");

    public static AuditEventOutcome Invalid(string reason, string? field = null) => new("invalid", reason, field);
}

/// <summary>
/// Stores audit events exactly once (auditor.md §9.1). Called inside the caller's tenant transaction; returns one outcome per record in the
/// same order and never throws for a single bad record. It throws only when the database fails, which rolls the caller's batch back.
/// </summary>
public interface IAuditEventSink
{
    Task<IReadOnlyList<AuditEventOutcome>> AppendAsync(IReadOnlyList<AuditEventRecord> records, CancellationToken ct);
}

/// <summary>The categories and operations Auditor stores (auditor.md §9.2). A value is never reused for another meaning.</summary>
public static class AuditVocabulary
{
    public static FrozenDictionary<string, FrozenSet<string>> Operations { get; } = new Dictionary<string, string[]>
    {
        ["directory_change"] = ["create", "modify", "delete", "move", "rename", "undelete", "add_member", "remove_member", "password_reset", "password_change", "enable", "disable"],
        ["policy_change"] = ["create", "modify", "delete"],
        ["logon"] = ["logon", "logon_failed", "logoff", "lockout", "unlock"],
        ["file_activity"] = ["create", "read", "modify", "delete", "move", "rename"],
        ["permission_change"] = ["permission_change", "owner_change", "add_member", "remove_member"],
        ["sharing"] = ["share", "unshare"],
        ["mailbox"] = ["read", "send", "delete", "modify", "permission_change"],
        ["copilot"] = ["copilot_interaction"],
    }.ToFrozenDictionary(p => p.Key, p => p.Value.ToFrozenSet(StringComparer.Ordinal), StringComparer.Ordinal);
}

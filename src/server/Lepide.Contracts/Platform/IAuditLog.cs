using System.Text.Json.Nodes;

namespace Lepide.Contracts.Platform;

/// <summary>Who did something. Usually the signed-in user or API key; <c>service</c> for the server itself and for unknown sign-in names.</summary>
public sealed record AuditActor(string Kind, Guid? Id, string Name)
{
    public static AuditActor Service(string name = "Lepide") => new("service", null, name);

    public static AuditActor Unknown { get; } = new("service", null, "Unknown");
}

/// <summary>
/// One platform audit entry (core.md §9.4). <see cref="Action"/> is <c>&lt;module&gt;.&lt;resource&gt;.&lt;past-tense verb&gt;</c>;
/// <see cref="Summary"/> is the British English sentence shown in the Action column.
/// </summary>
public sealed record AuditEntry(
    string Action,
    string Summary,
    string Outcome = "success",
    string? TargetKind = null,
    string? TargetId = null,
    string? TargetName = null,
    JsonObject? Details = null,
    AuditActor? Actor = null);

/// <summary>
/// Appends to the tenant's platform audit log in the same transaction as the change (core.md §9.4, §9.11). Entries are written when the
/// request's tenant session commits; an entry appended outside a committed session is never written.
/// </summary>
public interface IAuditLog
{
    void Append(AuditEntry entry);

    /// <summary>Entries committed during this request; read by the audit-entry rule.</summary>
    int CommittedCount { get; }
}

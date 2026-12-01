using System.Text.Json.Nodes;

namespace Lepide.Contracts.Platform;

/// <summary>A tenant setting's value with who last changed it and when (core.md §8.1).</summary>
public sealed record SettingWithAudit<T>(T Value, IReadOnlyList<Guid> ChangedBy, DateTimeOffset? ChangedAt);

/// <summary>Tenant settings registered by modules (core.md §8.1). A setting never changed answers its default.</summary>
public interface ISettings
{
    Task<T> GetAsync<T>(string key, CancellationToken ct);

    Task<SettingWithAudit<T>> GetWithAuditAsync<T>(string key, CancellationToken ct);

    Task<JsonNode?> GetRawAsync(string key, CancellationToken ct);
}

/// <summary>Publishes a domain event through the outbox, in the same transaction as the change (API §2.1).</summary>
public interface IEventPublisher
{
    void Publish(string type, object data, string? subjectKind = null, string? subjectId = null);
}

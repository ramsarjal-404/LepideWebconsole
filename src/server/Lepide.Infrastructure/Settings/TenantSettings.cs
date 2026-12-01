using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Modules;

namespace Lepide.Infrastructure.Settings;

/// <summary>Every setting registered by the modules of this build.</summary>
public sealed class SettingsRegistry
{
    private readonly Dictionary<string, SettingDefinition> _definitions;

    public SettingsRegistry(IEnumerable<IModule> modules)
    {
        _definitions = [];
        foreach (var definition in modules.SelectMany(m => m.Settings))
        {
            if (!_definitions.TryAdd(definition.Key, definition))
            {
                throw new InvalidOperationException($"Setting {definition.Key} is registered twice.");
            }
        }
    }

    public IReadOnlyCollection<SettingDefinition> All => _definitions.Values;

    public SettingDefinition? Find(string key) => _definitions.GetValueOrDefault(key);
}

/// <summary>Reads tenant settings through the request's tenant session (so a read inside a transaction sees that transaction's writes).</summary>
public sealed class TenantSettings(SettingsRegistry registry, TenantSession session) : ISettings
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public async Task<JsonNode?> GetRawAsync(string key, CancellationToken ct) => (await ReadAsync(key, ct)).Value;

    public async Task<T> GetAsync<T>(string key, CancellationToken ct)
    {
        var node = await GetRawAsync(key, ct);
        return node is null ? default! : node.Deserialize<T>(Json)!;
    }

    public async Task<SettingWithAudit<T>> GetWithAuditAsync<T>(string key, CancellationToken ct)
    {
        var (value, changedBy, changedAt) = await ReadAsync(key, ct);
        return new SettingWithAudit<T>(value is null ? default! : value.Deserialize<T>(Json)!, changedBy, changedAt);
    }

    private async Task<(JsonNode? Value, IReadOnlyList<Guid> ChangedBy, DateTimeOffset? ChangedAt)> ReadAsync(string key, CancellationToken ct)
    {
        var definition = registry.Find(key) ?? throw new KeyNotFoundException($"Setting {key} is not registered.");
        await using var command = await session.CommandAsync("select value::text, changed_by_user_ids, updated_at from core.settings where key = $1", ct, key);
        await using var reader = await command.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct))
        {
            return (definition.Default(), [], null);
        }

        return (JsonNode.Parse(reader.GetString(0)), reader.GetFieldValue<Guid[]>(1), reader.GetFieldValue<DateTimeOffset>(2));
    }
}

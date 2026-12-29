namespace Lepide.Contracts.Collection;

/// <summary>A data source as other modules see it.</summary>
public sealed record DataSourceInfo(Guid Id, string Kind, string Name);

/// <summary>A configured data source with its collection status.</summary>
public sealed record DataSourceState(Guid Id, string Kind, string Name, string Status, string? StatusDetail);

/// <summary>Looks data sources up by ID for other modules (core-collection.md §8.5). Implemented by Core; no module reads its tables.</summary>
public interface IDataSourceDirectory
{
    /// <summary>The sources of this tenant among <paramref name="ids"/>, removed ones included; an unknown ID is left out.</summary>
    Task<IReadOnlyDictionary<Guid, DataSourceInfo>> GetManyAsync(IReadOnlyCollection<Guid> ids, CancellationToken ct);

    /// <summary>Every configured source of this tenant, by name; removed ones are left out.</summary>
    Task<IReadOnlyList<DataSourceState>> ListAsync(CancellationToken ct);
}

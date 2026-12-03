namespace Lepide.Contracts.Collection;

/// <summary>A data source as other modules see it.</summary>
public sealed record DataSourceInfo(Guid Id, string Kind, string Name);

/// <summary>Looks data sources up by ID for other modules (core-collection.md §8.5). Implemented by Core; no module reads its tables.</summary>
public interface IDataSourceDirectory
{
    /// <summary>The sources of this tenant among <paramref name="ids"/>, removed ones included; an unknown ID is left out.</summary>
    Task<IReadOnlyDictionary<Guid, DataSourceInfo>> GetManyAsync(IReadOnlyCollection<Guid> ids, CancellationToken ct);
}

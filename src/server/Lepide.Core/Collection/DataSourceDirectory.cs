using Lepide.Contracts.Collection;
using Lepide.Infrastructure.Data;

namespace Lepide.Core.Collection;

/// <summary>Core's <see cref="IDataSourceDirectory"/>: reads <c>core.data_sources</c> in the caller's tenant session.</summary>
public sealed class DataSourceDirectory(TenantSession session) : IDataSourceDirectory
{
    public async Task<IReadOnlyDictionary<Guid, DataSourceInfo>> GetManyAsync(IReadOnlyCollection<Guid> ids, CancellationToken ct)
    {
        var found = new Dictionary<Guid, DataSourceInfo>();
        if (ids.Count == 0)
        {
            return found;
        }

        await using var command = await session.CommandAsync("select id, kind, name from core.data_sources where id = any($1)", ct, ids.ToArray());
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            found[reader.GetGuid(0)] = new DataSourceInfo(reader.GetGuid(0), reader.GetString(1), reader.GetString(2));
        }

        return found;
    }
}

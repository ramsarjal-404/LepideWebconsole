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

    public async Task<IReadOnlyList<DataSourceState>> ListAsync(CancellationToken ct)
    {
        var all = new List<DataSourceState>();
        await using var command = await session.CommandAsync(
            "select id, kind, name, status, status_detail from core.data_sources where removed_at is null order by lower(name), id", ct);
        await using var reader = await command.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            all.Add(new DataSourceState(reader.GetGuid(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), reader.IsDBNull(4) ? null : reader.GetString(4)));
        }

        return all;
    }
}

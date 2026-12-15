using System.Text.Json;

namespace Lepide.Tests.Integration.LabExit;

/// <summary>
/// Reads the product's answers for a GT-03 manifest through the public API only: folders by path (<c>GET /resources</c>), identities by
/// SID (<c>GET /identities</c>), then <c>/graph/who-can-access?expandBroad=true</c>, <c>/graph/effective-access</c> and
/// <c>/graph/resource-grants</c>, every page. <paramref name="get"/> sends an authenticated GET and returns the JSON body: a signed-in
/// session in the integration tests, an API key against the lab.
/// </summary>
public sealed class ProductGraphReader(Func<string, Task<JsonElement>> get, Guid fileServerSourceId)
{
    private static string E(string text) => Uri.EscapeDataString(text);

    private async IAsyncEnumerable<JsonElement> AllAsync(string path)
    {
        var separator = path.Contains('?') ? '&' : '?';
        for (var page = 1; ; page++)
        {
            var list = await get($"{path}{separator}page={page}&pageSize=500");
            var items = list.GetProperty("items").EnumerateArray().ToList();
            foreach (var item in items)
            {
                yield return item;
            }

            if (items.Count < 500)
            {
                yield break;
            }
        }
    }

    private static string[] Rights(JsonElement item) => [.. item.GetProperty("rights").EnumerateArray().Select(r => r.GetString()!)];

    /// <summary>The folder at this UNC path in the file server source, or null when the product does not hold it.</summary>
    public async Task<Guid?> FolderAsync(string path)
    {
        await foreach (var item in AllAsync($"/api/v1/resources?filter[dataSourceId]={fileServerSourceId}&filter[kind][in]=folder&q={E(path)}"))
        {
            if (string.Equals(item.GetProperty("path").GetString(), path, StringComparison.OrdinalIgnoreCase))
            {
                return item.GetProperty("id").GetGuid();
            }
        }

        return null;
    }

    /// <summary>The identity with this SID, or null.</summary>
    public async Task<Guid?> IdentityAsync(string sid)
    {
        var list = await get($"/api/v1/identities?q={E(sid)}&pageSize=100");
        return list.GetProperty("items").EnumerateArray()
            .Where(i => string.Equals(i.GetProperty("sid").GetString(), sid, StringComparison.OrdinalIgnoreCase))
            .Select(i => (Guid?)i.GetProperty("id").GetGuid())
            .FirstOrDefault();
    }

    public async Task<List<ProductHolder>> WhoCanAccessAsync(Guid folder)
    {
        var holders = new List<ProductHolder>();
        await foreach (var item in AllAsync($"/api/v1/graph/who-can-access?resourceId={folder}&expandBroad=true"))
        {
            if (item.GetProperty("identity") is { ValueKind: JsonValueKind.Object } identity && identity.GetProperty("sid").GetString() is { } sid)
            {
                holders.Add(new ProductHolder(sid, Rights(item)));
            }
        }

        return holders;
    }

    public async Task<List<ProductReach>> EffectiveAccessAsync(Guid identity)
    {
        var reach = new List<ProductReach>();
        await foreach (var item in AllAsync($"/api/v1/graph/effective-access?identityId={identity}&filter[dataSourceId]={fileServerSourceId}"))
        {
            reach.Add(new ProductReach(item.GetProperty("resource").GetProperty("path").GetString()!, Rights(item)));
        }

        return reach;
    }

    public async Task<List<ProductGrant>> ResourceGrantsAsync(Guid folder)
    {
        var grants = await get($"/api/v1/graph/resource-grants?resourceId={folder}");
        static int? Int(JsonElement e, string name) => e.GetProperty(name).ValueKind == JsonValueKind.Number ? e.GetProperty(name).GetInt32() : null;
        return [.. grants.GetProperty("entries").EnumerateArray().OrderBy(e => e.GetProperty("ordinal").GetInt32()).Select(e => new ProductGrant(
            e.GetProperty("sid").GetString(),
            e.GetProperty("allow").GetBoolean(),
            e.GetProperty("rawMask").ValueKind == JsonValueKind.Number ? e.GetProperty("rawMask").GetInt64() : null,
            Int(e, "inheritanceFlags"),
            Int(e, "propagationFlags"),
            e.GetProperty("inherited").GetBoolean()))];
    }

    /// <summary>Every GT-03 difference between the manifest and the product. Empty means GT-03 passes.</summary>
    public async Task<List<string>> CompareAsync(AccessManifest manifest)
    {
        var differences = new List<string>();
        foreach (var folder in manifest.Folders)
        {
            if (await FolderAsync(folder.Path) is not { } id)
            {
                differences.Add($"{folder.Path}: the product holds no such folder");
                continue;
            }

            differences.AddRange(AccessComparison.WhoCanAccess(manifest, folder, await WhoCanAccessAsync(id)));
            differences.AddRange(AccessComparison.ResourceGrants(folder, await ResourceGrantsAsync(id)));
        }

        foreach (var identity in manifest.Identities)
        {
            if (await IdentityAsync(identity.Sid) is not { } id)
            {
                differences.Add($"{identity.Name} ({identity.Sid}): the product holds no such identity");
                continue;
            }

            differences.AddRange(AccessComparison.EffectiveAccess(manifest, identity.Sid, await EffectiveAccessAsync(id)));
        }

        return differences;
    }
}

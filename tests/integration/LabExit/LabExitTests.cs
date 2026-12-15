using System.Net.Http.Headers;
using System.Text.Json;
using Npgsql;

namespace Lepide.Tests.Integration.LabExit;

/// <summary>
/// The M4 exit tests, GT-02 and GT-03 (06-QA-STRATEGY.md, core-collection.md §10.2), against the product deployed on the build machine and
/// the Hyper-V lab <c>lab.lepide.test</c>. They are not part of ci (<c>Category=Lab</c>); <c>build.ps1 lab-exit</c> runs them after the
/// lab scripts. Without the lab settings they fail and say what is missing: they never pass or skip silently.
/// <list type="bullet">
/// <item><c>LEPIDE_LAB_URL</c>: the product's address, for example https://lepide.lab.lepide.test</item>
/// <item><c>LEPIDE_LAB_API_KEY</c>: an API key whose role holds core.graph.query, core.resources.view, core.identities.view and core.data_sources.view</item>
/// <item><c>LEPIDE_LAB_SHARES_MANIFEST</c>: the shares-*.json that lab/build-shares.ps1 wrote on fs01 (GT-03)</item>
/// <item><c>LEPIDE_LAB_CHANGES_MANIFEST</c>: the file-changes-*.json that lab/run-file-changes.ps1 wrote (GT-02)</item>
/// <item><c>LEPIDE_LAB_TENANT_DB</c>: a read-only connection string to the tenant's database (GT-02 reads auditor.audit_events)</item>
/// </list>
/// </summary>
[Trait("Category", "Lab")]
public sealed class LabExitTests
{
    private static string Setting(string name) =>
        Environment.GetEnvironmentVariable(name) is { Length: > 0 } value
            ? value
            : throw new InvalidOperationException($"{name} is not set. The lab exit tests run with build.ps1 lab-exit after the lab scripts (lab/README.md).");

    private static HttpClient Client()
    {
        var client = new HttpClient { BaseAddress = new Uri(Setting("LEPIDE_LAB_URL")), Timeout = TimeSpan.FromMinutes(2) };
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", Setting("LEPIDE_LAB_API_KEY"));
        return client;
    }

    private static Func<string, Task<JsonElement>> Getter(HttpClient client) => async path =>
    {
        using var response = await client.GetAsync(path);
        var body = await response.Content.ReadAsStringAsync();
        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException($"GET {path}: {(int)response.StatusCode} {body}");
        }

        return JsonDocument.Parse(body).RootElement.Clone();
    };

    /// <summary>The file server source whose host is the manifest's.</summary>
    private static async Task<Guid> SourceAsync(Func<string, Task<JsonElement>> get, string host)
    {
        var list = await get("/api/v1/data-sources?filter[kind]=windows_file_server");
        return list.GetProperty("items").EnumerateArray()
            .Where(s => string.Equals(s.GetProperty("fileServer").GetProperty("host").GetString(), host, StringComparison.OrdinalIgnoreCase))
            .Select(s => s.GetProperty("id").GetGuid())
            .FirstOrDefault() is { } id && id != Guid.Empty
            ? id
            : throw new InvalidOperationException($"No file server {host} is configured in the product. Add it on Settings › Add data source › File server.");
    }

    private static void Pass(List<string> differences, string what) =>
        Assert.True(differences.Count == 0, $"{what}: {differences.Count} differences\n" + string.Join('\n', differences.Take(200)));

    [Fact]
    public async Task GT_03_effective_access_matches_Windows_own_access_check_both_ways()
    {
        var manifest = AccessManifest.Load(Setting("LEPIDE_LAB_SHARES_MANIFEST"));
        using var client = Client();
        var get = Getter(client);
        var reader = new ProductGraphReader(get, await SourceAsync(get, manifest.Host));
        Pass(await reader.CompareAsync(manifest), "GT-03");
    }

    [Fact]
    public async Task GT_02_each_file_change_is_stored_once_and_the_dropped_permission_change_is_in_the_graph()
    {
        var manifest = FileChangeManifest.Load(Setting("LEPIDE_LAB_CHANGES_MANIFEST"));
        using var client = Client();
        var get = Getter(client);
        var source = await SourceAsync(get, manifest.Host);

        // Collection may take up to 5 minutes after the last action (core-collection.md §10.2).
        var deadline = manifest.FinishedAt.AddMinutes(5);
        List<string> differences;
        for (;;)
        {
            differences = FileChangeComparison.Compare(manifest, await StoredAsync(source, manifest));
            if (differences.Count == 0 || DateTimeOffset.UtcNow > deadline)
            {
                break;
            }

            await Task.Delay(TimeSpan.FromSeconds(15));
        }

        // The dropped permission change still reaches the graph: the folder's grants hold the new entry.
        var reader = new ProductGraphReader(get, source);
        foreach (var action in manifest.Actions.Where(a => a.Dropped && a.ExpectedGrant is not null))
        {
            if (await reader.FolderAsync(action.Path) is not { } folder)
            {
                differences.Add($"{action.Step}: the product holds no folder {action.Path}");
                continue;
            }

            var grant = action.ExpectedGrant!;
            var grants = await reader.ResourceGrantsAsync(folder);
            if (!grants.Any(g => string.Equals(g.Sid, grant.Sid, StringComparison.OrdinalIgnoreCase) && g.Allow == grant.Allow && g.Mask == grant.Mask))
            {
                differences.Add($"{action.Step}: {action.Path} has no {(grant.Allow ? "allow" : "deny")} 0x{grant.Mask:X} for {grant.Sid} in the graph");
            }
        }

        Pass(differences, "GT-02");
    }

    private static async Task<List<StoredFileEvent>> StoredAsync(Guid source, FileChangeManifest manifest)
    {
        await using var connection = new NpgsqlConnection(Setting("LEPIDE_LAB_TENANT_DB"));
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand("""
            select e.occurred_at, e.operation, e.target_path, i.sid, e.from_ip
            from auditor.audit_events e
            left join core.identities i on i.id = e.actor_identity_id
            where e.data_source_id = $1 and e.category like 'file%' and e.occurred_at between $2 and $3
            """, connection);
        command.Parameters.Add(new NpgsqlParameter { Value = source });
        command.Parameters.Add(new NpgsqlParameter { Value = manifest.StartedAt.AddMinutes(-1) });
        command.Parameters.Add(new NpgsqlParameter { Value = manifest.FinishedAt.AddMinutes(2) });
        var events = new List<StoredFileEvent>();
        await using var reader = await command.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            events.Add(new StoredFileEvent(reader.GetFieldValue<DateTimeOffset>(0), reader.GetString(1), reader.IsDBNull(2) ? null : reader.GetString(2),
                reader.IsDBNull(3) ? null : reader.GetString(3), reader.IsDBNull(4) ? null : reader.GetString(4)));
        }

        return events;
    }
}

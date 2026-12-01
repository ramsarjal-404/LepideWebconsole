using Microsoft.AspNetCore.Mvc.Testing;

namespace Lepide.Tests.Contract;

/// <summary>Stack §7: the OpenAPI document in the repository matches the running server.
/// To accept a reviewed change, run <c>build.ps1 openapi</c>, which sets LEPIDE_UPDATE_OPENAPI=1.</summary>
public sealed class OpenApiDocumentTests(WebApplicationFactory<Program> factory) : IClassFixture<WebApplicationFactory<Program>>
{
    [Fact]
    public async Task Committed_document_matches_running_server()
    {
        var client = factory.CreateClient();
        var generated = Normalise(await client.GetStringAsync(new Uri("/openapi/v1.json", UriKind.Relative)));
        var path = Path.Combine(RepositoryRoot(), "src", "server", "openapi", "v1.json");

        if (Environment.GetEnvironmentVariable("LEPIDE_UPDATE_OPENAPI") == "1")
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            await File.WriteAllTextAsync(path, generated);
        }

        Assert.True(File.Exists(path), $"Missing committed OpenAPI document at {path}. Run build.ps1 openapi.");
        var committed = Normalise(await File.ReadAllTextAsync(path));
        Assert.True(committed == generated, "The OpenAPI document differs from the running server. Review the change and run build.ps1 openapi.");
    }

    private static string Normalise(string json) => json.Replace("\r\n", "\n", StringComparison.Ordinal).Trim() + "\n";

    internal static string RepositoryRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "global.json")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("Repository root not found.");
    }
}

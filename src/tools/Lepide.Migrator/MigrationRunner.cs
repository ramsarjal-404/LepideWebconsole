using System.Reflection;
using System.Text.RegularExpressions;
using DbUp;
using DbUp.Engine;
using DbUp.Engine.Output;

namespace Lepide.Migrator;

/// <summary>
/// Applies the numbered, forward-only SQL migrations (stack §1, core.md §9.12). Runs as the owner role.
/// Each database keeps its own DbUp journal (<c>schemaversions</c>).
/// Tenant scripts live in <c>db/tenant/&lt;schema&gt;/</c> and are ordered by one global number across the schema folders.
/// </summary>
public static partial class MigrationRunner
{
    private static readonly Assembly ScriptAssembly = typeof(MigrationRunner).Assembly;

    public static IReadOnlyList<SqlScript> ControlScripts() => Scripts("db/control/");

    public static IReadOnlyList<SqlScript> TenantScripts() => Scripts("db/tenant/");

    /// <summary>Applies control-plane migrations. Returns the names of the scripts applied.</summary>
    public static IReadOnlyList<string> MigrateControl(string ownerConnectionString, string appRole, TextWriter? log = null)
        => Run(ownerConnectionString, ControlScripts(), new Dictionary<string, string> { ["app_role"] = QuoteRole(appRole) }, log);

    /// <summary>Applies tenant migrations to one tenant database.</summary>
    public static IReadOnlyList<string> MigrateTenant(string ownerConnectionString, Guid tenantId, string appRole, TextWriter? log = null)
        => Run(ownerConnectionString, TenantScripts(), new Dictionary<string, string>
        {
            ["tenant_id"] = tenantId.ToString("D"),
            ["app_role"] = QuoteRole(appRole),
        }, log);

    private static IReadOnlyList<string> Run(string connectionString, IReadOnlyList<SqlScript> scripts, Dictionary<string, string> variables, TextWriter? log)
    {
        var upgrader = DeployChanges.To
            .PostgresqlDatabase(connectionString)
            .WithScripts(scripts)
            .WithVariables(variables)
            .WithTransactionPerScript()
            .LogTo(new WriterLog(log ?? TextWriter.Null))
            .Build();

        var result = upgrader.PerformUpgrade();
        if (!result.Successful)
        {
            throw new MigrationFailedException(result.ErrorScript?.Name ?? "(unknown)", result.Error);
        }

        return result.Scripts.Select(s => s.Name).ToList();
    }

    private static List<SqlScript> Scripts(string prefix)
    {
        var scripts = new List<(int Number, string Name, string Body)>();
        // MSBuild may write the folder part of the resource name with backslashes.
        foreach (var resource in ScriptAssembly.GetManifestResourceNames().Where(n => n.Replace(Path.DirectorySeparatorChar, '/').StartsWith(prefix, StringComparison.Ordinal)))
        {
            var normalised = resource.Replace(Path.DirectorySeparatorChar, '/');
            var fileName = normalised[(normalised.LastIndexOf('/') + 1)..];
            var match = NumberPattern().Match(fileName);
            if (!match.Success)
            {
                throw new InvalidOperationException($"Migration '{resource}' must start with a four-digit number.");
            }

            using var stream = ScriptAssembly.GetManifestResourceStream(resource)!;
            using var reader = new StreamReader(stream);
            scripts.Add((int.Parse(match.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture), fileName, reader.ReadToEnd()));
        }

        var duplicate = scripts.GroupBy(s => s.Number).FirstOrDefault(g => g.Count() > 1);
        if (duplicate is not null)
        {
            throw new InvalidOperationException($"Two migrations share number {duplicate.Key:0000}: {string.Join(", ", duplicate.Select(d => d.Name))}.");
        }

        if (scripts.Count == 0)
        {
            throw new InvalidOperationException($"No migrations were found under {prefix}.");
        }

        // The journal records the file name; the number fixes the order across schema folders.
        return scripts.OrderBy(s => s.Number).Select(s => new SqlScript(s.Name, s.Body)).ToList();
    }

    private static string QuoteRole(string role)
    {
        if (!RolePattern().IsMatch(role))
        {
            throw new ArgumentException($"Role name '{role}' is not allowed.", nameof(role));
        }

        return role;
    }

    [GeneratedRegex(@"^(\d{4})_[a-z0-9_]+\.sql$")]
    private static partial Regex NumberPattern();

    [GeneratedRegex("^[a-z_][a-z0-9_]{0,62}$")]
    private static partial Regex RolePattern();

    private sealed class WriterLog(TextWriter writer) : IUpgradeLog
    {
        public void LogTrace(string format, params object[] args) { }

        public void LogDebug(string format, params object[] args) { }

        public void LogInformation(string format, params object[] args) => writer.WriteLine(format, args);

        public void LogWarning(string format, params object[] args) => writer.WriteLine("warning: " + format, args);

        public void LogError(string format, params object[] args) => writer.WriteLine("error: " + format, args);

        public void LogError(Exception ex, string format, params object[] args) => writer.WriteLine("error: " + format + " " + ex.Message, args);
    }
}

public sealed class MigrationFailedException(string script, Exception? inner)
    : Exception($"Migration {script} failed: {inner?.Message}", inner)
{
    public string Script { get; } = script;
}

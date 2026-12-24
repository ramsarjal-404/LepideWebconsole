using System.Text.Json;
using System.Text.Json.Serialization;
using Lepide.Infrastructure.Security;
using Npgsql;

namespace Lepide.Infrastructure.Configuration;

/// <summary>
/// The server's connection settings (core.md §9.12). Read from <c>%ProgramData%\Lepide\server.json</c>; in development the
/// environment variables LEPIDE_DB_HOST, LEPIDE_DB_PORT, LEPIDE_DB_APP_USER, LEPIDE_DB_APP_PASSWORD, LEPIDE_DB_OWNER_USER and
/// LEPIDE_DB_OWNER_PASSWORD (and LEPIDE_DB_PREFIX, LEPIDE_KEYS_DIR, LEPIDE_PACKAGES_DIR, LEPIDE_HTTPS_PORT) take precedence over the file.
/// </summary>
public sealed record ServerConfiguration
{
    public const string DefaultDatabasePrefix = "lepide_";

    public string DbHost { get; init; } = "localhost";

    public int DbPort { get; init; } = 5432;

    public string AppUser { get; init; } = "lepide_app";

    public string AppPassword { get; init; } = "";

    public string OwnerUser { get; init; } = "lepide_owner";

    public string OwnerPassword { get; init; } = "";

    public int HttpsPort { get; init; } = 443;

    public IReadOnlyList<string> TrustedProxies { get; init; } = [];

    /// <summary>
    /// Prefix of every database name: <c>&lt;prefix&gt;control</c> and <c>&lt;prefix&gt;t_&lt;short id&gt;</c>.
    /// <c>lepide_</c> in every installation; the test suites use their own prefix so runs never meet the developer's databases.
    /// </summary>
    public string DatabasePrefix { get; init; } = DefaultDatabasePrefix;

    /// <summary>Folder of the master key file. Default <c>%ProgramData%\Lepide\keys</c>.</summary>
    public string KeysDirectory { get; init; } = Path.Combine(ProgramDataLepide, "keys");

    /// <summary>Folder of the installers this server hands out: <c>collector\</c> holds the collector's (core-collection.md §3). Default <c>%ProgramData%\Lepide\packages</c>.</summary>
    public string PackagesDirectory { get; init; } = Path.Combine(ProgramDataLepide, "packages");

    public static string ProgramDataLepide =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Lepide");

    public string ControlDatabase => DatabasePrefix + "control";

    public string TenantDatabase(string shortId) => DatabasePrefix + "t_" + shortId;

    public string AppConnectionString(string database) => Build(database, AppUser, AppPassword);

    public string OwnerConnectionString(string database) => Build(database, OwnerUser, OwnerPassword);

    private string Build(string database, string user, string password) => new NpgsqlConnectionStringBuilder
    {
        Host = DbHost,
        Port = DbPort,
        Database = database,
        Username = user,
        Password = password,
        Timezone = "UTC",
        Pooling = true,
        MaxPoolSize = 50,
    }.ConnectionString;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>Loads the file (passwords unprotected with <paramref name="protector"/>) and applies environment overrides.</summary>
    public static ServerConfiguration Load(string? path, IMachineProtector protector, Func<string, string?>? environment = null)
    {
        environment ??= Environment.GetEnvironmentVariable;
        var config = new ServerConfiguration();
        path ??= Path.Combine(ProgramDataLepide, "server.json");
        if (File.Exists(path))
        {
            var file = JsonSerializer.Deserialize<ServerJson>(File.ReadAllText(path), JsonOptions)
                ?? throw new InvalidOperationException($"{path} is empty.");
            config = config with
            {
                DbHost = file.DbHost ?? config.DbHost,
                DbPort = file.DbPort ?? config.DbPort,
                AppUser = file.AppUser ?? config.AppUser,
                AppPassword = file.AppPasswordProtected is null ? "" : protector.UnprotectString(file.AppPasswordProtected),
                OwnerUser = file.OwnerUser ?? config.OwnerUser,
                OwnerPassword = file.OwnerPasswordProtected is null ? "" : protector.UnprotectString(file.OwnerPasswordProtected),
                HttpsPort = file.HttpsPort ?? config.HttpsPort,
                TrustedProxies = file.TrustedProxies ?? [],
                DatabasePrefix = file.DatabasePrefix ?? config.DatabasePrefix,
                KeysDirectory = file.KeysDirectory ?? config.KeysDirectory,
            };
        }

        return config with
        {
            DbHost = environment("LEPIDE_DB_HOST") ?? config.DbHost,
            DbPort = int.TryParse(environment("LEPIDE_DB_PORT"), out var port) ? port : config.DbPort,
            AppUser = environment("LEPIDE_DB_APP_USER") ?? config.AppUser,
            AppPassword = environment("LEPIDE_DB_APP_PASSWORD") ?? config.AppPassword,
            OwnerUser = environment("LEPIDE_DB_OWNER_USER") ?? config.OwnerUser,
            OwnerPassword = environment("LEPIDE_DB_OWNER_PASSWORD") ?? config.OwnerPassword,
            DatabasePrefix = environment("LEPIDE_DB_PREFIX") ?? config.DatabasePrefix,
            KeysDirectory = environment("LEPIDE_KEYS_DIR") ?? config.KeysDirectory,
            PackagesDirectory = environment("LEPIDE_PACKAGES_DIR") ?? config.PackagesDirectory,
            HttpsPort = int.TryParse(environment("LEPIDE_HTTPS_PORT"), out var httpsPort) ? httpsPort : config.HttpsPort,
        };
    }

    /// <summary>Writes the file with both passwords protected (used by <c>Lepide.Admin init</c>).</summary>
    public void Save(string path, IMachineProtector protector)
    {
        var file = new ServerJson
        {
            DbHost = DbHost,
            DbPort = DbPort,
            AppUser = AppUser,
            AppPasswordProtected = protector.ProtectString(AppPassword),
            OwnerUser = OwnerUser,
            OwnerPasswordProtected = protector.ProtectString(OwnerPassword),
            HttpsPort = HttpsPort,
            TrustedProxies = [.. TrustedProxies],
            DatabasePrefix = DatabasePrefix == DefaultDatabasePrefix ? null : DatabasePrefix,
            KeysDirectory = KeysDirectory,
        };
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, JsonSerializer.Serialize(file, JsonOptions));
        protector.RestrictFileAccess(path);
    }

    private sealed class ServerJson
    {
        public string? DbHost { get; set; }

        public int? DbPort { get; set; }

        public string? AppUser { get; set; }

        public string? AppPasswordProtected { get; set; }

        public string? OwnerUser { get; set; }

        public string? OwnerPasswordProtected { get; set; }

        public int? HttpsPort { get; set; }

        public List<string>? TrustedProxies { get; set; }

        public string? DatabasePrefix { get; set; }

        public string? KeysDirectory { get; set; }
    }
}

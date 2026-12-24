using System.Runtime.Versioning;
using Lepide.Admin;
using Lepide.Infrastructure.Configuration;
using Lepide.Infrastructure.Security;
using Npgsql;

namespace Lepide.Tests.Integration.Infrastructure;

/// <summary>
/// A throwaway installation in the build machine's PostgreSQL 17: its own database prefix and its own two roles, so it never meets the
/// developer's databases or another run's. Created by <c>Lepide.Admin init</c>'s own code; removed on dispose.
/// The superuser password comes from LEPIDE_TEST_PG_PASSWORD or the user's pgpass.conf; it is never written anywhere.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class TestInstallation : IAsyncDisposable
{
    public const string AdminEmail = "admin@corp.example.com";
    public const string AdminPassword = "Correct-Horse-Battery-77";
    public const string OperatorPassword = "Operator-Password-1234";

    private TestInstallation(ServerConfiguration config, MasterKey key, InitResult init, string keysDirectory)
    {
        Config = config;
        MasterKey = key;
        Init = init;
        KeysDirectory = keysDirectory;
    }

    public ServerConfiguration Config { get; }

    public MasterKey MasterKey { get; }

    public InitResult Init { get; }

    public string KeysDirectory { get; }

    public static string Prefix() => "lt" + Guid.NewGuid().ToString("N")[..10] + "_";

    public static ServerConfiguration Template(string prefix, string keysDirectory) => new()
    {
        DbHost = "localhost",
        DbPort = 5432,
        DatabasePrefix = prefix,
        OwnerUser = prefix + "owner",
        AppUser = prefix + "app",
        KeysDirectory = keysDirectory,
        PackagesDirectory = Path.Combine(keysDirectory, "packages"),
        HttpsPort = 5443,
    };

    public static async Task<TestInstallation> CreateAsync(string tenantName = "Example Ltd", string? url = null, CancellationToken ct = default)
    {
        var prefix = Prefix();
        var keys = Path.Combine(Path.GetTempPath(), "lepide-tests", prefix);
        var permissions = Lepide.Server.PlatformModules.Create().SelectMany(m => m.Permissions).ToList();
        try
        {
            var (init, config, key) = await Lepide.Admin.Provisioning.InitAsync(
                new InitOptions(SuperuserConnectionString(), "operator", OperatorPassword, tenantName, AdminEmail, AdminPassword, url, 5443, ServerJsonPath: null),
                Template(prefix, keys), new DpapiMachineProtector(), permissions, TimeProvider.System, TextWriter.Null, ct);
            return new TestInstallation(config, key, init, keys);
        }
        catch
        {
            await DropEverythingAsync(prefix);
            throw;
        }
    }

    public Lepide.Admin.Provisioning NewProvisioning() =>
        new(Config, MasterKey, Lepide.Server.PlatformModules.Create().SelectMany(m => m.Permissions).ToList(), TimeProvider.System, TextWriter.Null);

    public async Task<NpgsqlConnection> OpenAsOwnerAsync(string database)
    {
        var connection = new NpgsqlConnection(Config.OwnerConnectionString(database));
        await connection.OpenAsync();
        return connection;
    }

    public Task<NpgsqlConnection> OpenControlAsOwnerAsync() => OpenAsOwnerAsync(Config.ControlDatabase);

    public async Task<NpgsqlConnection> OpenAsAppAsync(string database)
    {
        var connection = new NpgsqlConnection(Config.AppConnectionString(database));
        await connection.OpenAsync();
        return connection;
    }

    public static async Task<NpgsqlConnection> OpenAsSuperuserAsync(string database = "postgres")
    {
        var builder = new NpgsqlConnectionStringBuilder(SuperuserConnectionString()) { Database = database };
        var connection = new NpgsqlConnection(builder.ConnectionString);
        await connection.OpenAsync();
        return connection;
    }

    public static string SuperuserConnectionString()
    {
        var password = Environment.GetEnvironmentVariable("LEPIDE_TEST_PG_PASSWORD") ?? FromPgPass()
            ?? throw new InvalidOperationException("Set LEPIDE_TEST_PG_PASSWORD or add localhost:5432:*:postgres to pgpass.conf to run the integration suite.");
        return new NpgsqlConnectionStringBuilder
        {
            Host = "localhost",
            Port = 5432,
            Database = "postgres",
            Username = Environment.GetEnvironmentVariable("LEPIDE_TEST_PG_USER") ?? "postgres",
            Password = password,
            Pooling = false,
        }.ConnectionString;
    }

    private static string? FromPgPass()
    {
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "postgresql", "pgpass.conf");
        if (!File.Exists(path))
        {
            return null;
        }

        foreach (var line in File.ReadAllLines(path))
        {
            var parts = line.Split(':');
            if (parts.Length == 5 && parts[0] is "localhost" or "127.0.0.1" or "*" && parts[1] is "5432" or "*" && parts[3] is "postgres")
            {
                return parts[4];
            }
        }

        return null;
    }

    public static async Task DropEverythingAsync(string prefix)
    {
        NpgsqlConnection.ClearAllPools();
        await using var super = await OpenAsSuperuserAsync();
        var databases = new List<string>();
        await using (var command = new NpgsqlCommand("select datname from pg_database where datname like $1", super))
        {
            command.Parameters.AddWithValue(prefix.Replace("_", "\\_", StringComparison.Ordinal) + "%");
            await using var reader = await command.ExecuteReaderAsync();
            while (await reader.ReadAsync())
            {
                databases.Add(reader.GetString(0));
            }
        }

        foreach (var database in databases)
        {
            await using var drop = new NpgsqlCommand($"drop database if exists \"{database}\" with (force)", super);
            await drop.ExecuteNonQueryAsync();
        }

        foreach (var role in new[] { prefix + "app", prefix + "owner" })
        {
            await using var drop = new NpgsqlCommand($"drop role if exists \"{role}\"", super);
            await drop.ExecuteNonQueryAsync();
        }
    }

    public async ValueTask DisposeAsync()
    {
        await DropEverythingAsync(Config.DatabasePrefix);
        try
        {
            Directory.Delete(KeysDirectory, recursive: true);
        }
        catch (IOException)
        {
        }
    }
}

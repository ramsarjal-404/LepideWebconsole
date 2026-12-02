
using Lepide.Infrastructure.Configuration;
using Lepide.Infrastructure.Security;
using Npgsql;

namespace Lepide.Admin;

/// <summary>Lepide.Admin (core.md §9.1). Runs on the server machine from an elevated prompt.</summary>
internal static class AdminProgram
{
    public static async Task<int> Main(string[] args)
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("Lepide.Admin runs on Windows only.");
            return 2;
        }

        var protector = new DpapiMachineProtector();
        var permissions = Lepide.Server.PlatformModules.Create().SelectMany(m => m.Permissions).ToList();
        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

        try
        {
            var arguments = CommandLine.Parse(args);
            switch (arguments.Command)
            {
                case "init":
                {
                    var port = int.Parse(arguments.Get("db-port") ?? "5432", System.Globalization.CultureInfo.InvariantCulture);
                    var superuser = new NpgsqlConnectionStringBuilder
                    {
                        Host = arguments.Require("db-host"),
                        Port = port,
                        Database = "postgres",
                        Username = arguments.Require("superuser"),
                        Password = File.ReadAllText(arguments.Require("superuser-password-file")).Trim(),
                    }.ConnectionString;
                    var template = ServerConfiguration.Load(path: null, protector) with { DbHost = arguments.Require("db-host"), DbPort = port };
                    var (result, _, _) = await Provisioning.InitAsync(new InitOptions(
                        superuser,
                        arguments.Require("operator-login"),
                        File.ReadAllText(arguments.Require("operator-password-file")).Trim(),
                        arguments.Require("tenant-name"),
                        arguments.Require("admin-email"),
                        arguments.Get("admin-password-file") is { } f ? File.ReadAllText(f).Trim() : null,
                        arguments.Get("url"),
                        int.Parse(arguments.Get("https-port") ?? "443", System.Globalization.CultureInfo.InvariantCulture),
                        // --server-json: a test installation keeps its settings in its own folder (the server reads LEPIDE_CONFIG).
                        arguments.Get("server-json") ?? Path.Combine(ServerConfiguration.ProgramDataLepide, "server.json")), template, protector, permissions,
                        TimeProvider.System, Console.Out, cts.Token);
                    Console.WriteLine($"Installation {result.InstallationId} created. Primary tenant {result.TenantId}.");
                    Console.WriteLine($"Operator one-time password secret (shown once): {result.OperatorTotpSecret}");
                    if (result.AdminTemporaryPassword is not null)
                    {
                        Console.WriteLine($"Built-in administrator temporary password, valid 72 hours (shown once): {result.AdminTemporaryPassword}");
                    }

                    return 0;
                }

                case "create-tenant":
                {
                    var (config, key) = Load(protector);
                    await OperatorCheck.RequireAsync(arguments, config, key, cts.Token);
                    var provisioning = new Provisioning(config, key, permissions, TimeProvider.System, Console.Out);
                    var result = await provisioning.CreateTenantAsync(arguments.Require("name"), arguments.Require("admin-email"), null, arguments.Get("url"), cts.Token);
                    Console.WriteLine($"Tenant {result.Tenant.Name} created: {result.Tenant.Id} (short ID {result.Tenant.ShortId}).");
                    Console.WriteLine($"Built-in administrator temporary password, valid 72 hours (shown once): {result.AdminTemporaryPassword}");
                    return 0;
                }

                case "list-tenants":
                {
                    var (config, key) = Load(protector);
                    var provisioning = new Provisioning(config, key, permissions, TimeProvider.System, Console.Out);
                    foreach (var (tenant, hosts) in await provisioning.ListTenantsAsync(cts.Token))
                    {
                        var hostText = string.Join(", ", hosts.Select(h => h.Primary ? h.Host + " (primary)" : h.Host));
                        Console.WriteLine($"{tenant.Id}  {tenant.ShortId}  {tenant.Name}  {tenant.Status}  {tenant.DatabaseName}  {hostText}");
                    }

                    return 0;
                }

                default:
                    Console.Error.WriteLine("Usage: Lepide.Admin <init | create-tenant | list-tenants> [options]. See core.md §9.1.");
                    return 2;
            }
        }
        catch (AdminException ex)
        {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }
    }

    private static (ServerConfiguration Config, MasterKey Key) Load(IMachineProtector protector)
    {
        var config = ServerConfiguration.Load(path: null, protector);
        return (config, MasterKey.Load(config.KeysDirectory, protector));
    }
}

using Lepide.Infrastructure.Configuration;
using Lepide.Infrastructure.Security;
using Npgsql;
using OtpNet;

namespace Lepide.Admin;

/// <summary>Parses <c>command --name value --flag</c>.</summary>
public sealed class CommandLine
{
    private readonly Dictionary<string, string?> _options = new(StringComparer.OrdinalIgnoreCase);

    public string Command { get; private init; } = "";

    public static CommandLine Parse(string[] args)
    {
        var line = new CommandLine { Command = args.Length > 0 ? args[0] : "" };
        for (var i = 1; i < args.Length; i++)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal))
            {
                throw new AdminException($"Unexpected argument '{args[i]}'.");
            }

            var name = args[i][2..];
            var hasValue = i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal);
            line._options[name] = hasValue ? args[++i] : null;
        }

        return line;
    }

    public bool Has(string name) => _options.ContainsKey(name);

    public string? Get(string name) => _options.TryGetValue(name, out var v) ? v : null;

    public string Require(string name) => Get(name) ?? throw new AdminException($"--{name} is required.");
}

/// <summary>
/// Commands that change tenants ask for a platform operator's login, password and one-time password (core.md §9.1). Only a build that
/// carries the development licence key may skip the prompt with --non-interactive; a release build refuses it.
/// </summary>
public static class OperatorCheck
{
    // A property, not a constant: the release configuration compiles the refusal path as reachable code (warnings are errors).
    public static bool NonInteractiveAllowed { get; } = Lepide.Infrastructure.Licensing.LicenceKeys.DevelopmentBuild;

    public static async Task RequireAsync(CommandLine arguments, ServerConfiguration config, MasterKey key, CancellationToken ct)
    {
        if (arguments.Has("non-interactive"))
        {
            if (!NonInteractiveAllowed)
            {
                throw new AdminException("--non-interactive is refused by a release build. Run the command interactively as a platform operator.");
            }

            return;
        }

        Console.Write("Operator login: ");
        var login = (Console.ReadLine() ?? "").Trim().ToLowerInvariant();
        Console.Write("Password: ");
        var password = ReadSecret();
        Console.Write("One-time password: ");
        var code = (Console.ReadLine() ?? "").Trim();
        if (!await VerifyAsync(config, key, login, password, code, ct))
        {
            throw new AdminException("The operator login, password or one-time password is incorrect.");
        }
    }

    public static async Task<bool> VerifyAsync(ServerConfiguration config, MasterKey key, string login, string password, string code, CancellationToken ct)
    {
        await using var control = new NpgsqlConnection(config.OwnerConnectionString(config.ControlDatabase));
        await control.OpenAsync(ct);
        await using var command = new NpgsqlCommand("""
            select o.password_hash, s.id, s.ciphertext from platform_operators o join installation_secrets s on s.id = o.totp_secret_ref where o.login = $1
            """, control);
        command.Parameters.AddWithValue(login);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var hashing = new PasswordHashing();
        if (!await reader.ReadAsync(ct))
        {
            hashing.Verify(hashing.DummyHash, password);
            return false;
        }

        var passwordOk = hashing.Verify(reader.GetString(0), password) != PasswordCheck.Invalid;
        var secret = key.DecryptInstallationSecret(reader.GetGuid(1), (byte[])reader[2]);
        var codeOk = new Totp(secret).VerifyTotp(code, out _, new VerificationWindow(1, 1));
        return passwordOk && codeOk;
    }

    private static string ReadSecret()
    {
        var chars = new List<char>();
        while (true)
        {
            var keyInfo = Console.ReadKey(intercept: true);
            if (keyInfo.Key == ConsoleKey.Enter)
            {
                Console.WriteLine();
                return new string([.. chars]);
            }

            if (keyInfo.Key == ConsoleKey.Backspace && chars.Count > 0)
            {
                chars.RemoveAt(chars.Count - 1);
            }
            else if (!char.IsControl(keyInfo.KeyChar))
            {
                chars.Add(keyInfo.KeyChar);
            }
        }
    }
}

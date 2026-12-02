using System.Globalization;
using Lepide.Infrastructure.Licensing;

namespace Lepide.LicenceIssuer;

/// <summary>
/// Internal tool, never shipped (core.md §9.5 "Issuing"): makes Ed25519 key pairs and signs licence documents.
///   generate-key --out key.txt
///   issue --key key.txt --key-id id --licence-id id --serial n --customer name --kind development --deployment any
///         --valid-from 2026-01-01 --valid-to 2099-12-31 [--grace-days 30] [--modules auditor,trust] [--installation id] [--tenant id] --out file.lic
/// </summary>
internal static class IssuerProgram
{
    private static int Main(string[] args)
    {
        try
        {
            var options = Options(args.Skip(1));
            switch (args.FirstOrDefault())
            {
                case "generate-key":
                    var (privateKey, publicKey) = LicenceCodec.NewKeyPair();
                    File.WriteAllText(options["out"], Convert.ToBase64String(privateKey));
                    Console.WriteLine("Public key: " + Convert.ToBase64String(publicKey));
                    return 0;
                case "issue":
                    var key = Convert.FromBase64String(File.ReadAllText(options["key"]).Trim());
                    var document = new LicenceDocument(1, options["licence-id"], long.Parse(options["serial"], CultureInfo.InvariantCulture),
                        options["customer"], options.GetValueOrDefault("account-id"), options["kind"], options["deployment"],
                        options.TryGetValue("installation", out var installation) ? Guid.Parse(installation) : null,
                        options.TryGetValue("tenant", out var tenant) ? Guid.Parse(tenant) : null,
                        DateTimeOffset.UtcNow, Date(options["valid-from"]), Date(options["valid-to"]),
                        options.TryGetValue("grace-days", out var grace) ? int.Parse(grace, CultureInfo.InvariantCulture) : 30,
                        options.TryGetValue("modules", out var modules) && modules.Length > 0 ? modules.Split(',') : [],
                        [], new Dictionary<string, long?>());
                    var signed = LicenceCodec.Sign(LicenceCodec.Build(document), options["key-id"], key);
                    LicenceCodec.Read(signed.Licence); // refuse to write a document the product would not read
                    File.WriteAllText(options["out"], signed.ToFileJson());
                    Console.WriteLine($"Wrote {options["out"]}");
                    return 0;
                default:
                    Console.Error.WriteLine("Usage: Lepide.LicenceIssuer generate-key | issue (see the source for options)");
                    return 2;
            }
        }
        catch (Exception e) when (e is KeyNotFoundException or FormatException or IOException)
        {
            Console.Error.WriteLine(e.Message);
            return 1;
        }
    }

    private static DateTimeOffset Date(string text) => DateTimeOffset.Parse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);

    private static Dictionary<string, string> Options(IEnumerable<string> args)
    {
        var list = args.ToList();
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var i = 0; i < list.Count; i++)
        {
            if (list[i].StartsWith("--", StringComparison.Ordinal))
            {
                result[list[i][2..]] = i + 1 < list.Count && !list[i + 1].StartsWith("--", StringComparison.Ordinal) ? list[++i] : "";
            }
        }

        return result;
    }
}

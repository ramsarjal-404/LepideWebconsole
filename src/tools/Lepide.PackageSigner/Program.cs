using Lepide.Packaging;

// Internal tool, never shipped (core-collection.md §9.5): makes the release key and signs collector installers with it.
// The private key is read from a file and never printed.
switch (args)
{
    case ["keygen", var keyFile]:
        if (File.Exists(keyFile))
        {
            Console.Error.WriteLine($"{keyFile} exists and is not replaced.");
            return 1;
        }

        File.WriteAllText(keyFile, Convert.ToBase64String(PackageManifest.NewKey().Private));
        return 0;

    case ["public-key", var keyFile]:
        Console.WriteLine(Convert.ToBase64String(PackageManifest.PublicKeyOf(ReadKey(keyFile))));
        return 0;

    case ["sign", var keyFile, var installer, var version, var minServerVersion]:
        string hash;
        long size;
        using (var file = File.OpenRead(installer))
        {
            size = file.Length;
            hash = PackageManifest.HashOf(file);
        }

        File.WriteAllText(installer + ".json", PackageManifest.Sign(version, hash, size, minServerVersion, ReadKey(keyFile)).ToJson());
        return 0;

    default:
        Console.Error.WriteLine("""
            Lepide.PackageSigner keygen <key file>
            Lepide.PackageSigner public-key <key file>
            Lepide.PackageSigner sign <key file> <installer> <version> <lowest server version>
            """);
        return 2;
}

static byte[] ReadKey(string path) => Convert.FromBase64String(File.ReadAllText(path).Trim());

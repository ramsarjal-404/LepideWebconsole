using Lepide.Infrastructure.Configuration;
using Lepide.Infrastructure.Hosting;
using Lepide.Infrastructure.Tenancy;
using Lepide.Packaging;
using Npgsql;

namespace Lepide.Core.Collection;

public sealed record CollectorPackage(PackageManifest Manifest, string Path);

/// <summary>
/// The collector installer of this server's version (core-collection.md §9.5 item 1). A server upgrade puts the installer and its manifest in the
/// packages folder; the first use of a new one checks that they belong together and records it in <c>collector_packages</c>. The signature is
/// kept as it is: the collectors check it, with the key they were built with.
/// </summary>
public sealed class CollectorPackages(ServerConfiguration configuration, ControlPlane controlPlane)
{
    private sealed record Checked(DateTime Installer, DateTime Manifest, CollectorPackage Package);

    private volatile Checked? _checked;

    /// <summary>The installer, or null when it is missing, has no manifest, or does not match it.</summary>
    public async Task<CollectorPackage?> CurrentAsync(CancellationToken ct)
    {
        var path = Path.Combine(configuration.PackagesDirectory, "collector", PackageManifest.FileNameOf(ProductVersion.Current));
        var manifestPath = path + ".json";
        if (!File.Exists(path) || !File.Exists(manifestPath))
        {
            return null;
        }

        var (installerAt, manifestAt) = (File.GetLastWriteTimeUtc(path), File.GetLastWriteTimeUtc(manifestPath));
        if (_checked is { } known && known.Installer == installerAt && known.Manifest == manifestAt)
        {
            return known.Package;
        }

        if (PackageManifest.Parse(await File.ReadAllTextAsync(manifestPath, ct)) is not { } manifest || manifest.Version != ProductVersion.Current
            || ProductVersions.IsOlder(ProductVersion.Current, manifest.MinServerVersion) || !manifest.Describes(path))
        {
            return null;
        }

        await using (var connection = await controlPlane.OpenAsync(ct))
        await using (var command = new NpgsqlCommand(
            """
            insert into collector_packages (version, file_name, sha256, signature, size_bytes, min_server_version) values ($1, $2, $3, $4, $5, $6)
            on conflict (version) do update set file_name = excluded.file_name, sha256 = excluded.sha256, signature = excluded.signature,
                size_bytes = excluded.size_bytes, min_server_version = excluded.min_server_version, added_at = now()
            where collector_packages.sha256 <> excluded.sha256 or collector_packages.signature <> excluded.signature
            """, connection))
        {
            foreach (var value in new object[] { manifest.Version, Path.GetFileName(path), manifest.Sha256, manifest.Signature, manifest.SizeBytes, manifest.MinServerVersion })
            {
                command.Parameters.Add(new NpgsqlParameter { Value = value });
            }

            await command.ExecuteNonQueryAsync(ct);
        }

        var package = new CollectorPackage(manifest, path);
        _checked = new Checked(installerAt, manifestAt, package);
        return package;
    }
}

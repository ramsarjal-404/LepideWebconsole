using System.Text.Json;
using System.Text.Json.Nodes;
using Lepide.Packaging;

namespace Lepide.Collector.Update;

/// <summary>What the collector asks the updater to install: the <c>update</c> command's ID and what was signed.</summary>
public sealed record UpdateRequest(Guid Id, PackageManifest Manifest);

/// <summary>How the updater's work ended: <see cref="Error"/> is null when Windows Installer succeeded, else a code of <see cref="UpdateErrors"/>.</summary>
public sealed record UpdateResult(Guid Id, string? Error);

public static class UpdateErrors
{
    public const string PackageRejected = "update.package_rejected";
    public const string DownloadFailed = "update.download_failed";
    public const string UpdaterFailed = "update.updater_failed";
    public const string InstallerFailed = "update.installer_failed";
}

/// <summary>
/// Where the two halves of an update meet. The collector writes the package and the request into its own data folder. The updater works in a folder
/// under Program Files, where only administrators can write: it copies the package there before it looks at it, and leaves its result there for the
/// collector to read. So neither can make the other write or run anything of its choosing.
/// </summary>
public sealed record UpdateFiles(string DataFolder, string UpdaterFolder)
{
    private const int MaxTextBytes = 64 * 1024;

    public static UpdateFiles OfThisMachine() => new(Setup.CollectorSetup.DataFolder,
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Lepide", "Updater"));

    public string Folder => Path.Combine(DataFolder, "updates");

    public string Package => Path.Combine(Folder, "package.msi");

    public string Request => Path.Combine(Folder, "request.json");

    public string Result => Path.Combine(UpdaterFolder, "result.json");

    /// <summary>The object in the file, or null when it is missing, too large, being written or not one.</summary>
    public static T? Read<T>(string path)
        where T : class
    {
        try
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return file.Length > MaxTextBytes ? null : JsonSerializer.Deserialize<T>(file, JsonSerializerOptions.Web);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    /// <summary>Through a temporary file, so a reader never sees half of it.</summary>
    public static void Write<T>(string path, T value)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path + ".tmp", JsonSerializer.Serialize(value, JsonSerializerOptions.Web));
        File.Move(path + ".tmp", path, true);
    }
}

/// <summary>What the heartbeat says about an update (§9.3 <c>update</c>): it is being installed, or it failed and the server has not been told yet.</summary>
public sealed class UpdateTracker(UpdateFiles files, string installedVersion)
{
    public void Begin(UpdateRequest request) => UpdateFiles.Write(files.Request, request);

    public void Clear()
    {
        foreach (var path in new[] { files.Request, files.Package })
        {
            try
            {
                File.Delete(path);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // Tried again with the next heartbeat or the next update.
            }
        }
    }

    public JsonObject? Current()
    {
        if (UpdateFiles.Read<UpdateRequest>(files.Request) is not { Manifest: not null } request)
        {
            return null;
        }

        if (!ProductVersions.IsOlder(installedVersion, request.Manifest.Version))
        {
            // This is the new version: the heartbeat's own version says so.
            Clear();
            return null;
        }

        return UpdateFiles.Read<UpdateResult>(files.Result) is { Error: { } error } result && result.Id == request.Id
            ? new JsonObject { ["status"] = "failed", ["error"] = error }
            : new JsonObject { ["status"] = "installing", ["error"] = null };
    }

    /// <summary>The server has the heartbeat that said this. A failure is told once.</summary>
    public void Delivered(JsonObject? said)
    {
        if (said?["status"]?.GetValue<string>() == "failed")
        {
            Clear();
        }
    }
}

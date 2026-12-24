using System.ComponentModel;
using System.Text.Json.Nodes;
using Lepide.Collector.Commands;
using Lepide.Packaging;

namespace Lepide.Collector.Update;

public interface IPackageDownload
{
    /// <summary>
    /// <c>GET /packages/{version}</c> into <paramref name="path"/>: the package's signature, or null when the server has no such update for this
    /// collector. Stops with an <see cref="IOException"/> when more than <paramref name="sizeBytes"/> arrive.
    /// </summary>
    Task<string?> DownloadPackageAsync(string version, string path, long sizeBytes, CancellationToken ct);
}

/// <summary>
/// <c>update</c> (core-collection.md §9.3, §9.5 steps 3 and 4): downloads the installer, checks it, tells the server and starts the updater service.
/// The collector's own account cannot install software, and is not meant to: it may start that service and nothing else.
/// </summary>
public sealed class UpdateHandler(IPackageDownload server, UpdateFiles files, UpdateTracker tracker, PackageTrust trust, string installedVersion,
    Func<CancellationToken, Task> report, Action startUpdater, TimeProvider time) : ICommandHandler
{
    /// <summary>Well inside the 15 minutes the server waits. The client's own time limit ends with the answer's headers.</summary>
    public static readonly TimeSpan DownloadLimit = TimeSpan.FromMinutes(10);

    private const long MaxPackageBytes = 1024L * 1024 * 1024;

    public string Kind => "update";

    public async Task<JsonNode?> RunAsync(CommandEnvelope command, CancellationToken ct)
    {
        if (command.Payload["version"]?.GetValue<string>() is not { } version || command.Payload["sha256"]?.GetValue<string>() is not { } hash
            || command.Payload["sizeBytes"]?.GetValue<long>() is not (> 0 and <= MaxPackageBytes and var size) || ProductVersions.Parse(version) is null)
        {
            throw new CommandFailedException(UpdateErrors.PackageRejected);
        }

        tracker.Clear();
        string? signature;
        try
        {
            Directory.CreateDirectory(files.Folder);
            using var limit = new CancellationTokenSource(DownloadLimit, time);
            using var either = CancellationTokenSource.CreateLinkedTokenSource(ct, limit.Token);
            signature = await server.DownloadPackageAsync(version, files.Package, size, either.Token);
        }
        catch (Exception e) when (e is HttpRequestException or IOException or UnauthorizedAccessException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            tracker.Clear();
            throw new CommandFailedException(UpdateErrors.DownloadFailed);
        }

        var manifest = new PackageManifest(version, hash, size, "", signature ?? "");
        if (signature is null || !trust.Accepts(manifest, files.Package, installedVersion))
        {
            tracker.Clear();
            throw new CommandFailedException(signature is null ? UpdateErrors.DownloadFailed : UpdateErrors.PackageRejected);
        }

        tracker.Begin(new UpdateRequest(command.Id, manifest));
        try
        {
            // Before the updater stops this service: afterwards nobody could say it.
            await report(ct);
        }
        catch (Exception e) when (e is HttpRequestException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            // The new version's first heartbeat says enough.
        }

        try
        {
            startUpdater();
        }
        catch (Exception e) when (e is InvalidOperationException or Win32Exception)
        {
            tracker.Clear();
            throw new CommandFailedException(UpdateErrors.UpdaterFailed);
        }

        return new JsonObject { ["status"] = "installing" };
    }
}

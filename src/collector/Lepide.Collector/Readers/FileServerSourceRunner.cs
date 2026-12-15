using System.Globalization;
using Lepide.Collector.Buffer;
using Lepide.Collector.Commands;
using Lepide.Collector.FileServer;

namespace Lepide.Collector.Readers;

/// <summary>What one run of a file server works through: the server, its Security log and the look-backs, and the account to drop as an actor.</summary>
public sealed record FileServerAccess(IFileServerHost Server, ISecurityLogSource Log, IFileLogLookBack LookBack, string? AccountSid, IDisposable? Lease = null);

/// <summary>
/// Runs one Windows file server (core-collection.md §9.9): the activity reader, which loops until the log is drained and waits 2 seconds only after an
/// empty read; and the scans of §9.9.3 step 7 (the baseline at first start, <c>Scan now</c>, the weekly reconcile). A scan refreshes the share table the
/// reader and the permission re-read use. A failing loop waits and tries again; the other goes on.
/// </summary>
public sealed class FileServerSourceRunner(StreamBuffer events, StreamBuffer state, TimeProvider time, Action<string, Exception?> log, Func<FileServerSettings, FileServerAccess> open,
    CollectorReport? report = null, ScanRequestQueue? scans = null)
{
    public static readonly TimeSpan EmptyWait = TimeSpan.FromSeconds(2);
    public static readonly TimeSpan ScanCheckEvery = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan ReconcileEvery = TimeSpan.FromDays(7);
    public static readonly TimeSpan RetryWait = TimeSpan.FromSeconds(15);

    public async Task RunAsync(FileServerSettings source, CancellationToken ct)
    {
        FileServerAccess? access = null;
        while (access is null)
        {
            try
            {
                access = open(source);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                log($"The collector could not open {source.Host}; trying again shortly.", e);
                await Task.Delay(RetryWait, time, ct);
            }
        }

        var counters = new FileServerCounters();
        report?.Track(source.Id, counters);
        try
        {
            var shares = new ShareTable(source.Host, []);
            var filter = FileAuditFilter.From(source.Filters);
            var rereader = new PermissionRereader(source.Id, access.Server, state, time);
            var reader = new FileActivityReader(source.Id, source.Host, access.Log, access.LookBack,
                () => new FileActivityMapper(new FileActivityOptions(source.Host, access.AccountSid), shares, filter, IsFolder(access.Server)), events, time, counters,
                paths => rereader.Reread(paths));
            var scanner = new FileServerScanner(source.Id, access.Server, state, events, time);

            void Refresh(ShareTable table)
            {
                shares = table;
                rereader.Shares = table;
            }

            try
            {
                Refresh(new ShareTable(source.Host, access.Server.ListShares()));
            }
            catch (Exception e) when (e is UnauthorizedAccessException or IOException or System.ComponentModel.Win32Exception)
            {
                log($"The shares of {source.Host} could not be listed; the scan tries again.", e);
            }

            await Task.WhenAll(
                Loop($"file activity of {source.Host}", async c => await reader.StepAsync(c) == 0 ? EmptyWait : TimeSpan.Zero, ct),
                Loop($"scan of {source.Host}", async c =>
                {
                    await Task.Run(() => ScanStep(source, scanner, Refresh), c);
                    return ScanCheckEvery;
                }, ct));
        }
        finally
        {
            report?.Untrack(source.Id);
            access.Lease?.Dispose();
        }
    }

    private void ScanStep(FileServerSettings source, FileServerScanner scanner, Action<ShareTable> refresh)
    {
        var key = $"fsscan:{source.Id}";
        while (scans is not null && scans.TryTake(source.Id, out var request))
        {
            refresh(scanner.Run(request!.ScanRunId, request.Kind).Shares);
            state.SetLocalPosition(key, time.GetUtcNow().ToString("O"));
        }

        var last = state.GetLocalPosition(key) is { } text ? DateTimeOffset.Parse(text, CultureInfo.InvariantCulture) : (DateTimeOffset?)null;
        if (last is null || time.GetUtcNow() - last >= ReconcileEvery)
        {
            refresh(scanner.Run(Guid.CreateVersion7(), "structure").Shares);
            state.SetLocalPosition(key, time.GetUtcNow().ToString("O"));
        }
    }

    /// <summary>Whether a local path is a folder, asked of the file system once per path while a minute is built.</summary>
    private static Func<string, bool> IsFolder(IFileServerHost server)
    {
        var known = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        return path =>
        {
            if (!known.TryGetValue(path, out var folder))
            {
                known[path] = folder = server.IsFolder(path);
            }

            return folder;
        };
    }

    private async Task Loop(string name, Func<CancellationToken, Task<TimeSpan>> step, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TimeSpan wait;
            try
            {
                wait = await step(ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return;
            }
            catch (Exception e)
            {
                log($"The {name} failed; trying again shortly.", e);
                wait = RetryWait;
            }

            if (wait <= TimeSpan.Zero)
            {
                continue;
            }

            try
            {
                await Task.Delay(wait, time, ct);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }
}

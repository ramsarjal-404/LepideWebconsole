using Lepide.Collector.ActiveDirectory;
using Lepide.Collector.Buffer;

namespace Lepide.Collector.Readers;

/// <summary>
/// Runs one Active Directory source (core-collection.md §9.8): DirSync every minute from the preferred controller, a full reconcile once a week, and a
/// Security-log reader per included controller. A failing loop waits and tries again; the others go on.
/// </summary>
public sealed class SourceRunner(StreamBuffer events, StreamBuffer state, TimeProvider time, Action<string, Exception?> log, Lepide.Collector.Commands.ScanRequestQueue? scans = null)
{
    public static readonly TimeSpan SyncEvery = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan ReconcileEvery = TimeSpan.FromDays(7);
    public static readonly TimeSpan IdleWait = TimeSpan.FromSeconds(5);
    public static readonly TimeSpan RetryWait = TimeSpan.FromSeconds(15);

    public Task RunAsync(SourceSettings source, CancellationToken ct)
    {
        var loops = new List<Task>();
        if (source.Preferred is { } preferred)
        {
            loops.Add(Loop($"directory sync of {source.DomainName}", SyncEvery, DirectoryLoop(source, preferred), ct));
        }

        foreach (var controller in source.Controllers)
        {
            loops.Add(Loop($"Security log of {controller.Name}", IdleWait, SecurityLoop(source, controller), ct));
        }

        return Task.WhenAll(loops);
    }

    private Func<CancellationToken, Task> DirectoryLoop(SourceSettings source, ControllerSetting controller)
    {
        var lookup = new LdapGroupLookup(controller.Address, source.Credential, source.BaseDn);
        var reader = new DirectorySyncReader(source.Id, new LdapDirSyncSource(controller.Address, source.Credential, source.BaseDn),
            new DirectoryStateMapper(source.DomainSid, source.DomainName, lookup.GuidOf, null), state, time, healthBuffer: events);
        var key = $"reconcile:{source.Id}";
        return async ct =>
        {
            while (scans is not null && scans.TryTake(source.Id, out var request))
            {
                await reader.RunAsync("full", ct, request!.ScanRunId, request.Kind);
                state.SetLocalPosition(key, time.GetUtcNow().ToString("O"));
            }

            var last = state.GetLocalPosition(key) is { } text ? DateTimeOffset.Parse(text, System.Globalization.CultureInfo.InvariantCulture) : (DateTimeOffset?)null;
            var due = reader.HasBaseline && (last is null || time.GetUtcNow() - last >= ReconcileEvery);
            await reader.RunAsync(due ? "full" : "incremental", ct);
            if (due || last is null)
            {
                state.SetLocalPosition(key, time.GetUtcNow().ToString("O"));
            }
        };
    }

    private Func<CancellationToken, Task> SecurityLoop(SourceSettings source, ControllerSetting controller)
    {
        var reader = new SecurityLogReader(source.Id, controller.Name, new EventLogSecuritySource(controller.Address, source.Credential),
            new SecurityEventMapper(source.DomainName, source.Options), events, time);
        return async ct => await reader.StepAsync(ct);
    }

    private async Task Loop(string name, TimeSpan every, Func<CancellationToken, Task> step, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var wait = every;
            try
            {
                await step(ct);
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

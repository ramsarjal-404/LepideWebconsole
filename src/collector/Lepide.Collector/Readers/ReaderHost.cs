using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Lepide.Collector.ActiveDirectory;

namespace Lepide.Collector.Readers;

public sealed record ControllerSetting(string Name, string Address, bool Preferred);

/// <summary>One started Active Directory source as the configuration describes it. The password lives only in memory (core-collection.md §9.15).</summary>
public sealed record SourceSettings(Guid Id, string DomainName, string DomainSid, string Account, string Password, IReadOnlyList<ControllerSetting> Controllers,
    EventMappingOptions Options, string Fingerprint) : IRunnableSource
{
    public NetworkCredential Credential => new(Account, Password);

    public ControllerSetting? Preferred => Controllers.FirstOrDefault(c => c.Preferred) ?? Controllers.FirstOrDefault();

    public string BaseDn => string.Join(',', DomainName.Split('.').Select(p => "DC=" + p));

    /// <summary>Null for a source that is stopped, not Active Directory, or has no credential the collector could open.</summary>
    public static SourceSettings? From(JsonObject source, Func<JsonObject, string> decrypt)
    {
        if (source["kind"]?.GetValue<string>() != "active_directory" || source["state"]?.GetValue<string>() != "started" ||
            source["credential"] is not JsonObject envelope || !Guid.TryParse(source["dataSourceId"]?.GetValue<string>(), out var id) ||
            source["connection"] is not JsonObject connection || connection["domainName"]?.GetValue<string>() is not { } domain ||
            connection["account"]?.GetValue<string>() is not { } account)
        {
            return null;
        }

        var controllers = (source["options"]?["controllers"]?.AsArray() ?? []).OfType<JsonObject>()
            .Select(c => new ControllerSetting(c["name"]!.GetValue<string>(), c["address"]?.GetValue<string>() ?? c["name"]!.GetValue<string>(), c["preferred"]?.GetValue<bool>() ?? false)).ToList();
        var audit = source["options"]?["auditOptions"] as JsonObject;
        bool Flag(string name, bool fallback) => audit?[name]?.GetValue<bool>() ?? fallback;
        var options = new EventMappingOptions(Flag("directoryChanges", true), Flag("groupPolicyChanges", true), Flag("failedLogons", true), Flag("logonsAndLogoffs", false), false);
        var fingerprint = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
            $"{source["credentialVersion"]}|{connection.ToJsonString()}|{source["options"]?.ToJsonString()}")));
        string password;
        try
        {
            password = decrypt(envelope);
        }
        catch (CryptographicException)
        {
            return null;
        }

        return new SourceSettings(id, domain, connection["domainSid"]?.GetValue<string>() ?? "", account, password, controllers, options, fingerprint);
    }
}

/// <summary>
/// Starts a runner for every started source in the configuration, stops the ones no longer there, and restarts one whose connection, controllers,
/// audit options, policy or credential changed. Active Directory sources and Windows file servers each have their runner. Runs are independent: one
/// source failing does not touch another.
/// </summary>
public sealed class ReaderHost(Func<SourceSettings, CancellationToken, Task> run, Func<JsonObject, string> decrypt,
    Func<FileServerSettings, CancellationToken, Task>? runFileServer = null)
{
    private readonly object _gate = new();
    private readonly Dictionary<Guid, (string Fingerprint, CancellationTokenSource Stop, Task Task)> _running = [];

    public IReadOnlyCollection<Guid> Running
    {
        get
        {
            lock (_gate)
            {
                return _running.Keys.ToList();
            }
        }
    }

    public void Apply(JsonObject config)
    {
        var wanted = new Dictionary<Guid, IRunnableSource>();
        foreach (var source in (config["sources"]?.AsArray() ?? []).OfType<JsonObject>())
        {
            IRunnableSource? settings = SourceSettings.From(source, decrypt);
            if (settings is null && runFileServer is not null)
            {
                settings = FileServerSettings.From(source, decrypt);
            }

            if (settings is not null)
            {
                wanted[settings.Id] = settings;
            }
        }

        List<(CancellationTokenSource Stop, Task Task)> stopped = [];
        lock (_gate)
        {
            foreach (var (id, entry) in _running.ToList())
            {
                if (!wanted.TryGetValue(id, out var next) || next.Fingerprint != entry.Fingerprint)
                {
                    entry.Stop.Cancel();
                    stopped.Add((entry.Stop, entry.Task));
                    _running.Remove(id);
                }
            }

            foreach (var (id, settings) in wanted)
            {
                if (!_running.ContainsKey(id))
                {
                    var stop = new CancellationTokenSource();
                    _running[id] = (settings.Fingerprint, stop, Task.Run(() => settings switch
                    {
                        SourceSettings directory => run(directory, stop.Token),
                        FileServerSettings fileServer => runFileServer!(fileServer, stop.Token),
                        _ => Task.CompletedTask,
                    }));
                }
            }
        }

        foreach (var (stop, task) in stopped)
        {
            _ = task.ContinueWith(_ => stop.Dispose(), TaskScheduler.Default);
        }
    }

    public async Task StopAllAsync()
    {
        List<(CancellationTokenSource Stop, Task Task)> all;
        lock (_gate)
        {
            all = _running.Values.Select(v => (v.Stop, v.Task)).ToList();
            _running.Clear();
        }

        foreach (var (stop, _) in all)
        {
            stop.Cancel();
        }

        foreach (var (stop, task) in all)
        {
            try
            {
                await task;
            }
            catch (OperationCanceledException)
            {
            }

            stop.Dispose();
        }
    }
}

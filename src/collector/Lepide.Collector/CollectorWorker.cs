using System.Reflection;
using System.Security.Cryptography;
using Lepide.Collector.ActiveDirectory;
using Lepide.Collector.Buffer;
using Lepide.Collector.Commands;
using Lepide.Collector.Readers;
using Lepide.Collector.Settings;
using Lepide.Collector.Transport;
using Lepide.Collector.Update;

namespace Lepide.Collector;

/// <summary>
/// Collector service host: reads <c>collector.json</c>, enrols with the token when it has no certificate (core-collection.md §9.2), then runs the
/// heartbeat and the command loop. Batches and the event buffer arrive with the connectors' state and event mapping.
/// </summary>
public sealed partial class CollectorWorker(ILogger<CollectorWorker> logger, CollectorSettingsStore store) : BackgroundService
{
    /// <summary>The product's version (Version.props): what the collector reports, and the version in the installer's file name.</summary>
    public static string Version { get; } =
        typeof(CollectorWorker).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0] ?? "0.0.0";

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var settings = store.Load();
        if (settings is null)
        {
            LogNotConfigured(logger);
            return;
        }

        try
        {
            if (!settings.IsEnrolled)
            {
                var client = new EnrolmentClient(ServerPinning.CreateClient);
                var fresh = settings;
                var enrolled = await EnrolmentClient.RetryAsync(
                    ct => client.EnrolAsync(fresh, Environment.MachineName, Version, Environment.OSVersion.VersionString, Environment.UserName, ct),
                    e => LogServerUnreachable(logger, e), TimeProvider.System, stoppingToken);
                store.Save(enrolled);
                settings = enrolled;
                LogEnrolled(logger, settings.CollectorId!.Value);
            }
        }
        catch (EnrolmentRefusedException)
        {
            LogEnrolmentRefused(logger);
            return;
        }

        using var http = ServerPinning.CreateClient(settings);
        using var privateKey = RSA.Create();
        privateKey.ImportFromPem(settings.PrivateKeyPem);
        var server = new HttpCollectorServer(http, () => privateKey);
        var machine = Environment.MachineName;
        var directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Lepide", "Collector");
        Directory.CreateDirectory(directory);
        var batches = new HttpBatchTransport(http);
        using var events = new StreamBuffer(Path.Combine(directory, "events.db"));
        using var state = new StreamBuffer(Path.Combine(directory, "state.db"));
        var lanes = new[] { (events, new BatchUploader(events, batches, TimeProvider.System, Version)), (state, new BatchUploader(state, batches, TimeProvider.System, Version)) };
        var scans = new ScanRequestQueue();
        var directoryEnvironment = new LdapDirectoryEnvironment();
        var runner = new SourceRunner(events, state, TimeProvider.System, (message, e) => LogCallFailed(logger, message, e), scans);
        var report = new CollectorReport(CollectorReport.Default);
        var fileServers = new FileServerSourceRunner(events, state, TimeProvider.System, (message, e) => LogCallFailed(logger, message, e), settings =>
        {
            var connection = WindowsFileServerConnection.Open(settings);
            return new FileServerAccess(connection.Server, connection.Log, connection.Log, connection.AccountSid, connection);
        }, report, scans);
        var host = new ReaderHost(runner.RunAsync, envelope => CredentialDecryptor.Decrypt(envelope, privateKey), fileServers.RunAsync);
        var updateFiles = UpdateFiles.OfThisMachine();
        var updates = new UpdateTracker(updateFiles, Version);
        var trust = PackageTrust.OfThisBuild();
        CollectorSession? running = null;
        var session = new CollectorSession(settings, http, server, identity => new CommandDispatcher(identity, new InMemoryCompletedCommands(),
            [new ConnectionTestHandler(directoryEnvironment, server, machine, () => new WindowsFileServerEnvironment()), new DetectDomainHandler(new WindowsMachineDomain()),
                new ListSharesHandler(new WindowsFileServerEnvironment()),
                new CheckNativeAuditingHandler(directoryEnvironment, server, () => new WindowsFileServerEnvironment()), new ScanNowHandler(scans),
                new UpdateHandler(server, updateFiles, updates, trust, Version, ct => running!.HeartbeatAsync(ct), WindowsUpdateMachine.StartUpdaterService, TimeProvider.System),
                new RescanControllersHandler(directoryEnvironment, server, (controller, credential) => new ActiveDirectoryDiscoverySource(controller, credential))], new EmptyActionAllowList(), TimeProvider.System), Version, lanes, host.Apply, report, updates);
        running = session;
        try
        {
            await session.RunAsync((message, e) => LogCallFailed(logger, message, e), stoppingToken);
        }
        finally
        {
            await host.StopAllAsync();
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Collector started; collector.json is missing, so it is not enrolled.")]
    private static partial void LogNotConfigured(ILogger logger);

    [LoggerMessage(Level = LogLevel.Information, Message = "Collector {CollectorId} enrolled.")]
    private static partial void LogEnrolled(ILogger logger, Guid collectorId);

    [LoggerMessage(Level = LogLevel.Error, Message = "The server refused the enrolment token. Create a new token in the console.")]
    private static partial void LogEnrolmentRefused(ILogger logger);

    [LoggerMessage(Level = LogLevel.Error, Message = "The server could not be reached to enrol. Trying again in a minute.")]
    private static partial void LogServerUnreachable(ILogger logger, Exception e);

    [LoggerMessage(Level = LogLevel.Warning, Message = "{Message}")]
    private static partial void LogCallFailed(ILogger logger, string message, Exception? e);
}

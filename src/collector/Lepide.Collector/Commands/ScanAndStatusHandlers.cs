using System.Collections.Concurrent;
using System.Net.NetworkInformation;
using System.Text.Json.Nodes;
using Lepide.Collector.ActiveDirectory;
using Lepide.Collector.FileServer;

namespace Lepide.Collector.Commands;

/// <summary>The DNS name of the domain the collector's own computer belongs to, or null when it is not joined to one.</summary>
public interface IMachineDomain
{
    string? Name();
}

public sealed class WindowsMachineDomain : IMachineDomain
{
    public string? Name() => IPGlobalProperties.GetIPGlobalProperties().DomainName is { Length: > 0 } name ? name.ToLowerInvariant() : null;
}

/// <summary><c>detect_domain</c> (core-collection.md §9.3): <c>{ domainName }</c>, with null when the computer is not joined to a domain.</summary>
public sealed class DetectDomainHandler(IMachineDomain machine) : ICommandHandler
{
    public string Kind => "detect_domain";

    public Task<JsonNode?> RunAsync(CommandEnvelope command, CancellationToken ct) => Task.FromResult<JsonNode?>(new JsonObject { ["domainName"] = machine.Name() });
}

/// <summary>
/// <c>check_native_auditing</c> (§9.8.7): decided on evidence only. It is <c>enabled</c> when a change record from the last 24 hours is in the newest records
/// of any controller's Security log, otherwise <c>unknown</c>; a domain is never <c>not_enabled</c>. A file server is decided by §9.9.7.
/// </summary>
public sealed class CheckNativeAuditingHandler(IDirectoryEnvironment directory, ICredentialReader credentials, Func<IFileServerEnvironment>? fileServers = null) : ICommandHandler
{
    public string Kind => "check_native_auditing";

    public async Task<JsonNode?> RunAsync(CommandEnvelope command, CancellationToken ct)
    {
        if (command.Payload["sourceKind"]?.GetValue<string>() == FileServerConnector.SourceType && fileServers is not null)
        {
            var environment = fileServers();
            try
            {
                return await FileServerAsync(command, environment, ct);
            }
            finally
            {
                (environment as IDisposable)?.Dispose();
            }
        }

        if (command.Payload["domainName"]?.GetValue<string>() is not { Length: > 0 } domain || command.Payload["account"]?.GetValue<string>() is not { Length: > 0 } account
            || !Guid.TryParse(command.Payload["credentialRef"]?.GetValue<string>(), out var reference))
        {
            throw new CommandFailedException("The command does not name a domain, an account and a credential.");
        }

        var password = await credentials.ReadAsync(command.Id, reference, ct) ?? throw new CommandFailedException("The server did not release the credential for this check.");
        var controllers = await directory.FindControllersAsync(domain, ct);
        if (controllers.Count == 0)
        {
            throw new CommandFailedException($"No domain controller of {domain} could be found.");
        }

        foreach (var controller in controllers)
        {
            if (await directory.BindAsync(controller, account, password, ct) is not null)
            {
                continue;
            }

            if (await directory.HasRecentChangeRecordAsync(controller, ct))
            {
                return new JsonObject { ["status"] = "enabled", ["detail"] = $"A change record from the last 24 hours was read from {controller}." };
            }
        }

        return new JsonObject
        {
            ["status"] = "unknown",
            ["detail"] = "Lepide has not yet seen a change record from this domain. If native auditing is not enabled, changes will be recorded without who made them. Follow the manual steps.",
        };
    }

    private async Task<JsonNode?> FileServerAsync(CommandEnvelope command, IFileServerEnvironment environment, CancellationToken ct)
    {
        if (command.Payload["host"]?.GetValue<string>() is not { Length: > 0 } host)
        {
            throw new CommandFailedException("The command does not name the file server's host.");
        }

        var mode = command.Payload["mode"]?.GetValue<string>() == "local" ? "local" : "remote";
        if (mode == "remote")
        {
            if (command.Payload["account"]?.GetValue<string>() is not { Length: > 0 } account || !Guid.TryParse(command.Payload["credentialRef"]?.GetValue<string>(), out var reference))
            {
                throw new CommandFailedException("The command does not name an account and a credential.");
            }

            var password = await credentials.ReadAsync(command.Id, reference, ct) ?? throw new CommandFailedException("The server did not release the credential for this check.");
            if (await environment.ConnectIpcAsync(host, account, password, ct) == IpcLogon.Rejected)
            {
                throw new CommandFailedException($"{host} rejected this account or password.");
            }
        }

        var listed = await environment.ListSharesAsync(host, ct) ?? throw new CommandFailedException($"{host} refused to list its shares to the collector.");
        var shares = new ShareTable(host, listed).Shares;
        var (status, detail) = NativeAuditing.Decide(mode, await environment.ReadNativeAuditingAsync(host, mode, shares, ct), shares.Count);
        return new JsonObject
        {
            ["status"] = status,
            ["detail"] = status == "unknown" ? $"Lepide has not yet seen a file-access record from {host}. Follow the manual steps if native auditing is not enabled." : NativeAuditing.Describe(detail),
            ["nativeAuditingDetail"] = detail,
        };
    }
}

public sealed record ScanRequest(Guid ScanRunId, string Kind);

/// <summary>Scans the server asked for, waiting for the source's runner to start them.</summary>
public sealed class ScanRequestQueue
{
    private readonly ConcurrentDictionary<Guid, ConcurrentQueue<ScanRequest>> _requests = new();

    public void Enqueue(Guid source, ScanRequest request) => _requests.GetOrAdd(source, _ => new()).Enqueue(request);

    public bool TryTake(Guid source, out ScanRequest? request)
    {
        request = null;
        return _requests.TryGetValue(source, out var queue) && queue.TryDequeue(out request);
    }
}

/// <summary>
/// <c>scan_now</c> (§9.3): <c>{ scanRuns: { kind: scanRunId } }</c>. Active Directory reads identities and structure in the same directory scan, so each of
/// those kinds is one full scan under its own run ID; it has no permissions to scan. A file server has structure and permissions scans and no identities.
/// </summary>
public sealed class ScanNowHandler(ScanRequestQueue queue) : ICommandHandler
{
    private static readonly string[] Directory = ["identities", "structure"];
    private static readonly string[] FileServer = ["structure", "permissions"];

    public string Kind => "scan_now";

    public Task<JsonNode?> RunAsync(CommandEnvelope command, CancellationToken ct)
    {
        if (command.DataSourceId is not { } source || command.Payload["scanRuns"] is not JsonObject runs || runs.Count == 0)
        {
            throw new CommandFailedException("The command does not name a data source and its scans.");
        }

        var fileServer = command.Payload["sourceKind"]?.GetValue<string>() == FileServerConnector.SourceType;
        var supported = fileServer ? FileServer : Directory;
        var requests = new List<ScanRequest>();
        foreach (var (kind, id) in runs)
        {
            if (!supported.Contains(kind))
            {
                throw new CommandFailedException($"{(fileServer ? "A file server" : "Active Directory")} has no {kind} scan.");
            }

            requests.Add(Guid.TryParse(id?.GetValue<string>(), out var runId) ? new ScanRequest(runId, kind) : throw new CommandFailedException("A scan has no run ID."));
        }

        foreach (var request in requests)
        {
            queue.Enqueue(source, request);
        }

        return Task.FromResult<JsonNode?>(new JsonObject { ["accepted"] = requests.Count });
    }
}

/// <summary>
/// <c>discover_controllers</c> with the saved source's credential (§9.3, §9.8.5): binds to the first controller that answers and runs the discovery from it.
/// The result is the list of controllers the server stores.
/// </summary>
public sealed class RescanControllersHandler(IDirectoryEnvironment directory, ICredentialReader credentials, Func<string, System.Net.NetworkCredential, IDiscoverySource> sourceFor)
    : ICommandHandler
{
    public string Kind => "discover_controllers";

    public async Task<JsonNode?> RunAsync(CommandEnvelope command, CancellationToken ct)
    {
        if (command.Payload["domainName"]?.GetValue<string>() is not { Length: > 0 } domain || command.Payload["account"]?.GetValue<string>() is not { Length: > 0 } account
            || !Guid.TryParse(command.Payload["credentialRef"]?.GetValue<string>(), out var reference))
        {
            throw new CommandFailedException("The command does not name a domain, an account and a credential.");
        }

        var password = await credentials.ReadAsync(command.Id, reference, ct) ?? throw new CommandFailedException("The server did not release the credential for this scan.");
        foreach (var controller in await directory.FindControllersAsync(domain, ct))
        {
            if (await directory.BindAsync(controller, account, password, ct) is null)
            {
                return (await ControllerDiscovery.RunAsync(sourceFor(controller, new System.Net.NetworkCredential(account, password)), domain, ct)).ToCommandResult();
            }
        }

        throw new CommandFailedException($"No domain controller of {domain} accepted the account.");
    }
}

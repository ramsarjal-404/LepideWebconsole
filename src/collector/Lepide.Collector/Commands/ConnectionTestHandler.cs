using System.Text.Json.Nodes;
using Lepide.Collector.ActiveDirectory;
using Lepide.Collector.FileServer;

namespace Lepide.Collector.Commands;

/// <summary>
/// <c>connection_test</c> (§9.3): the check list of the source kind. Active Directory (§9.8.6) and Windows file servers (§9.9.6) have connectors;
/// every other kind fails with a reason.
/// </summary>
public sealed class ConnectionTestHandler(IDirectoryEnvironment directory, ICredentialReader credentials, string machineName, Func<IFileServerEnvironment>? fileServers = null)
    : ICommandHandler
{
    public string Kind => "connection_test";

    public async Task<JsonNode?> RunAsync(CommandEnvelope command, CancellationToken ct)
    {
        var sourceKind = command.Payload["sourceKind"]?.GetValue<string>() ?? "";
        if (sourceKind == FileServerConnector.SourceType && fileServers is not null)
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

        if (sourceKind != ActiveDirectoryConnector.SourceType)
        {
            throw new CommandFailedException($"This collector has no connector for {sourceKind}.");
        }

        if (command.Payload["domainName"]?.GetValue<string>() is not { Length: > 0 } domain || command.Payload["account"]?.GetValue<string>() is not { Length: > 0 } account
            || !Guid.TryParse(command.Payload["credentialRef"]?.GetValue<string>(), out var reference))
        {
            throw new CommandFailedException("The command does not name a domain, an account and a credential.");
        }

        var password = await credentials.ReadAsync(command.Id, reference, ct)
            ?? throw new CommandFailedException("The server did not release the credential for this test.");
        return await ConnectionTestEvaluator.RunAsync(directory, new ConnectionTestRequest(domain, account, password, command.Payload["address"]?.GetValue<string>(), machineName), ct);
    }

    /// <summary>Local mode needs no account; remote mode reads the credential once, for this test only (§9.9.6).</summary>
    private async Task<JsonNode?> FileServerAsync(CommandEnvelope command, IFileServerEnvironment environment, CancellationToken ct)
    {
        if (command.Payload["host"]?.GetValue<string>() is not { Length: > 0 } host)
        {
            throw new CommandFailedException("The command does not name the file server's host.");
        }

        var mode = command.Payload["mode"]?.GetValue<string>() == "local" ? "local" : "remote";
        var account = command.Payload["account"]?.GetValue<string>();
        string? password = null;
        if (mode == "remote")
        {
            if (account is not { Length: > 0 } || !Guid.TryParse(command.Payload["credentialRef"]?.GetValue<string>(), out var reference))
            {
                throw new CommandFailedException("The command does not name an account and a credential.");
            }

            password = await credentials.ReadAsync(command.Id, reference, ct) ?? throw new CommandFailedException("The server did not release the credential for this test.");
        }

        return await FileServerConnectionTest.RunAsync(environment, new FileServerTestRequest(host, mode, account, password, machineName), ct);
    }
}

/// <summary><c>list_shares</c> (§9.3, §9.9.2): the audited shares of the file server, as <c>[{ name, localPath, remark }]</c>.</summary>
public sealed class ListSharesHandler(IFileServerEnvironment environment) : ICommandHandler
{
    public string Kind => "list_shares";

    public async Task<JsonNode?> RunAsync(CommandEnvelope command, CancellationToken ct)
    {
        if (command.Payload["host"]?.GetValue<string>() is not { Length: > 0 } host)
        {
            throw new CommandFailedException("The command does not name the file server's host.");
        }

        var listed = await environment.ListSharesAsync(host, ct) ?? throw new CommandFailedException($"{host} refused to list its shares to the collector.");
        return new JsonArray(new ShareTable(host, listed).Shares
            .Select(s => (JsonNode)new JsonObject { ["name"] = s.Name, ["localPath"] = s.LocalPath, ["remark"] = s.Remark }).ToArray());
    }
}

/// <summary><c>discover_controllers</c> (§9.3, §9.8.5).</summary>
public sealed class DiscoverControllersHandler(IDiscoverySource source) : ICommandHandler
{
    public string Kind => "discover_controllers";

    public async Task<JsonNode?> RunAsync(CommandEnvelope command, CancellationToken ct)
    {
        var domain = command.Payload["domainName"]?.GetValue<string>() is { Length: > 0 } name ? name : throw new CommandFailedException("The command does not name a domain.");
        return (await ControllerDiscovery.RunAsync(source, domain, ct)).ToCommandResult();
    }
}

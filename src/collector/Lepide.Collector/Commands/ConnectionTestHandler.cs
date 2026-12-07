using System.Text.Json.Nodes;
using Lepide.Collector.ActiveDirectory;

namespace Lepide.Collector.Commands;

/// <summary><c>connection_test</c> (§9.3): the check list of the source kind. Only Active Directory has a connector so far; every other kind fails with a reason.</summary>
public sealed class ConnectionTestHandler(IDirectoryEnvironment directory, ICredentialReader credentials, string machineName) : ICommandHandler
{
    public string Kind => "connection_test";

    public async Task<JsonNode?> RunAsync(CommandEnvelope command, CancellationToken ct)
    {
        var sourceKind = command.Payload["sourceKind"]?.GetValue<string>() ?? "";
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

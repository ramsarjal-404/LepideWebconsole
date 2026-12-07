using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Lepide.Collector.Commands;

/// <summary>Who this collector is, from its configuration (§9.2): its tenant and ID, the command keys it trusts and the sources assigned to it.</summary>
public sealed record CollectorIdentity(Guid TenantId, Guid CollectorId, IReadOnlyDictionary<string, byte[]> CommandKeys, IReadOnlySet<Guid> AssignedSources);

public interface ICommandHandler
{
    /// <summary>The command kind: a Core kind such as <c>connection_test</c>, or <c>&lt;module&gt;.&lt;name&gt;</c>.</summary>
    string Kind { get; }

    /// <summary>Runs the command. A failure it can describe is thrown as <see cref="CommandFailedException"/>.</summary>
    Task<JsonNode?> RunAsync(CommandEnvelope command, CancellationToken ct);
}

/// <summary>The operations an <c>action_step</c> may run, per source kind (core-actions.md §9.6).</summary>
public interface IActionAllowList
{
    bool Allows(string sourceKind, string operation);
}

/// <summary>An allow-list that allows nothing: the collector refuses every <c>action_step</c> until a connector registers its operations.</summary>
public sealed class EmptyActionAllowList : IActionAllowList
{
    public bool Allows(string sourceKind, string operation) => false;
}

/// <summary>
/// core-collection.md §9.3. Before acting on a command the collector checks, in this order: the signature, the completed list, <c>notAfter</c>,
/// tenant, collector and source, and that the operation is allowed. A failed check is a <c>refused</c> answer with a reason and nothing else happens.
/// The reason never repeats the payload.
/// </summary>
public sealed class CommandDispatcher(CollectorIdentity identity, ICompletedCommands completed, IEnumerable<ICommandHandler> handlers, IActionAllowList allowList, TimeProvider time)
{
    private readonly Dictionary<string, ICommandHandler> _handlers = handlers.ToDictionary(h => h.Kind, StringComparer.Ordinal);

    public async Task<CommandOutcome> HandleAsync(JsonObject raw, CancellationToken ct)
    {
        if (!CommandEnvelope.TryParse(raw, out var command) || command is null)
        {
            return CommandOutcome.Refused("malformed");
        }

        // 1. The signature, against a command key from the configuration.
        if (!SignatureValid(raw, command))
        {
            return CommandOutcome.Refused("signature_invalid");
        }

        var now = time.GetUtcNow();

        // 2. The completed list comes before the expiry check, so a lost result can be fetched again after notAfter.
        if (completed.Find(command.Id, now) is { } stored)
        {
            return stored;
        }

        // 3. notAfter.
        if (command.NotAfter < now)
        {
            return CommandOutcome.Refused("expired");
        }

        // 4. Tenant, collector and source.
        if (command.TenantId != identity.TenantId || command.CollectorId != identity.CollectorId)
        {
            return CommandOutcome.Refused("not_for_this_collector");
        }

        if (command.DataSourceId is { } source && !identity.AssignedSources.Contains(source))
        {
            return CommandOutcome.Refused("source_not_assigned");
        }

        // 5. The kind has a handler, and an action_step's operation is on the allow-list for the source kind.
        if (!_handlers.TryGetValue(command.Kind, out var handler))
        {
            return CommandOutcome.Refused("unknown_kind");
        }

        if (command.Kind == "action_step"
            && !(command.Payload["sourceKind"]?.GetValue<string>() is { } sourceKind && command.Payload["operation"]?.GetValue<string>() is { } operation
                && allowList.Allows(sourceKind, operation)))
        {
            return CommandOutcome.Refused("operation_not_allowed");
        }

        try
        {
            var outcome = new CommandOutcome("completed", await handler.RunAsync(command, ct));
            completed.Save(command.Id, outcome, now + Retention(command.Kind));
            return outcome;
        }
        catch (CommandFailedException e)
        {
            var outcome = new CommandOutcome("failed", new JsonObject { ["reason"] = e.Message }, e.Message);
            completed.Save(command.Id, outcome, now + Retention(command.Kind));
            return outcome;
        }
    }

    /// <summary>How long a result is kept: 7 days for an <c>action_step</c>, 24 hours for everything else (§9.3).</summary>
    public static TimeSpan Retention(string kind) => kind == "action_step" ? TimeSpan.FromDays(7) : TimeSpan.FromHours(24);

    private bool SignatureValid(JsonObject raw, CommandEnvelope command)
    {
        if (!identity.CommandKeys.TryGetValue(command.KeyId, out var publicKey))
        {
            return false;
        }

        byte[] signature;
        try
        {
            signature = Convert.FromBase64String(command.Signature);
        }
        catch (FormatException)
        {
            return false;
        }

        var signed = new JsonObject();
        foreach (var field in CommandEnvelope.SignedFields)
        {
            signed[field] = raw[field]?.DeepClone();
        }

        var verifier = new Ed25519Signer();
        verifier.Init(false, new Ed25519PublicKeyParameters(publicKey, 0));
        var bytes = Encoding.UTF8.GetBytes(CanonicalJson.Write(signed));
        verifier.BlockUpdate(bytes, 0, bytes.Length);
        return signature.Length == 64 && verifier.VerifySignature(signature);
    }
}

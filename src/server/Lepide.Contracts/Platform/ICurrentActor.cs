namespace Lepide.Contracts.Platform;

/// <summary>The caller of the current request or job, as the audit log names it. Set by authentication; a service by default.</summary>
public interface ICurrentActor
{
    AuditActor Actor { get; }

    string? Ip { get; }

    string? CorrelationId { get; }
}

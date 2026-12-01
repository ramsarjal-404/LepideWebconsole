using Lepide.Contracts.Platform;

namespace Lepide.Infrastructure.Security;

/// <summary>The caller of the current request or job. Authentication sets it; until then it is the server itself.</summary>
public sealed class CurrentActor : ICurrentActor
{
    public AuditActor Actor { get; private set; } = AuditActor.Service();

    public string? Ip { get; private set; }

    public string? CorrelationId { get; private set; }

    public void Set(AuditActor actor) => Actor = actor;

    public void SetRequest(string? ip, string? correlationId)
    {
        Ip = ip;
        CorrelationId = correlationId;
    }
}

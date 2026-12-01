using System.Net;
using Lepide.Contracts.Platform;

namespace Lepide.Infrastructure.Security;

public enum CallerKind
{
    Anonymous,
    PreSignIn,
    User,
    ApiKey,
}

/// <summary>The authenticated caller of the current request (API §1.2). Set by the request authenticator; read by the access rules.</summary>
public sealed class Caller
{
    public CallerKind Kind { get; private set; } = CallerKind.Anonymous;

    public Guid? UserId { get; private set; }

    public Guid? SessionId { get; private set; }

    public Guid? ApiKeyId { get; private set; }

    public Guid? PreAuthTicketId { get; private set; }

    public string? PreAuthPurpose { get; private set; }

    public string DisplayName { get; private set; } = "";

    /// <summary>Effective permissions with their module scope: key → null (any module) or the modules in scope.</summary>
    public IReadOnlyDictionary<string, IReadOnlySet<string>?> Permissions { get; private set; } = new Dictionary<string, IReadOnlySet<string>?>();

    public DateTimeOffset? SecondFactorVerifiedAt { get; private set; }

    public string? SessionToken { get; private set; }

    /// <summary>The caller's address: the connection's remote address, or X-Test-Remote-Address in the Testing build.</summary>
    public IPAddress RemoteAddress { get; set; } = IPAddress.Loopback;

    /// <summary>A session cookie was sent but the session has ended (revoked, idle or past its limit).</summary>
    public bool SessionExpired { get; private set; }

    public void MarkSessionExpired() => SessionExpired = true;

    public bool IsInteractive => Kind == CallerKind.User;

    public bool IsSignedIn => Kind is CallerKind.User or CallerKind.ApiKey;

    public bool Has(string permission) => Permissions.ContainsKey(permission);

    public AuditActor AsAuditActor() => Kind switch
    {
        CallerKind.User => new AuditActor("user", UserId, DisplayName),
        CallerKind.ApiKey => new AuditActor("api_key", ApiKeyId, DisplayName),
        _ => AuditActor.Service(),
    };

    public void SetUser(Guid userId, Guid sessionId, string displayName, string sessionToken, DateTimeOffset secondFactorVerifiedAt,
        IReadOnlyDictionary<string, IReadOnlySet<string>?> permissions)
    {
        (Kind, UserId, SessionId, DisplayName, SessionToken, SecondFactorVerifiedAt, Permissions) =
            (CallerKind.User, userId, sessionId, displayName, sessionToken, secondFactorVerifiedAt, permissions);
    }

    public void SetApiKey(Guid apiKeyId, string name, IReadOnlyDictionary<string, IReadOnlySet<string>?> permissions)
    {
        (Kind, ApiKeyId, DisplayName, Permissions) = (CallerKind.ApiKey, apiKeyId, name, permissions);
    }

    public void SetPreSignIn(Guid ticketId, Guid userId, string purpose, string displayName)
    {
        (Kind, PreAuthTicketId, UserId, PreAuthPurpose, DisplayName) = (CallerKind.PreSignIn, ticketId, userId, purpose, displayName);
    }
}

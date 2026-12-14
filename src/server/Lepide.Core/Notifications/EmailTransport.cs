namespace Lepide.Core.Notifications;

/// <summary>The email channel's saved settings with the password already read from the vault (core-collection.md §9.13.2).</summary>
public sealed record EmailSettings(string Host, int Port, string Security, bool Authenticate, string? UserName, string? Password, string FromAddress, string FromName);

public sealed record EmailMessage(IReadOnlyList<string> To, string Subject, string BodyText, string? BodyHtml);

/// <summary>A failed send. <see cref="Category"/> is one of the fixed set of §9.13.4; <see cref="Permanent"/> is a 5xx refusal, which is not retried.</summary>
public sealed class EmailDeliveryException(string category, string message, bool permanent) : Exception(message)
{
    public string Category { get; } = category;

    public bool Permanent { get; } = permanent;
}

/// <summary>Sends one message over SMTP. The real implementation is MailKit; tests replace it.</summary>
public interface IEmailTransport
{
    /// <exception cref="EmailDeliveryException">The message was not accepted.</exception>
    Task SendAsync(EmailSettings settings, EmailMessage message, CancellationToken ct);
}

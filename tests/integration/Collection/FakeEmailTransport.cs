using Lepide.Core.Notifications;

namespace Lepide.Tests.Integration.Collection;

/// <summary>Takes the place of SMTP: records what would have been sent, and can be told to refuse.</summary>
public sealed class FakeEmailTransport : IEmailTransport
{
    private readonly List<(EmailSettings Settings, EmailMessage Message)> _sent = [];

    public Exception? Failure { get; set; }

    public IReadOnlyList<(EmailSettings Settings, EmailMessage Message)> Sent
    {
        get
        {
            lock (_sent)
            {
                return _sent.ToList();
            }
        }
    }

    public void Reset()
    {
        lock (_sent)
        {
            _sent.Clear();
        }

        Failure = null;
    }

    public Task SendAsync(EmailSettings settings, EmailMessage message, CancellationToken ct)
    {
        if (Failure is { } failure)
        {
            throw failure;
        }

        lock (_sent)
        {
            _sent.Add((settings, message));
        }

        return Task.CompletedTask;
    }
}

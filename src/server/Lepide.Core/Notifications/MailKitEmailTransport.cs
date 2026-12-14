using MailKit;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;

namespace Lepide.Core.Notifications;

/// <summary>
/// SMTP through MailKit (core-collection.md §9.13.2, §9.13.4). The server's certificate is validated for <c>starttls</c> and <c>tls</c>. A failure is
/// reported as one of the fixed categories and Lepide's own sentence, never the mail server's text. Verified against a real mail server in the lab.
/// </summary>
public sealed class MailKitEmailTransport : IEmailTransport
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    public async Task SendAsync(EmailSettings settings, EmailMessage message, CancellationToken ct)
    {
        var mime = new MimeMessage();
        mime.From.Add(new MailboxAddress(settings.FromName, settings.FromAddress));
        foreach (var recipient in message.To)
        {
            mime.To.Add(MailboxAddress.Parse(recipient));
        }

        mime.Subject = message.Subject;
        mime.Body = new BodyBuilder { TextBody = message.BodyText, HtmlBody = message.BodyHtml }.ToMessageBody();
        using var client = new SmtpClient { Timeout = (int)Timeout.TotalMilliseconds, CheckCertificateRevocation = true };
        try
        {
            var options = settings.Security switch
            {
                "tls" => SecureSocketOptions.SslOnConnect,
                "none" => SecureSocketOptions.None,
                _ => SecureSocketOptions.StartTls,
            };
            await client.ConnectAsync(settings.Host, settings.Port, options, ct);
            if (settings.Authenticate)
            {
                await client.AuthenticateAsync(settings.UserName!, settings.Password!, ct);
            }

            await client.SendAsync(mime, ct);
            await client.DisconnectAsync(true, CancellationToken.None);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception e)
        {
            throw Classify(e);
        }
    }

    private static EmailDeliveryException Classify(Exception e) => e switch
    {
        SslHandshakeException or AuthenticationException => new("tls_failed", "The secure connection could not be set up.", false),
        SmtpCommandException c when (int)c.StatusCode >= 500 => new("rejected_5xx", "The receiver answered with a server error.", true),
        SmtpCommandException => new("rejected_4xx", "The receiver answered with a client error.", false),
        SmtpProtocolException => new("rejected_5xx", "The receiver answered with a server error.", false),
        TimeoutException or OperationCanceledException => new("timed_out", "No answer within 10 seconds.", false),
        System.Net.Sockets.SocketException or IOException or ServiceNotConnectedException => new("refused", "The connection was refused.", false),
        _ => new("refused", "The connection was refused.", false),
    };
}

using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Lepide.Collector.Commands;
using Lepide.Collector.Transport;
using Lepide.Core.Collection;
using CommandOutcome = Lepide.Collector.Commands.CommandOutcome;

namespace Lepide.Tests.Unit.Collector;

public sealed class TransportTests
{
    private readonly RSA _rsa = RSA.Create(3072);

    private (HttpCollectorServer Server, FakeHandler Handler) Make()
    {
        var handler = new FakeHandler();
        return (new HttpCollectorServer(new HttpClient(handler) { BaseAddress = new Uri("https://server.example.test/collector/v1/") }, () => _rsa), handler);
    }

    [Fact]
    public void A_credential_the_server_encrypted_is_opened_with_the_collectors_private_key()
    {
        var envelope = CollectorProtocolEndpoints.EncryptTo(_rsa, Encoding.UTF8.GetBytes("P@ssw0rd-test"));

        Assert.Equal("P@ssw0rd-test", CredentialDecryptor.Decrypt(envelope, _rsa));
    }

    [Fact]
    public void A_credential_for_another_key_or_with_a_changed_tag_is_not_opened()
    {
        var envelope = CollectorProtocolEndpoints.EncryptTo(_rsa, Encoding.UTF8.GetBytes("x"));
        using var other = RSA.Create(3072);
        var tampered = (JsonObject)envelope.DeepClone();
        tampered["tag"] = Convert.ToBase64String(new byte[16]);

        Assert.ThrowsAny<CryptographicException>(() => CredentialDecryptor.Decrypt(envelope, other));
        Assert.ThrowsAny<CryptographicException>(() => CredentialDecryptor.Decrypt(tampered, _rsa));
    }

    [Fact]
    public async Task Poll_reads_the_commands_array_and_asks_for_the_wait()
    {
        var (server, handler) = Make();
        handler.Reply = _ => Json("""{"commands":[{"id":"a"},{"id":"b"}]}""");

        var commands = await server.PollCommandsAsync(30, CancellationToken.None);

        Assert.Equal(2, commands.Count);
        Assert.Equal("/collector/v1/commands?waitSeconds=30", handler.Requests.Single().PathAndQuery);
    }

    [Fact]
    public async Task A_completed_result_is_posted_with_its_result_and_a_refusal_with_its_reason()
    {
        var (server, handler) = Make();
        handler.Reply = _ => new HttpResponseMessage(HttpStatusCode.NoContent);
        var id = Guid.NewGuid();

        await server.PostResultAsync(id, new CommandOutcome("completed", new JsonObject { ["passed"] = true }), CancellationToken.None);
        await server.PostResultAsync(id, CommandOutcome.Refused("expired"), CancellationToken.None);

        Assert.Equal($"/collector/v1/commands/{id}/result", handler.Requests[0].AbsolutePath);
        Assert.Equal("""{"status":"completed","result":{"passed":true}}""", handler.Bodies[0]);
        Assert.Equal("""{"status":"refused","reason":"expired"}""", handler.Bodies[1]);
    }

    [Fact]
    public async Task The_credential_read_names_the_command_and_decrypts_the_answer()
    {
        var (server, handler) = Make();
        var envelope = CollectorProtocolEndpoints.EncryptTo(_rsa, Encoding.UTF8.GetBytes("secret-1"));
        handler.Reply = _ => Json(new JsonObject { ["credential"] = envelope }.ToJsonString());
        var (command, reference) = (Guid.NewGuid(), Guid.NewGuid());

        var secret = await server.ReadAsync(command, reference, CancellationToken.None);

        Assert.Equal("secret-1", secret);
        Assert.Equal($"/collector/v1/credentials/{reference}?commandId={command}", handler.Requests.Single().PathAndQuery);
    }

    [Fact]
    public async Task The_servers_one_refusal_is_null_and_other_errors_throw()
    {
        var (server, handler) = Make();
        handler.Reply = _ => new HttpResponseMessage(HttpStatusCode.NotFound);
        Assert.Null(await server.ReadAsync(Guid.NewGuid(), Guid.NewGuid(), CancellationToken.None));

        handler.Reply = _ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        await Assert.ThrowsAsync<HttpRequestException>(() => server.ReadAsync(Guid.NewGuid(), Guid.NewGuid(), CancellationToken.None));
    }

    private static HttpResponseMessage Json(string text) => new(HttpStatusCode.OK) { Content = new StringContent(text, Encoding.UTF8, "application/json") };

    private sealed class FakeHandler : HttpMessageHandler
    {
        public Func<HttpRequestMessage, HttpResponseMessage> Reply { get; set; } = _ => new HttpResponseMessage(HttpStatusCode.OK);

        public List<Uri> Requests { get; } = [];

        public List<string> Bodies { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request.RequestUri!);
            Bodies.Add(request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken));
            return Reply(request);
        }
    }
}

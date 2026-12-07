using System.Text.Json.Nodes;
using Lepide.Collector.Commands;
using Lepide.Core.Collection.Commands;
using Lepide.Infrastructure.Licensing;
using Microsoft.Extensions.Time.Testing;

namespace Lepide.Tests.Unit.Collector;

/// <summary>core-collection.md §9.3: the five checks a collector makes, in order, before it acts on a command (ACT-SEC-06, collector side).</summary>
public sealed class CommandVerifierTests
{
    private static readonly Guid Tenant = Guid.Parse("00000000-0000-7000-8000-000000000001");
    private static readonly Guid Collector = Guid.Parse("00000000-0000-7000-8000-0000000000c1");
    private static readonly Guid Source = Guid.Parse("00000000-0000-7000-8000-0000000000d1");
    private static readonly DateTimeOffset Now = new(2026, 12, 7, 9, 0, 0, TimeSpan.Zero);

    private readonly (byte[] Private, byte[] Public) _key = LicenceCodec.NewKeyPair();
    private readonly (byte[] Private, byte[] Public) _otherKey = LicenceCodec.NewKeyPair();
    private readonly FakeTimeProvider _time = new(Now);
    private readonly InMemoryCompletedCommands _completed = new();
    private readonly List<string> _ran = [];

    private JsonObject Envelope(string kind = "connection_test", Guid? tenant = null, Guid? collector = null, Guid? source = null, bool noSource = false,
        DateTimeOffset? notAfter = null, JsonObject? payload = null, byte[]? signWith = null, string keyId = "ck_1", Guid? id = null)
    {
        var envelope = new JsonObject
        {
            ["id"] = (id ?? Guid.NewGuid()).ToString(),
            ["kind"] = kind,
            ["tenantId"] = (tenant ?? Tenant).ToString(),
            ["dataSourceId"] = noSource ? null : (source ?? Source).ToString(),
            ["collectorId"] = (collector ?? Collector).ToString(),
            ["issuedAt"] = CommandSigner.FormatTime(Now),
            ["notAfter"] = CommandSigner.FormatTime(notAfter ?? Now.AddMinutes(2)),
            ["payload"] = payload ?? new JsonObject { ["operation"] = "disable_account" },
            ["keyId"] = keyId,
        };
        envelope["signature"] = CommandSigner.Sign(envelope, signWith ?? _key.Private);
        return envelope;
    }

    private CommandDispatcher Dispatcher(params string[] kinds)
    {
        var identity = new CollectorIdentity(Tenant, Collector, new Dictionary<string, byte[]> { ["ck_1"] = _key.Public }, new HashSet<Guid> { Source });
        var handlers = kinds.Select(k => (ICommandHandler)new RecordingHandler(k, _ran)).ToList();
        return new CommandDispatcher(identity, _completed, handlers, new TestAllowList(), _time);
    }

    [Fact]
    public async Task A_command_signed_by_the_server_is_accepted_and_run()
    {
        var outcome = await Dispatcher("connection_test").HandleAsync(Envelope(), CancellationToken.None);

        Assert.Equal("completed", outcome.Status);
        Assert.Equal(["connection_test"], _ran);
    }

    [Fact]
    public async Task A_bad_signature_a_foreign_key_and_an_unknown_key_are_refused()
    {
        var dispatcher = Dispatcher("connection_test");
        var tampered = Envelope();
        tampered["signature"] = Convert.ToBase64String(new byte[64]);
        var results = new[]
        {
            await dispatcher.HandleAsync(tampered, CancellationToken.None),
            await dispatcher.HandleAsync(Envelope(signWith: _otherKey.Private), CancellationToken.None),
            await dispatcher.HandleAsync(Envelope(keyId: "ck_unknown"), CancellationToken.None),
        };

        Assert.All(results, r => Assert.Equal("refused", r.Status));
        Assert.Empty(_ran);
    }

    [Fact]
    public async Task An_unsigned_command_is_refused()
    {
        var envelope = Envelope();
        envelope.Remove("signature");

        Assert.Equal("refused", (await Dispatcher("connection_test").HandleAsync(envelope, CancellationToken.None)).Status);
        Assert.Empty(_ran);
    }

    [Theory]
    [InlineData("notAfter")]
    [InlineData("dataSourceId")]
    [InlineData("payload")]
    [InlineData("kind")]
    [InlineData("id")]
    public async Task A_field_changed_after_signing_is_refused(string field)
    {
        var envelope = Envelope();
        envelope[field] = field switch
        {
            "notAfter" => CommandSigner.FormatTime(Now.AddDays(1)),
            "dataSourceId" => Guid.NewGuid().ToString(),
            "payload" => new JsonObject { ["operation"] = "delete_account" },
            "kind" => "scan_now",
            _ => Guid.NewGuid().ToString(),
        };

        Assert.Equal("refused", (await Dispatcher("connection_test", "scan_now").HandleAsync(envelope, CancellationToken.None)).Status);
        Assert.Empty(_ran);
    }

    [Fact]
    public async Task An_expired_command_is_refused_but_a_completed_one_is_answered_from_the_list_after_its_notAfter()
    {
        var dispatcher = Dispatcher("connection_test");
        var id = Guid.NewGuid();
        var first = await dispatcher.HandleAsync(Envelope(id: id), CancellationToken.None);
        _time.Advance(TimeSpan.FromMinutes(30));
        var again = await dispatcher.HandleAsync(Envelope(id: id), CancellationToken.None);
        var expired = await dispatcher.HandleAsync(Envelope(), CancellationToken.None);

        Assert.Equal("completed", first.Status);
        Assert.Equal("completed", again.Status);
        Assert.Equal(first.Result!.ToJsonString(), again.Result!.ToJsonString());
        Assert.Single(_ran);
        Assert.Equal("refused", expired.Status);
    }

    [Fact]
    public async Task The_same_payload_under_a_new_id_with_the_old_signature_is_refused()
    {
        var original = Envelope();
        var replay = (JsonObject)original.DeepClone();
        replay["id"] = Guid.NewGuid().ToString();

        Assert.Equal("refused", (await Dispatcher("connection_test").HandleAsync(replay, CancellationToken.None)).Status);
    }

    [Fact]
    public async Task Another_tenant_another_collector_or_an_unassigned_source_is_refused()
    {
        var dispatcher = Dispatcher("connection_test");
        var results = new[]
        {
            await dispatcher.HandleAsync(Envelope(tenant: Guid.NewGuid()), CancellationToken.None),
            await dispatcher.HandleAsync(Envelope(collector: Guid.NewGuid()), CancellationToken.None),
            await dispatcher.HandleAsync(Envelope(source: Guid.NewGuid()), CancellationToken.None),
        };

        Assert.All(results, r => Assert.Equal("refused", r.Status));
        Assert.Empty(_ran);
    }

    [Fact]
    public async Task A_command_with_no_source_passes_the_assignment_check()
    {
        var outcome = await Dispatcher("detect_domain").HandleAsync(Envelope("detect_domain", noSource: true), CancellationToken.None);

        Assert.Equal("completed", outcome.Status);
    }

    [Fact]
    public async Task A_kind_with_no_handler_is_refused()
    {
        var outcome = await Dispatcher("connection_test").HandleAsync(Envelope("core.unknown"), CancellationToken.None);

        Assert.Equal("refused", outcome.Status);
        Assert.Empty(_ran);
    }

    [Fact]
    public async Task An_action_step_whose_operation_is_not_on_the_allow_list_is_refused()
    {
        var dispatcher = Dispatcher("action_step");
        var denied = await dispatcher.HandleAsync(Envelope("action_step", payload: new JsonObject { ["operation"] = "format_disk", ["sourceKind"] = "active_directory" }), CancellationToken.None);
        var allowed = await dispatcher.HandleAsync(Envelope("action_step", payload: new JsonObject { ["operation"] = "disable_account", ["sourceKind"] = "active_directory" }), CancellationToken.None);

        Assert.Equal("refused", denied.Status);
        Assert.Equal("completed", allowed.Status);
        Assert.Single(_ran);
    }

    [Fact]
    public async Task The_signature_is_checked_before_the_completed_list()
    {
        var dispatcher = Dispatcher("connection_test");
        var id = Guid.NewGuid();
        await dispatcher.HandleAsync(Envelope(id: id), CancellationToken.None);
        var forged = Envelope(id: id, signWith: _otherKey.Private);

        Assert.Equal("refused", (await dispatcher.HandleAsync(forged, CancellationToken.None)).Status);
    }

    [Fact]
    public async Task A_handler_that_fails_gives_a_failed_result_that_is_stored_without_running_twice()
    {
        var failing = new FailingHandler();
        var identity = new CollectorIdentity(Tenant, Collector, new Dictionary<string, byte[]> { ["ck_1"] = _key.Public }, new HashSet<Guid> { Source });
        var dispatcher = new CommandDispatcher(identity, _completed, [failing], new TestAllowList(), _time);
        var id = Guid.NewGuid();

        var first = await dispatcher.HandleAsync(Envelope("connection_test", id: id), CancellationToken.None);
        var second = await dispatcher.HandleAsync(Envelope("connection_test", id: id), CancellationToken.None);

        Assert.Equal("failed", first.Status);
        Assert.Equal("failed", second.Status);
        Assert.Equal(1, failing.Runs);
    }

    [Fact]
    public async Task A_refusal_names_a_reason_and_never_the_secret_or_the_payload()
    {
        var outcome = await Dispatcher("connection_test").HandleAsync(Envelope(tenant: Guid.NewGuid(), payload: new JsonObject { ["credentialRef"] = "SECRET-REF" }), CancellationToken.None);

        Assert.Equal("refused", outcome.Status);
        Assert.False(string.IsNullOrWhiteSpace(outcome.Reason));
        Assert.DoesNotContain("SECRET-REF", outcome.Reason);
    }

    private sealed class RecordingHandler(string kind, List<string> ran) : ICommandHandler
    {
        public string Kind => kind;

        public Task<JsonNode?> RunAsync(CommandEnvelope command, CancellationToken ct)
        {
            ran.Add(Kind);
            return Task.FromResult<JsonNode?>(new JsonObject { ["ok"] = true, ["ranAt"] = DateTimeOffset.UtcNow.Ticks });
        }
    }

    private sealed class FailingHandler : ICommandHandler
    {
        public int Runs { get; private set; }

        public string Kind => "connection_test";

        public Task<JsonNode?> RunAsync(CommandEnvelope command, CancellationToken ct)
        {
            Runs++;
            throw new CommandFailedException("the test could not run");
        }
    }

    private sealed class TestAllowList : IActionAllowList
    {
        public bool Allows(string sourceKind, string operation) => sourceKind == "active_directory" && operation == "disable_account";
    }
}

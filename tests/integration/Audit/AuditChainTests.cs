using Lepide.Contracts.Platform;
using Lepide.Infrastructure.Audit;
using Lepide.Infrastructure.Data;
using Lepide.Infrastructure.Tenancy;
using Lepide.Tests.Integration.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace Lepide.Tests.Integration.Audit;

/// <summary>core.md §9.4: the keyed chain, verification and anchors (TC-CORE-17 to 20, 22).</summary>
[Collection(DatabaseCollection.Name)]
public sealed class AuditChainTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    /// <summary>A scope bound to tenant B (this class's tenant), as a request or job would be.</summary>
    private AsyncServiceScope TenantScope()
    {
        var scope = server.Factory.Services.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantContext>().Set(server.TenantB);
        return scope;
    }

    private async Task AppendAsync(int count)
    {
        await using var scope = TenantScope();
        var session = scope.ServiceProvider.GetRequiredService<TenantSession>();
        await session.BeginAsync(CancellationToken.None);
        for (var i = 0; i < count; i++)
        {
            session.Append(new AuditEntry("core.test.written", $"Test entry {i}", Details: new() { ["n"] = i, ["price"] = 1.50, ["name"] = "Zoë" }));
        }

        await session.CommitAsync(CancellationToken.None);
    }

    private async Task<AuditVerification> VerifyAsync(bool anchor = false)
    {
        await using var scope = TenantScope();
        var tenant = scope.ServiceProvider.GetRequiredService<TenantContext>();
        await using var connection = await scope.ServiceProvider.GetRequiredService<ITenantDatabase>().OpenAsync(CancellationToken.None);
        var verifier = scope.ServiceProvider.GetRequiredService<AuditVerifier>();
        var result = await verifier.VerifyAsync(tenant, connection, CancellationToken.None);
        if (anchor && result.Ok)
        {
            await verifier.AnchorAsync(tenant, connection, CancellationToken.None);
        }

        return result;
    }

    private static async Task Exec(NpgsqlConnection connection, string sql, params object[] values)
    {
        await using var command = new NpgsqlCommand(sql, connection);
        foreach (var v in values)
        {
            command.Parameters.AddWithValue(v);
        }

        await command.ExecuteNonQueryAsync();
    }

    private async Task<NpgsqlConnection> SuperuserOnTenantB() => await TestInstallation.OpenAsSuperuserAsync(server.TenantB.DatabaseName);

    /// <summary>Each test runs on a fresh log: tenant B's chain is cleared to its genesis state with a superuser connection.</summary>
    private async Task ResetLogAsync()
    {
        await using var super = await SuperuserOnTenantB();
        await Exec(super, "alter table core.audit_log disable trigger audit_log_no_update");
        await Exec(super, "delete from core.audit_log; delete from core.audit_log_checkpoints; update core.audit_log_head set last_seq = 0, last_hash = null");
        await Exec(super, "alter table core.audit_log enable trigger audit_log_no_update");
        await using var control = await TestInstallation.OpenAsSuperuserAsync(server.Installation.Config.ControlDatabase);
        await Exec(control, "delete from audit_anchors where tenant_id = $1", server.TenantB.Id);
    }

    [Fact]
    public async Task TC_CORE_17_1000_entries_from_20_parallel_requests_have_no_gap_or_repeat_and_verify()
    {
        await ResetLogAsync();

        await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => AppendAsync(50)));

        await using var super = await SuperuserOnTenantB();
        await using var command = new NpgsqlCommand("select count(*), count(distinct seq), min(seq), max(seq) from core.audit_log", super);
        await using var reader = await command.ExecuteReaderAsync();
        await reader.ReadAsync();
        Assert.Equal((1000L, 1000L, 1L, 1000L), (reader.GetInt64(0), reader.GetInt64(1), reader.GetInt64(2), reader.GetInt64(3)));
        await reader.CloseAsync();
        var result = await VerifyAsync();
        Assert.True(result.Ok, $"{result.Reason} at {result.FirstBadSeq}");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TC_CORE_18_a_changed_entry_is_found(bool changeCanonicalToo)
    {
        await ResetLogAsync();
        await AppendAsync(40);

        await using (var super = await SuperuserOnTenantB())
        {
            await Exec(super, "alter table core.audit_log disable trigger audit_log_no_update");
            await Exec(super, "update core.audit_log set summary = 'Rewritten' where seq = 30");
            if (changeCanonicalToo)
            {
                await Exec(super, "update core.audit_log set canonical = replace(canonical, 'Test entry 29', 'Rewritten') where seq = 30");
            }

            await Exec(super, "alter table core.audit_log enable trigger audit_log_no_update");
        }

        var result = await VerifyAsync();

        Assert.Equal(("broken", 30L, "entry_changed"), (result.Result, result.FirstBadSeq, result.Reason));
    }

    [Fact]
    public async Task TC_CORE_19_truncation_and_a_rewrite_without_the_key_are_found_against_the_anchor()
    {
        await ResetLogAsync();
        await AppendAsync(20);
        Assert.True((await VerifyAsync(anchor: true)).Ok);

        await using (var super = await SuperuserOnTenantB())
        {
            // Delete every entry after 10 and reset the head to 10: the chain up to 10 is intact, but the anchor at 20 is gone.
            await Exec(super, "delete from core.audit_log where seq > 10");
            await Exec(super, "update core.audit_log_head set last_seq = 10, last_hash = (select hash from core.audit_log where seq = 10)");
        }

        var result = await VerifyAsync();

        Assert.Equal(("broken", "truncated_or_rewritten"), (result.Result, result.Reason));
        Assert.Equal(20L, result.FirstBadSeq);
    }

    [Fact]
    public async Task TC_CORE_20_a_wiped_log_is_found_and_the_anchor_survives()
    {
        await ResetLogAsync();
        await AppendAsync(5);
        Assert.True((await VerifyAsync(anchor: true)).Ok);

        await using (var super = await SuperuserOnTenantB())
        {
            await Exec(super, "delete from core.audit_log; delete from core.audit_log_checkpoints; update core.audit_log_head set last_seq = 0, last_hash = null");
        }

        var result = await VerifyAsync();

        Assert.Equal(("broken", "truncated_or_rewritten"), (result.Result, result.Reason));
        await using var control = await TestInstallation.OpenAsSuperuserAsync(server.Installation.Config.ControlDatabase);
        await using var command = new NpgsqlCommand("select max(seq) from audit_anchors where tenant_id = $1", control);
        command.Parameters.AddWithValue(server.TenantB.Id);
        Assert.Equal(5L, await command.ExecuteScalarAsync());
    }

    [Fact]
    public async Task TC_CORE_22_pruned_entries_leave_a_checkpoint_and_verification_passes_from_it()
    {
        await ResetLogAsync();
        await AppendAsync(30);
        await using (var super = await SuperuserOnTenantB())
        {
            // Make the first 20 entries 25 months old. occurred_at is hashed, so the text is aged with it, and the chain is rebuilt below.
            await Exec(super, "alter table core.audit_log disable trigger audit_log_no_update");
            await Exec(super, "update core.audit_log set occurred_at = occurred_at - interval '25 months' where seq <= 20");
            await Exec(super, "alter table core.audit_log enable trigger audit_log_no_update");
        }

        await RebuildChainAsync();
        Assert.True((await VerifyAsync()).Ok);

        await using (var app = await server.Installation.OpenAsAppAsync(server.TenantB.DatabaseName))
        {
            await using var prune = new NpgsqlCommand("select core.audit_log_prune()", app);
            Assert.Equal(20, await prune.ExecuteScalarAsync());
        }

        var result = await VerifyAsync();
        Assert.True(result.Ok, $"{result.Reason} at {result.FirstBadSeq}");
    }

    /// <summary>Re-hashes tenant B's chain with the real audit key after a test aged some entries (test set-up only).</summary>
    private async Task RebuildChainAsync()
    {
        await using var scope = TenantScope();
        var tenant = scope.ServiceProvider.GetRequiredService<TenantContext>();
        var chain = scope.ServiceProvider.GetRequiredService<AuditChain>();
        await using var super = await SuperuserOnTenantB();
        var key = await chain.GetKeyAsync(tenant, super, null, CancellationToken.None);
        var rows = new List<(long Seq, DateTimeOffset At, string Canonical)>();
        await using (var command = new NpgsqlCommand("select seq, occurred_at, canonical from core.audit_log order by seq", super))
        await using (var reader = await command.ExecuteReaderAsync())
        {
            while (await reader.ReadAsync())
            {
                rows.Add((reader.GetInt64(0), reader.GetFieldValue<DateTimeOffset>(1), reader.GetString(2)));
            }
        }

        await Exec(super, "alter table core.audit_log disable trigger audit_log_no_update");
        var prev = AuditChain.Genesis(key, tenant.TenantId);
        foreach (var (seq, at, canonical) in rows)
        {
            var array = System.Text.Json.Nodes.JsonNode.Parse(canonical)!.AsArray();
            array[1] = AuditCanonicalWriter.FormatTime(at);
            var text = AuditCanonicalWriter.Canonicalize(array);
            var hash = AuditChain.Link(key, prev, text);
            await Exec(super, "update core.audit_log set canonical = $2, prev_hash = $3, hash = $4 where seq = $1", seq, text, prev, hash);
            prev = hash;
        }

        await Exec(super, "update core.audit_log_head set last_hash = $1", prev);
        await Exec(super, "alter table core.audit_log enable trigger audit_log_no_update");
    }
}

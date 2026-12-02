using System.Runtime.Versioning;
using Lepide.Tests.Integration.Infrastructure;
using Npgsql;

namespace Lepide.Tests.Integration.Tenancy;

/// <summary>TC-CORE-21 and BD-24: what the run-time role can and cannot do in a tenant database.</summary>
[SupportedOSPlatform("windows")]
[Collection(DatabaseCollection.Name)]
public sealed class DatabaseRoleTests : IAsyncLifetime
{
    private TestInstallation _installation = null!;
    private string _database = null!;

    public async Task InitializeAsync()
    {
        _installation = await TestInstallation.CreateAsync();
        await using var control = await _installation.OpenAsAppAsync(_installation.Config.ControlDatabase);
        await using var command = new NpgsqlCommand("select database_name from tenants where id = $1", control);
        command.Parameters.AddWithValue(_installation.Init.TenantId);
        _database = (string)(await command.ExecuteScalarAsync())!;
    }

    public async Task DisposeAsync() => await _installation.DisposeAsync();

    private static async Task<object?> Run(NpgsqlConnection connection, string sql, params object[] values)
    {
        await using var command = new NpgsqlCommand(sql, connection);
        foreach (var v in values)
        {
            command.Parameters.AddWithValue(v);
        }

        return await command.ExecuteScalarAsync();
    }

    /// <summary>
    /// A new tenant's log starts with core.tenant.created; these tests insert rows of their own at fixed sequence numbers, so they start
    /// from an empty log (the owner may delete; only UPDATE is refused to every role).
    /// </summary>
    private async Task ClearLogAsync()
    {
        await using var owner = await _installation.OpenAsOwnerAsync(_database);
        await Run(owner, "delete from core.audit_log_checkpoints");
        await Run(owner, "delete from core.audit_log");
        await Run(owner, "update core.audit_log_head set last_seq = 0, last_hash = null");
    }

    private async Task InsertAuditRow(NpgsqlConnection connection, long seq, DateTimeOffset occurredAt)
    {
        if (seq == 1)
        {
            await ClearLogAsync();
        }

        await InsertRow(connection, seq, occurredAt);
    }

    private async Task InsertRow(NpgsqlConnection connection, long seq, DateTimeOffset occurredAt) =>
        await Run(connection, """
            insert into core.audit_log (seq, occurred_at, actor_kind, actor_name, action, outcome, summary, prev_hash, hash, canonical)
            values ($1, $2, 'service', 'Test', 'core.test.written', 'success', 'Test entry', '\x00', '\x01', '[]')
            """, seq, occurredAt);

    [Theory]
    [InlineData("update core.audit_log set summary = 'changed'")]
    [InlineData("delete from core.audit_log")]
    [InlineData("create table core.intruder (id int)")]
    [InlineData("alter table core.users add column intruder int")]
    [InlineData("drop table core.settings")]
    public async Task TC_CORE_21_app_role_cannot_change_schema_or_rewrite_the_audit_log(string sql)
    {
        await using var app = await _installation.OpenAsAppAsync(_database);
        await InsertAuditRow(app, 1, DateTimeOffset.UtcNow);

        var error = await Assert.ThrowsAsync<PostgresException>(() => Run(app, sql));

        Assert.Equal("42501", error.SqlState); // insufficient_privilege
    }

    [Fact]
    public async Task TC_CORE_21_no_role_can_update_an_audit_entry()
    {
        await using var owner = await _installation.OpenAsOwnerAsync(_database);
        await InsertAuditRow(owner, 1, DateTimeOffset.UtcNow);

        var error = await Assert.ThrowsAsync<PostgresException>(() => Run(owner, "update core.audit_log set summary = 'changed'"));

        Assert.Contains("append-only", error.MessageText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TC_CORE_21_prune_never_removes_entries_younger_than_30_days()
    {
        await using var app = await _installation.OpenAsAppAsync(_database);
        // Retention at its minimum (12 months is the smallest allowed value; the function's 30-day floor is what matters here).
        await Run(app, "insert into core.settings (key, value) values ('core.retention.audit_log_months', '12')");
        await InsertAuditRow(app, 1, DateTimeOffset.UtcNow.AddDays(-10));
        await InsertAuditRow(app, 2, DateTimeOffset.UtcNow.AddDays(-1));

        var removed = await Run(app, "select core.audit_log_prune()");

        Assert.Equal(0, removed);
        Assert.Equal(2L, await Run(app, "select count(*) from core.audit_log"));
    }

    [Fact]
    public async Task Prune_removes_an_old_prefix_and_writes_a_retention_checkpoint_first()
    {
        await using var app = await _installation.OpenAsAppAsync(_database);
        await InsertAuditRow(app, 1, DateTimeOffset.UtcNow.AddMonths(-25));
        await InsertAuditRow(app, 2, DateTimeOffset.UtcNow.AddMonths(-25));
        await InsertAuditRow(app, 3, DateTimeOffset.UtcNow.AddDays(-1));

        Assert.Equal(2, await Run(app, "select core.audit_log_prune()"));
        Assert.Equal(3L, await Run(app, "select min(seq) from core.audit_log"));
        Assert.Equal(2L, await Run(app, "select seq from core.audit_log_checkpoints where kind = 'retention'"));
    }

    [Fact]
    public async Task BD_24_a_row_for_another_tenant_is_refused()
    {
        await using var app = await _installation.OpenAsAppAsync(_database);

        var error = await Assert.ThrowsAsync<PostgresException>(() => Run(app,
            "insert into core.settings (key, tenant_id, value) values ('core.organisation.name', $1, '\"X\"')", Guid.CreateVersion7()));

        Assert.Equal("23514", error.SqlState); // check_violation
    }
}

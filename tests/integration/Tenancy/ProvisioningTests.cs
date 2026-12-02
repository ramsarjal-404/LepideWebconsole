using System.Runtime.Versioning;
using Lepide.Admin;
using Lepide.Infrastructure.Security;
using Lepide.Tests.Integration.Infrastructure;
using Npgsql;

namespace Lepide.Tests.Integration.Tenancy;

[SupportedOSPlatform("windows")]
[Collection(DatabaseCollection.Name)]
public sealed class ProvisioningTests
{
    private static async Task<T> Scalar<T>(NpgsqlConnection connection, string sql, params object[] values)
    {
        await using var command = new NpgsqlCommand(sql, connection);
        foreach (var v in values)
        {
            command.Parameters.AddWithValue(v);
        }

        return (T)(await command.ExecuteScalarAsync())!;
    }

    [Fact]
    public async Task TC_CORE_32_init_creates_roles_control_plane_operator_primary_tenant_and_administrator()
    {
        await using var installation = await TestInstallation.CreateAsync();
        var config = installation.Config;

        await using var super = await TestInstallation.OpenAsSuperuserAsync();
        Assert.True(await Scalar<bool>(super, "select rolcreatedb from pg_roles where rolname = $1", config.OwnerUser));
        Assert.False(await Scalar<bool>(super, "select rolcreatedb or rolsuper from pg_roles where rolname = $1", config.AppUser));

        // The run-time role can read the control plane and the tenant database.
        await using var control = await installation.OpenAsAppAsync(config.ControlDatabase);
        Assert.Equal(1L, await Scalar<long>(control, "select count(*) from platform_operators"));
        Assert.Equal("active", await Scalar<string>(control, "select status from tenants where id = $1", installation.Init.TenantId));
        Assert.Equal(installation.Init.InstallationId.ToString(),
            await Scalar<string>(control, "select value #>> '{}' from installation_settings where key = 'installation.id'"));
        Assert.Equal(installation.Init.TenantId.ToString(),
            await Scalar<string>(control, "select value #>> '{}' from installation_settings where key = 'installation.primary_tenant_id'"));

        var database = await Scalar<string>(control, "select database_name from tenants where id = $1", installation.Init.TenantId);
        await using var tenant = await installation.OpenAsAppAsync(database);
        Assert.Equal(1L, await Scalar<long>(tenant, """
            select count(*) from core.users u join core.role_assignments a on a.principal_id = u.id join core.roles r on r.id = a.role_id
            where u.built_in and u.login = $1 and r.built_in_key = 'platform_admin'
            """, TestInstallation.AdminEmail));
        Assert.Equal(4L, await Scalar<long>(tenant, "select count(*) from core.roles where built_in"));
        Assert.Equal("https://localhost:5443", await Scalar<string>(tenant, "select value #>> '{}' from core.settings where key = 'core.application_url'"));
        Assert.Equal(1L, await Scalar<long>(tenant, "select count(*) from core.secrets where purpose = 'audit_chain_key'"));
        Assert.True(OtpNet.Base32Encoding.ToBytes(installation.Init.OperatorTotpSecret).Length == 20);
    }

    [Fact]
    public async Task A_new_tenant_starts_its_audit_log_with_core_tenant_created_and_the_chain_verifies()
    {
        await using var installation = await TestInstallation.CreateAsync("Example Ltd", "https://a.lab.lepide.test");
        var tenant = (await installation.NewProvisioning().ListTenantsAsync(CancellationToken.None)).Single().Tenant;

        await using (var db = await installation.OpenAsOwnerAsync(tenant.DatabaseName))
        {
            Assert.Equal(1L, await Scalar<long>(db, "select count(*) from core.audit_log"));
            Assert.Equal("core.tenant.created", await Scalar<string>(db, "select action from core.audit_log where seq = 1"));
            Assert.Equal("service", await Scalar<string>(db, "select actor_kind from core.audit_log where seq = 1"));
            Assert.Equal("Lepide.Admin", await Scalar<string>(db, "select actor_name from core.audit_log where seq = 1"));
            Assert.Equal(tenant.Id.ToString(), await Scalar<string>(db, "select target_id from core.audit_log where seq = 1"));
        }

        // The entry is on the keyed chain: the server's verifier accepts it.
        var time = TimeProvider.System;
        var controlPlane = new Lepide.Infrastructure.Tenancy.ControlPlane(installation.Config);
        var caches = new Lepide.Infrastructure.Tenancy.TenantCacheFactory(time);
        var chain = new Lepide.Infrastructure.Audit.AuditChain(new Lepide.Infrastructure.Tenancy.TenantKeyRing(controlPlane, installation.MasterKey, caches), caches, time);
        var verifier = new Lepide.Infrastructure.Audit.AuditVerifier(chain, controlPlane, new NoEventLog(), time);
        var context = new Lepide.Infrastructure.Tenancy.TenantContext();
        context.Set(tenant);
        await using var app = await installation.OpenAsAppAsync(tenant.DatabaseName);
        var result = await verifier.VerifyAsync(context, app, CancellationToken.None);
        Assert.True(result.Ok, $"{result.Reason} at {result.FirstBadSeq}");
        await controlPlane.DisposeAsync();
    }

    private sealed class NoEventLog : Lepide.Infrastructure.Audit.IAnchorEventLog
    {
        public void Write(Guid tenantId, long seq, byte[] hash)
        {
        }
    }

    [Fact]
    public async Task TC_CORE_32_a_second_init_is_refused()
    {
        await using var installation = await TestInstallation.CreateAsync();
        var permissions = Lepide.Server.PlatformModules.Create().SelectMany(m => m.Permissions).ToList();

        var error = await Assert.ThrowsAsync<AdminException>(() => Lepide.Admin.Provisioning.InitAsync(
            new InitOptions(TestInstallation.SuperuserConnectionString(), "operator2", TestInstallation.OperatorPassword, "Second", "a@corp.example.com", null, null, 5443, null),
            TestInstallation.Template(installation.Config.DatabasePrefix, Path.Combine(installation.KeysDirectory, "second")),
            new DpapiMachineProtector(), permissions, TimeProvider.System, TextWriter.Null, CancellationToken.None));

        Assert.Contains("runs once", error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(4)]
    public async Task TC_CORE_32_create_tenant_failing_at_a_step_leaves_no_database_and_no_rows(int failingStep)
    {
        await using var installation = await TestInstallation.CreateAsync(url: "https://a.lab.lepide.test");
        var provisioning = installation.NewProvisioning();
        provisioning.AfterStep = step => step == failingStep ? throw new InvalidOperationException($"Deliberate failure at step {step}") : Task.CompletedTask;

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            provisioning.CreateTenantAsync("Second Ltd", "admin@b.example.com", null, "https://b.lab.lepide.test", CancellationToken.None));

        await using var control = await installation.OpenAsOwnerAsync(installation.Config.ControlDatabase);
        Assert.Equal(1L, await Scalar<long>(control, "select count(*) from tenants"));
        Assert.Equal(0L, await Scalar<long>(control, "select count(*) from tenant_hosts where host = 'b.lab.lepide.test'"));
        Assert.Equal(1L, await Scalar<long>(control, "select count(*) from tenant_keys"));
        await using var super = await TestInstallation.OpenAsSuperuserAsync();
        Assert.Equal(1L, await Scalar<long>(super, "select count(*) from pg_database where datname like $1",
            installation.Config.DatabasePrefix.Replace("_", "\\_", StringComparison.Ordinal) + "t\\_%"));
    }

    [Fact]
    public async Task A_second_tenant_needs_its_own_host_and_cannot_take_another_tenants_host()
    {
        await using var installation = await TestInstallation.CreateAsync(url: "https://a.lab.lepide.test");
        var provisioning = installation.NewProvisioning();

        var noHost = await Assert.ThrowsAsync<AdminException>(() => provisioning.CreateTenantAsync("B", "admin@b.example.com", null, null, CancellationToken.None));
        Assert.Contains("host name", noHost.Message, StringComparison.Ordinal);
        var taken = await Assert.ThrowsAsync<AdminException>(() => provisioning.CreateTenantAsync("B", "admin@b.example.com", null, "https://A.lab.lepide.test", CancellationToken.None));
        Assert.Contains("already belongs", taken.Message, StringComparison.Ordinal);

        var second = await provisioning.CreateTenantAsync("B", "admin@b.example.com", null, "https://b.lab.lepide.test", CancellationToken.None);
        Assert.Equal("active", second.Tenant.Status);
        Assert.Equal(20, second.AdminTemporaryPassword!.Length);
    }
}

using System.Text.Json;
using Lepide.Core.Access;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Configuration;
using Lepide.Infrastructure.Modules;
using Lepide.Infrastructure.Security;
using Lepide.Infrastructure.Tenancy;
using Lepide.Migrator;
using Npgsql;
using OtpNet;

namespace Lepide.Admin;

public sealed record InitOptions(
    string SuperuserConnectionString,
    string OperatorLogin,
    string OperatorPassword,
    string TenantName,
    string AdminEmail,
    string? AdminPassword,
    string? Url,
    int HttpsPort,
    string? ServerJsonPath);

public sealed record InitResult(Guid InstallationId, Guid TenantId, string OperatorTotpSecret, string? AdminTemporaryPassword);

public sealed record CreateTenantResult(TenantInfo Tenant, string? AdminTemporaryPassword);

/// <summary>
/// <c>Lepide.Admin init</c> and <c>create-tenant</c> (core.md §9.1). Database work runs as the owner role; the superuser connection is
/// used once by <c>init</c> to create the two roles and is never stored.
/// </summary>
public sealed class Provisioning(ServerConfiguration config, MasterKey masterKey, IReadOnlyList<PermissionDefinition> permissions, TimeProvider time, TextWriter log)
{
    private static readonly PasswordHashing Passwords = new();

    /// <summary>Called after each numbered step of create-tenant; tests use it to make a step fail (TC-CORE-32).</summary>
    public Func<int, Task>? AfterStep { get; set; }

    private Task Step(int number) => AfterStep?.Invoke(number) ?? Task.CompletedTask;

    /// <summary>Creates roles, server.json, the master key, the control plane, the first operator and the primary tenant.</summary>
    public static async Task<(InitResult Result, ServerConfiguration Config, MasterKey Key)> InitAsync(
        InitOptions options, ServerConfiguration template, IMachineProtector protector, IReadOnlyList<PermissionDefinition> permissions,
        TimeProvider time, TextWriter log, CancellationToken ct)
    {
        // (1) Roles, with random passwords, from the superuser connection.
        await using (var super = new NpgsqlConnection(options.SuperuserConnectionString))
        {
            await super.OpenAsync(ct);
            if (await Scalar<bool>(super, null, "select exists (select 1 from pg_database where datname = $1)", ct, template.ControlDatabase))
            {
                throw new AdminException($"The installation already exists ({template.ControlDatabase}). init runs once.");
            }

            var config = template with { OwnerPassword = RandomText.FromAlphabet(RandomText.Base62, 40), AppPassword = RandomText.FromAlphabet(RandomText.Base62, 40) };
            await CreateOrResetRole(super, config.OwnerUser, config.OwnerPassword, "LOGIN CREATEDB", ct);
            await CreateOrResetRole(super, config.AppUser, config.AppPassword, "LOGIN", ct);
            template = config with { HttpsPort = options.HttpsPort };
        }

        // (2) server.json and the master key.
        if (options.ServerJsonPath is not null)
        {
            template.Save(options.ServerJsonPath, protector);
        }

        var key = MasterKey.Create(template.KeysDirectory, protector);

        // (3) Control plane, as the owner role.
        await using (var postgres = new NpgsqlConnection(template.OwnerConnectionString("postgres")))
        {
            await postgres.OpenAsync(ct);
            await Exec(postgres, null, $"create database {Ident(template.ControlDatabase)} owner {Ident(template.OwnerUser)}", ct);
            await Exec(postgres, null, $"revoke connect on database {Ident(template.ControlDatabase)} from public", ct);
            await Exec(postgres, null, $"grant connect on database {Ident(template.ControlDatabase)} to {Ident(template.AppUser)}", ct);
        }

        MigrationRunner.MigrateControl(template.OwnerConnectionString(template.ControlDatabase), template.AppUser, log);

        var provisioning = new Provisioning(template, key, permissions, time, log);
        await using var control = new NpgsqlConnection(template.OwnerConnectionString(template.ControlDatabase));
        await control.OpenAsync(ct);

        // (4) installation.id
        var installationId = Guid.CreateVersion7();
        await provisioning.SetInstallationSetting(control, "installation.id", installationId, ct);

        // (5) The first platform operator.
        var totpSecret = await provisioning.CreateOperatorAsync(control, options.OperatorLogin, options.OperatorPassword, ct);

        // (6) The primary tenant.
        var tenant = await provisioning.CreateTenantAsync(options.TenantName, options.AdminEmail, options.AdminPassword, options.Url, ct);
        await provisioning.SetInstallationSetting(control, "installation.primary_tenant_id", tenant.Tenant.Id, ct);

        return (new InitResult(installationId, tenant.Tenant.Id, totpSecret, tenant.AdminTemporaryPassword), template, key);
    }

    public async Task<string> CreateOperatorAsync(NpgsqlConnection control, string login, string password, CancellationToken ct)
    {
        if (password.Length < 12)
        {
            throw new AdminException("An operator password needs at least 12 characters.");
        }

        var secret = KeyGeneration.GenerateRandomKey(20);
        var secretId = Guid.CreateVersion7();
        await Exec(control, null, "insert into installation_secrets (id, purpose, ciphertext, key_version, created_at) values ($1, 'operator_totp', $2, 1, $3)", ct,
            secretId, masterKey.EncryptInstallationSecret(secretId, secret), time.GetUtcNow());
        await Exec(control, null, "insert into platform_operators (id, login, password_hash, totp_secret_ref, created_at) values ($1, $2, $3, $4, $5)", ct,
            Guid.CreateVersion7(), login.ToLowerInvariant(), Passwords.Hash(password), secretId, time.GetUtcNow());
        return Base32Encoding.ToString(secret);
    }

    /// <summary>
    /// create-tenant, steps 1 to 8 of core.md §9.1. A failure at any step drops the database and deletes the rows.
    /// </summary>
    public async Task<CreateTenantResult> CreateTenantAsync(string name, string adminEmail, string? adminPassword, string? url, CancellationToken ct)
    {
        name = name.Trim();
        if (name.Length is < 1 or > 100)
        {
            throw new AdminException("A tenant name has 1 to 100 characters.");
        }

        var applicationUrl = url is null ? null : ApplicationUrl.Normalise(url) ?? throw new AdminException($"'{url}' is not a valid application URL (https://host[:port]).");
        var host = applicationUrl is null ? null : new Uri(applicationUrl).Host.ToLowerInvariant();

        await using var control = new NpgsqlConnection(config.OwnerConnectionString(config.ControlDatabase));
        await control.OpenAsync(ct);

        var tenantCount = await Scalar<long>(control, null, "select count(*) from tenants", ct);
        if (host is null && tenantCount > 0)
        {
            throw new AdminException("This installation already has a tenant. Every tenant needs a host name (--url) once there is more than one.");
        }

        if (tenantCount > 0 && await Scalar<long>(control, null, "select count(*) from tenants t where not exists (select 1 from tenant_hosts h where h.tenant_id = t.id)", ct) > 0)
        {
            throw new AdminException("Every existing tenant needs a host name before a second tenant is created. Use set-host first.");
        }

        if (host is not null && await Scalar<long>(control, null, "select count(*) from tenant_hosts where host = $1", ct, host) > 0)
        {
            throw new AdminException($"The host {host} already belongs to a tenant.");
        }

        var tenantId = Guid.CreateVersion7();
        var shortId = TenantInfo.ShortIdOf(tenantId);
        var database = config.TenantDatabase(shortId);
        var tenant = new TenantInfo(tenantId, shortId, name, "provisioning", database);
        var now = time.GetUtcNow();
        var databaseCreated = false;
        try
        {
            // (1)
            await Exec(control, null, "insert into tenants (id, name, short_id, status, database_name, created_at, updated_at) values ($1, $2, $3, 'provisioning', $4, $5, $5)", ct,
                tenantId, name, shortId, database, now);
            await Step(1);

            // (2)
            await using (var postgres = new NpgsqlConnection(config.OwnerConnectionString("postgres")))
            {
                await postgres.OpenAsync(ct);
                await Exec(postgres, null, $"create database {Ident(database)} owner {Ident(config.OwnerUser)}", ct);
                databaseCreated = true;
                await Exec(postgres, null, $"revoke connect on database {Ident(database)} from public", ct);
                await Exec(postgres, null, $"grant connect on database {Ident(database)} to {Ident(config.AppUser)}", ct);
            }

            MigrationRunner.MigrateTenant(config.OwnerConnectionString(database), tenantId, config.AppUser, log);
            await Step(2);

            // (3) Tenant key and audit key.
            var tenantKey = SecretVault.NewKey();
            await Exec(control, null, "insert into tenant_keys (tenant_id, key_version, wrapped_key, created_at) values ($1, $2, $3, $4)", ct,
                tenantId, TenantKeyRing.CurrentKeyVersion, masterKey.WrapTenantKey(tenantId, tenantKey), now);

            string? temporaryPassword;
            await using (var tenantDb = new NpgsqlConnection(config.OwnerConnectionString(database)))
            {
                await tenantDb.OpenAsync(ct);
                await using var tx = await tenantDb.BeginTransactionAsync(ct);
                await StoreSecret(tenantDb, tx, tenantId, tenantKey, "audit_chain_key", SecretVault.NewKey(), now, ct);

                // (4) Built-in roles, permissions and their grants; the application URL.
                await Step(3);
                await AccessCatalogue.SyncAsync(tenantDb, tx, permissions, now, ct);
                var urlValue = applicationUrl ?? FormattableString.Invariant($"https://localhost:{config.HttpsPort}");
                await Exec(tenantDb, tx, "insert into core.settings (key, value, created_at, updated_at) values ('core.application_url', $1::jsonb, $2, $2)", ct,
                    JsonSerializer.Serialize(urlValue), now);

                // (5) The built-in administrator.
                await Step(4);
                temporaryPassword = await CreateBuiltInAdministrator(tenantDb, tx, adminEmail, adminPassword, now, ct);
                await Step(5);

                // (8) The tenant's audit log starts with its own creation, on the keyed chain, as the transaction's last statement.
                await using (var controlPlane = new Lepide.Infrastructure.Tenancy.ControlPlane(config))
                {
                    var caches = new Lepide.Infrastructure.Tenancy.TenantCacheFactory(time);
                    var chain = new Lepide.Infrastructure.Audit.AuditChain(new TenantKeyRing(controlPlane, masterKey, caches), caches, time);
                    var context = new Lepide.Infrastructure.Tenancy.TenantContext();
                    context.Set(tenant);
                    var entry = new Lepide.Contracts.Platform.AuditEntry("core.tenant.created", $"Lepide.Admin created tenant {name}", TargetKind: "tenant",
                        TargetId: tenantId.ToString(), TargetName: name,
                        Details: new System.Text.Json.Nodes.JsonObject { ["shortId"] = shortId, ["host"] = host });
                    await chain.AppendAsync(context, tenantDb, tx, [(entry, Lepide.Contracts.Platform.AuditActor.Service("Lepide.Admin"), null, null)], ct);
                }

                await tx.CommitAsync(ct);
            }

            // (6) Host
            if (host is not null)
            {
                await Exec(control, null, "insert into tenant_hosts (host, tenant_id, is_primary, created_at) values ($1, $2, true, $3)", ct, host, tenantId, now);
            }

            // (6a) A development build activates the development licence (core.md §9.5).
            await ActivateDevelopmentLicenceAsync(control, tenantId, now, ct);

            // (7)
            await Exec(control, null, "update tenants set status = 'active', updated_at = $2 where id = $1", ct, tenantId, now);
            log.WriteLine($"Tenant {name} created ({tenantId}, database {database}).");
            return new CreateTenantResult(tenant with { Status = "active" }, temporaryPassword);
        }
        catch
        {
            await RemoveTenantAsync(control, tenantId, database, databaseCreated, CancellationToken.None);
            throw;
        }
    }

    private async Task<string?> CreateBuiltInAdministrator(NpgsqlConnection db, NpgsqlTransaction tx, string email, string? password, DateTimeOffset now, CancellationToken ct)
    {
        var login = email.Trim().ToLowerInvariant();
        if (!login.Contains('@', StringComparison.Ordinal))
        {
            throw new AdminException("The administrator's email must be of the form name@domain.");
        }

        var userId = Guid.CreateVersion7();
        await Exec(db, tx, """
            insert into core.users (id, kind, login, display_name, email, status, built_in, created_at, updated_at)
            values ($1, 'local', $2, 'Administrator', $2, 'active', true, $3, $3)
            """, ct, userId, login, now);

        var temporary = password is null ? RandomText.TemporaryPassword() : null;
        await Exec(db, tx, """
            insert into core.user_credentials (user_id, password_hash, password_changed_at, must_change_password, temporary_expires_at, created_at, updated_at)
            values ($1, $2, $3, $4, $5, $3, $3)
            """, ct, userId, Passwords.Hash(password ?? temporary!), now, temporary is not null, temporary is null ? DBNull.Value : now.AddHours(72));

        await Exec(db, tx, """
            insert into core.role_assignments (id, role_id, principal_kind, principal_id, scope, granted_by, created_at, updated_at)
            select $1, id, 'user', $2, null, null, $3, $3 from core.roles where built_in_key = $4
            """, ct, Guid.CreateVersion7(), userId, now, BuiltInRoles.PlatformAdmin);
        return temporary;
    }

    private static async Task StoreSecret(NpgsqlConnection db, NpgsqlTransaction tx, Guid tenantId, byte[] tenantKey, string purpose, byte[] value, DateTimeOffset now, CancellationToken ct)
    {
        var id = Guid.CreateVersion7();
        var ciphertext = Aead.Seal(tenantKey, value, [.. tenantId.ToByteArray(), .. id.ToByteArray()]);
        await Exec(db, tx, "insert into core.secrets (id, purpose, ciphertext, key_version, created_at) values ($1, $2, $3, $4, $5)", ct,
            id, purpose, ciphertext, TenantKeyRing.CurrentKeyVersion, now);
    }

    private static async Task ActivateDevelopmentLicenceAsync(NpgsqlConnection control, Guid tenantId, DateTimeOffset now, CancellationToken ct)
    {
        await using var resource = typeof(Provisioning).Assembly.GetManifestResourceStream("development.lic");
        if (resource is null || !OperatorCheck.NonInteractiveAllowed)
        {
            return;
        }

        using var buffer = new MemoryStream();
        await resource.CopyToAsync(buffer, ct);
        var signed = Lepide.Infrastructure.Licensing.LicenceCodec.Parse(buffer.ToArray());
        await using var idCommand = new NpgsqlCommand("select value #>> '{}' from installation_settings where key = 'installation.id'", control);
        var installationId = Guid.Parse((string)(await idCommand.ExecuteScalarAsync(ct))!);
        var document = Lepide.Infrastructure.Licensing.LicenceVerifier.Verify(signed, Lepide.Infrastructure.Licensing.LicenceKeys.Trusted,
            new Lepide.Infrastructure.Licensing.LicenceCheckContext(now, installationId, tenantId, "self_hosted", true, null));
        await Exec(control, null, """
            insert into licences (tenant_id, document, signature, key_id, provider, valid_from, valid_to, status, activated_at, activated_by, last_checked_at)
            values ($1, $2::jsonb, $3, $4, 'signed_file', $5, $6, $7, $8, 'Lepide.Admin', $8)
            """, ct, tenantId, signed.Licence.ToJsonString(), signed.Signature, signed.KeyId, document.ValidFrom, document.ValidTo,
            Lepide.Infrastructure.Licensing.LicenceStatus.Of(document, now).Status, now);
    }

    private async Task RemoveTenantAsync(NpgsqlConnection control, Guid tenantId, string database, bool databaseCreated, CancellationToken ct)
    {
        if (databaseCreated)
        {
            await using var postgres = new NpgsqlConnection(config.OwnerConnectionString("postgres"));
            await postgres.OpenAsync(ct);
            await Exec(postgres, null, $"drop database if exists {Ident(database)} with (force)", ct);
        }

        await Exec(control, null, "delete from tenants where id = $1", ct, tenantId);
    }

    private async Task SetInstallationSetting(NpgsqlConnection control, string key, object value, CancellationToken ct) =>
        await Exec(control, null, """
            insert into installation_settings (key, value, updated_by, updated_at) values ($1, $2::jsonb, 'Lepide.Admin', $3)
            on conflict (key) do update set value = excluded.value, updated_at = excluded.updated_at, version = installation_settings.version + 1
            """, ct, key, JsonSerializer.Serialize(value), time.GetUtcNow());

    public async Task<IReadOnlyList<(TenantInfo Tenant, IReadOnlyList<(string Host, bool Primary)> Hosts)>> ListTenantsAsync(CancellationToken ct)
    {
        await using var control = new NpgsqlConnection(config.OwnerConnectionString(config.ControlDatabase));
        await control.OpenAsync(ct);
        var tenants = new List<TenantInfo>();
        await using (var command = new NpgsqlCommand("select id, short_id, name, status, database_name from tenants order by created_at", control))
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                tenants.Add(new TenantInfo(reader.GetGuid(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), reader.GetString(4)));
            }
        }

        var result = new List<(TenantInfo, IReadOnlyList<(string, bool)>)>();
        foreach (var t in tenants)
        {
            var hosts = new List<(string, bool)>();
            await using var command = new NpgsqlCommand("select host, is_primary from tenant_hosts where tenant_id = $1 order by is_primary desc, host", control);
            command.Parameters.AddWithValue(t.Id);
            await using var reader = await command.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                hosts.Add((reader.GetString(0), reader.GetBoolean(1)));
            }

            result.Add((t, hosts));
        }

        return result;
    }

    private static async Task CreateOrResetRole(NpgsqlConnection super, string role, string password, string attributes, CancellationToken ct)
    {
        var exists = await Scalar<bool>(super, null, "select exists (select 1 from pg_roles where rolname = $1)", ct, role);
        // Role passwords cannot be bound as parameters in DDL; the value is generated base-62 text, so quoting is safe.
        var literal = "'" + password.Replace("'", "''", StringComparison.Ordinal) + "'";
        await Exec(super, null, exists
            ? $"alter role {Ident(role)} with {attributes} password {literal}"
            : $"create role {Ident(role)} with {attributes} password {literal}", ct);
    }

    internal static string Ident(string name)
    {
        if (!System.Text.RegularExpressions.Regex.IsMatch(name, "^[a-z_][a-z0-9_]{0,62}$"))
        {
            throw new AdminException($"'{name}' is not an allowed database or role name.");
        }

        return name;
    }

    internal static async Task Exec(NpgsqlConnection connection, NpgsqlTransaction? tx, string sql, CancellationToken ct, params object[] values)
    {
        await using var command = new NpgsqlCommand(sql, connection, tx);
        foreach (var value in values)
        {
            command.Parameters.AddWithValue(value);
        }

        await command.ExecuteNonQueryAsync(ct);
    }

    internal static async Task<T> Scalar<T>(NpgsqlConnection connection, NpgsqlTransaction? tx, string sql, CancellationToken ct, params object[] values)
    {
        await using var command = new NpgsqlCommand(sql, connection, tx);
        foreach (var value in values)
        {
            command.Parameters.AddWithValue(value);
        }

        return (T)(await command.ExecuteScalarAsync(ct))!;
    }
}

public sealed class AdminException(string message) : Exception(message);

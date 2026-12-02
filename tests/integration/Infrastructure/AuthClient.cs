using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Lepide.Infrastructure.Security;
using Lepide.Infrastructure.Tenancy;
using Npgsql;
using OtpNet;

namespace Lepide.Tests.Integration.Infrastructure;

/// <summary>A browser-like client for one tenant host: cookies, the JSON content type, the Origin of the host and a chosen address.</summary>
public sealed class AuthClient(ServerFixture server, string host, string address = "198.51.100.10")
{
    public HttpClient Http { get; } = server.ClientFor(host);

    public string Host { get; } = host;

    public string Address { get; } = address;

    public string? CsrfToken { get; private set; }

    /// <summary>When set, requests carry this API key as a bearer token instead of cookies.</summary>
    public string? ApiKey { get; set; }

    public byte[]? TotpSecret { get; set; }

    public IReadOnlyList<string> RecoveryCodes { get; private set; } = [];

    /// <summary>The session cookie's value, as the server set it.</summary>
    public string? SessionCookie { get; private set; }

    private void CaptureSessionCookie(HttpResponseMessage response)
    {
        if (response.Headers.TryGetValues("Set-Cookie", out var cookies))
        {
            foreach (var cookie in cookies.Where(c => c.StartsWith(AuthCookies.Session + "=", StringComparison.Ordinal)))
            {
                SessionCookie = cookie[(AuthCookies.Session.Length + 1)..].Split(';')[0];
            }
        }
    }

    public HttpRequestMessage Request(HttpMethod method, string path, object? body = null, bool csrf = true, string? origin = null,
        IDictionary<string, string>? headers = null)
    {
        var request = new HttpRequestMessage(method, new Uri(path, UriKind.Relative));
        foreach (var (name, value) in headers ?? new Dictionary<string, string>())
        {
            request.Headers.Add(name, value);
        }

        request.Headers.Add("X-Test-Remote-Address", Address);
        request.Headers.Add("Origin", origin ?? "https://" + Host);
        if (ApiKey is not null)
        {
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", ApiKey);
        }

        if (csrf && CsrfToken is not null && ApiKey is null)
        {
            request.Headers.Add(AuthCookies.CsrfHeader, CsrfToken);
        }

        if (body is not null)
        {
            request.Content = JsonContent.Create(body);
        }
        else if (method != HttpMethod.Get)
        {
            request.Content = JsonContent.Create(new { });
        }

        return request;
    }

    public Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, object? body = null, bool csrf = true, string? origin = null,
        IDictionary<string, string>? headers = null) =>
        Http.SendAsync(Request(method, path, body, csrf, origin, headers));

    public Task<HttpResponseMessage> PostAsync(string path, object? body = null) => SendAsync(HttpMethod.Post, path, body);

    public Task<HttpResponseMessage> GetAsync(string path) => SendAsync(HttpMethod.Get, path);

    /// <summary>A POST with a ready-made body (multipart uploads).</summary>
    public Task<HttpResponseMessage> PostContentAsync(string path, HttpContent content)
    {
        var request = Request(HttpMethod.Post, path);
        request.Content = content;
        return Http.SendAsync(request);
    }

    public Task<HttpResponseMessage> PatchAsync(string path, object? body = null) => SendAsync(HttpMethod.Patch, path, body);

    public Task<HttpResponseMessage> PutAsync(string path, object? body = null) => SendAsync(HttpMethod.Put, path, body);

    public Task<HttpResponseMessage> DeleteAsync(string path) => SendAsync(HttpMethod.Delete, path);

    /// <summary>Sends and reads a JSON answer, failing with the body when the status is not the expected one.</summary>
    public async Task<JsonElement> JsonAsync(HttpMethod method, string path, object? body = null, HttpStatusCode expected = HttpStatusCode.OK,
        IDictionary<string, string>? headers = null)
    {
        var request = Request(method, path, body, headers: headers);
        var response = await Http.SendAsync(request);
        var text = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == expected, $"{method} {path}: {(int)response.StatusCode} {text} {server.Logs.Errors()}");
        return text.Length == 0 ? default : JsonDocument.Parse(text).RootElement.Clone();
    }

    /// <summary>A first sign-in with a temporary password: replaces it, enrols a second factor and gets a session.</summary>
    public async Task SignInWithTemporaryPasswordAsync(string email, string temporaryPassword, string newPassword)
    {
        var first = await PostAsync("/api/v1/auth/sign-in", new { email, password = temporaryPassword });
        Assert.True(first.StatusCode == HttpStatusCode.OK, $"sign-in: {first.StatusCode} {await first.Content.ReadAsStringAsync()}");
        Assert.Equal("change_password", (await first.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("next").GetString());
        var changed = await PostAsync("/api/v1/auth/sign-in/password", new { newPassword });
        Assert.True(changed.StatusCode == HttpStatusCode.OK, $"password: {changed.StatusCode} {await changed.Content.ReadAsStringAsync()}");
        var enrol = await PostAsync("/api/v1/auth/mfa/enrol");
        Assert.Equal(HttpStatusCode.OK, enrol.StatusCode);
        TotpSecret = Base32Encoding.ToBytes((await enrol.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("secret").GetString());
        var confirm = await PostAsync("/api/v1/auth/mfa/enrol/confirm", new { code = CurrentCode() });
        Assert.True(confirm.StatusCode == HttpStatusCode.OK, $"confirm: {confirm.StatusCode} {await confirm.Content.ReadAsStringAsync()}");
        CaptureSessionCookie(confirm);
        await RefreshSessionAsync();
    }

    /// <summary>The code for the current time of the server's clock.</summary>
    public string CurrentCode() => new Totp(TotpSecret!).ComputeTotp(server.Time.GetUtcNow().UtcDateTime);

    /// <summary>Signs in through the real pages' endpoints, enrolling a second factor when the account has none.</summary>
    public async Task SignInAsync(string email, string password)
    {
        var first = await PostAsync("/api/v1/auth/sign-in", new { email, password });
        Assert.True(first.StatusCode == HttpStatusCode.OK, $"sign-in: {first.StatusCode} {await first.Content.ReadAsStringAsync()}");
        var next = (await first.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("next").GetString();

        if (next == "enrol_mfa")
        {
            var enrol = await PostAsync("/api/v1/auth/mfa/enrol");
            Assert.Equal(HttpStatusCode.OK, enrol.StatusCode);
            TotpSecret = Base32Encoding.ToBytes((await enrol.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("secret").GetString());
            var confirm = await PostAsync("/api/v1/auth/mfa/enrol/confirm", new { code = CurrentCode() });
            Assert.True(confirm.StatusCode == HttpStatusCode.OK, $"confirm: {confirm.StatusCode} {await confirm.Content.ReadAsStringAsync()}");
            CaptureSessionCookie(confirm);
            RecoveryCodes = (await confirm.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("recoveryCodes").EnumerateArray().Select(e => e.GetString()!).ToList();
        }
        else
        {
            Assert.Equal("second_factor", next);
            server.Time.Advance(TimeSpan.FromSeconds(31)); // a fresh time step: a code is accepted once
            var verify = await PostAsync("/api/v1/auth/sign-in/verify", new { code = CurrentCode() });
            Assert.True(verify.StatusCode == HttpStatusCode.NoContent, $"verify: {verify.StatusCode} {await verify.Content.ReadAsStringAsync()}");
            CaptureSessionCookie(verify);
        }

        await RefreshSessionAsync();
    }

    public async Task<JsonElement> RefreshSessionAsync()
    {
        var session = await GetAsync("/api/v1/session");
        Assert.True(session.StatusCode == HttpStatusCode.OK, $"session: {session.StatusCode} {await session.Content.ReadAsStringAsync()} {server.Logs.Errors()}");
        var body = await session.Content.ReadFromJsonAsync<JsonElement>();
        CsrfToken = body.GetProperty("csrfToken").GetString();
        return body;
    }

    public static async Task<string?> CodeOf(HttpResponseMessage response)
    {
        var text = await response.Content.ReadAsStringAsync();
        if (string.IsNullOrEmpty(text))
        {
            return null;
        }

        using var body = JsonDocument.Parse(text);
        return body.RootElement.TryGetProperty("code", out var code) ? code.GetString() : null;
    }
}

/// <summary>Test set-up that writes directly to a tenant database as the owner role (never used by the product).</summary>
public static class TestUsers
{
    private static readonly PasswordHashing Passwords = new();

    /// <summary>Adds an active local user with a known password and a built-in role. Returns the user's ID.</summary>
    public static async Task<Guid> AddLocalUserAsync(ServerFixture server, TenantInfo tenant, string email, string password, string builtInRole = "platform_admin",
        string displayName = "Test User")
    {
        await using var db = await server.Installation.OpenAsOwnerAsync(tenant.DatabaseName);
        var id = Guid.CreateVersion7();
        var now = DateTimeOffset.UtcNow;
        await Exec(db, "insert into core.users (id, kind, login, display_name, email, status, created_at, updated_at) values ($1, 'local', $2, $3, $2, 'active', $4, $4)",
            id, email.ToLowerInvariant(), displayName, now);
        await Exec(db, "insert into core.user_credentials (user_id, password_hash, password_changed_at, created_at, updated_at) values ($1, $2, $3, $3, $3)",
            id, Passwords.Hash(password), now);
        await Exec(db, """
            insert into core.role_assignments (id, role_id, principal_kind, principal_id, created_at, updated_at)
            select $1, id, 'user', $2, $3, $3 from core.roles where built_in_key = $4
            """, Guid.CreateVersion7(), id, now, builtInRole);
        return id;
    }

    /// <summary>Adds a custom role holding exactly <paramref name="permissionKeys"/> (and core.home.view). Returns its ID.</summary>
    public static async Task<Guid> AddCustomRoleAsync(ServerFixture server, TenantInfo tenant, string name, params string[] permissionKeys)
    {
        await using var db = await server.Installation.OpenAsOwnerAsync(tenant.DatabaseName);
        var id = Guid.CreateVersion7();
        await Exec(db, "insert into core.roles (id, name) values ($1, $2)", id, name);
        foreach (var key in permissionKeys.Append("core.home.view").Distinct())
        {
            await Exec(db, "insert into core.role_permissions (role_id, permission_key) values ($1, $2)", id, key);
        }

        return id;
    }

    /// <summary>Replaces a user's own role assignment.</summary>
    public static async Task AssignRoleAsync(ServerFixture server, TenantInfo tenant, Guid userId, Guid roleId)
    {
        await using var db = await server.Installation.OpenAsOwnerAsync(tenant.DatabaseName);
        await Exec(db, "delete from core.role_assignments where principal_kind = 'user' and principal_id = $1", userId);
        await Exec(db, "insert into core.role_assignments (id, role_id, principal_kind, principal_id) values ($1, $2, 'user', $3)", Guid.CreateVersion7(), roleId, userId);
    }

    public static Task<Guid> BuiltInRoleIdAsync(ServerFixture server, TenantInfo tenant, string key) =>
        Scalar<Guid>(server, tenant, "select id from core.roles where built_in_key = $1", key);

    /// <summary>Adds an API key bound to <paramref name="roleId"/>, created by <paramref name="createdBy"/>. Returns the key text.</summary>
    public static async Task<string> AddApiKeyAsync(ServerFixture server, TenantInfo tenant, Guid roleId, Guid createdBy, string name = "Test key")
    {
        var secret = RandomText.FromAlphabet(RandomText.Base62, 40);
        await using var db = await server.Installation.OpenAsOwnerAsync(tenant.DatabaseName);
        await Exec(db, "insert into core.api_keys (id, name, prefix, key_hash, role_id, created_by) values ($1, $2, $3, $4, $5, $6)",
            Guid.CreateVersion7(), name, secret[..8], System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(secret)), roleId, createdBy);
        return $"lpk_{tenant.ShortId}_{secret}";
    }

    public static async Task Exec(NpgsqlConnection db, string sql, params object[] values)
    {
        await using var command = new NpgsqlCommand(sql, db);
        foreach (var v in values)
        {
            command.Parameters.AddWithValue(v);
        }

        await command.ExecuteNonQueryAsync();
    }

    public static async Task<T> Scalar<T>(ServerFixture server, TenantInfo tenant, string sql, params object[] values)
    {
        await using var db = await server.Installation.OpenAsOwnerAsync(tenant.DatabaseName);
        await using var command = new NpgsqlCommand(sql, db);
        foreach (var v in values)
        {
            command.Parameters.AddWithValue(v);
        }

        return (T)(await command.ExecuteScalarAsync())!;
    }

    public static async Task ExecOn(ServerFixture server, TenantInfo tenant, string sql, params object[] values)
    {
        await using var db = await server.Installation.OpenAsOwnerAsync(tenant.DatabaseName);
        await Exec(db, sql, values);
    }
}

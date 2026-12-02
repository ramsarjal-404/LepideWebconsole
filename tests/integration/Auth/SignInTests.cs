using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Lepide.Tests.Integration.Infrastructure;

namespace Lepide.Tests.Integration.Auth;

/// <summary>core.md §4.1, §9.2, §9.3, §9.11: sign-in, the second factor, sessions and the request rules.</summary>
[Collection(DatabaseCollection.Name)]
public sealed class SignInTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private const string Password = "Long-Enough-Password-2026";
    private static int _address = 10;

    /// <summary>Each test signs in from its own address, so the per-address limits of one test never touch another.</summary>
    private AuthClient NewClient(string host = ServerFixture.HostA) => new(server, host, $"198.51.100.{Interlocked.Increment(ref _address)}");

    private async Task<(AuthClient Client, string Email)> NewSignedInUserAsync(string role = "platform_admin")
    {
        var email = $"user{Guid.NewGuid():N}@corp.example.com"[..40];
        await TestUsers.AddLocalUserAsync(server, server.TenantA, email, Password, role);
        var client = NewClient();
        await client.SignInAsync(email, Password);
        return (client, email);
    }

    [Fact]
    public async Task A_new_user_enrols_a_second_factor_signs_in_and_gets_a_session()
    {
        var (client, email) = await NewSignedInUserAsync();

        var session = await client.RefreshSessionAsync();

        Assert.Equal(email, session.GetProperty("user").GetProperty("login").GetString());
        Assert.Equal(10, session.GetProperty("user").GetProperty("recoveryCodesLeft").GetInt32());
        Assert.Equal(10, client.RecoveryCodes.Count);
        Assert.All(client.RecoveryCodes, c => Assert.Matches("^[ABCDEFGHJKMNPQRSTVWXYZ23456789]{5}-[ABCDEFGHJKMNPQRSTVWXYZ23456789]{5}$", c));
        Assert.Contains("core.home.view", session.GetProperty("permissions").EnumerateArray().Select(p => p.GetString()));
        // core.md §9.5: Lepide.Admin activates the development licence for every tenant a development build creates.
        Assert.Equal("active", session.GetProperty("licence").GetProperty("status").GetString());
        var userId = session.GetProperty("user").GetProperty("id").GetGuid();
        Assert.Equal(1L, await TestUsers.Scalar<long>(server, server.TenantA,
            "select count(*) from core.audit_log where action = 'core.user.signed_in' and actor_id = $1", userId));
        Assert.Equal(1L, await TestUsers.Scalar<long>(server, server.TenantA,
            "select count(*) from core.audit_log where action = 'core.user.mfa_enrolled' and actor_id = $1", userId));
        Assert.True(await TestUsers.Scalar<long>(server, server.TenantA,
            "select count(*) from core.outbox_events where type = 'core.user.signed_in.v1' and subject_id = $1", userId.ToString()) == 1);
    }

    [Fact]
    public async Task TC_CORE_06_a_code_is_accepted_once()
    {
        var (client, email) = await NewSignedInUserAsync();
        var second = NewClient();
        await second.PostAsync("/api/v1/auth/sign-in", new { email, password = Password });
        second.TotpSecret = client.TotpSecret;
        server.Time.Advance(TimeSpan.FromSeconds(31));
        var code = second.CurrentCode();
        Assert.Equal(HttpStatusCode.NoContent, (await second.PostAsync("/api/v1/auth/sign-in/verify", new { code })).StatusCode);
        var stepAfterFirstUse = await TestUsers.Scalar<long>(server, server.TenantA, "select last_totp_step from core.user_mfa m join core.users u on u.id = m.user_id where u.login = $1", email);

        var third = NewClient();
        await third.PostAsync("/api/v1/auth/sign-in", new { email, password = Password });
        var replay = await third.PostAsync("/api/v1/auth/sign-in/verify", new { code });

        Assert.Equal(HttpStatusCode.Unauthorized, replay.StatusCode);
        Assert.Equal("auth.invalid_code", await AuthClient.CodeOf(replay));
        Assert.Equal(stepAfterFirstUse, await TestUsers.Scalar<long>(server, server.TenantA, "select last_totp_step from core.user_mfa m join core.users u on u.id = m.user_id where u.login = $1", email));
    }

    [Fact]
    public async Task TC_CORE_07_a_recovery_code_is_accepted_once()
    {
        var (client, email) = await NewSignedInUserAsync();
        var code = client.RecoveryCodes[3].ToLowerInvariant().Replace("-", " ", StringComparison.Ordinal); // case, hyphen and spaces are ignored

        var second = NewClient();
        await second.PostAsync("/api/v1/auth/sign-in", new { email, password = Password });
        Assert.Equal(HttpStatusCode.NoContent, (await second.PostAsync("/api/v1/auth/sign-in/verify", new { recoveryCode = code })).StatusCode);

        var third = NewClient();
        await third.PostAsync("/api/v1/auth/sign-in", new { email, password = Password });
        var again = await third.PostAsync("/api/v1/auth/sign-in/verify", new { recoveryCode = code });

        Assert.Equal(HttpStatusCode.Unauthorized, again.StatusCode);
        Assert.Equal("auth.invalid_recovery_code", await AuthClient.CodeOf(again));
    }

    [Fact]
    public async Task TC_CORE_03_five_wrong_passwords_lock_the_account_until_the_window_passes()
    {
        var (_, email) = await NewSignedInUserAsync();
        var client = NewClient();
        for (var i = 0; i < 5; i++)
        {
            var wrong = await client.PostAsync("/api/v1/auth/sign-in", new { email, password = "Wrong-Password-000" });
            Assert.Equal("auth.invalid_credentials", await AuthClient.CodeOf(wrong));
        }

        var whileLocked = await NewClient().PostAsync("/api/v1/auth/sign-in", new { email, password = Password });
        Assert.Equal(HttpStatusCode.Unauthorized, whileLocked.StatusCode);
        Assert.Equal("auth.invalid_credentials", await AuthClient.CodeOf(whileLocked));
        Assert.Equal(1L, await TestUsers.Scalar<long>(server, server.TenantA,
            "select count(*) from core.outbox_events where type = 'core.user.locked.v1' and payload -> 'data' ->> 'login' = $1", email));

        server.Time.Advance(TimeSpan.FromMinutes(15));
        var after = await NewClient().PostAsync("/api/v1/auth/sign-in", new { email, password = Password });

        Assert.Equal(HttpStatusCode.OK, after.StatusCode);
    }

    [Fact]
    public async Task TC_CORE_05_the_built_in_administrator_is_throttled_per_address_and_never_locked()
    {
        var a = NewClient();
        for (var i = 0; i < 10; i++)
        {
            await a.PostAsync("/api/v1/auth/sign-in", new { email = TestInstallation.AdminEmail, password = "Wrong-Password-000" });
        }

        // Wait out the 10-a-minute rate limit (still inside the 15-minute throttle), so the answer below is the throttle's, not the limiter's.
        server.Time.Advance(TimeSpan.FromSeconds(61));
        var fromB = await NewClient().PostAsync("/api/v1/auth/sign-in", new { email = TestInstallation.AdminEmail, password = TestInstallation.AdminPassword });
        var fromA = await a.PostAsync("/api/v1/auth/sign-in", new { email = TestInstallation.AdminEmail, password = TestInstallation.AdminPassword });

        Assert.Equal(HttpStatusCode.OK, fromB.StatusCode);
        Assert.Equal("auth.invalid_credentials", await AuthClient.CodeOf(fromA));
        Assert.Equal(0L, await TestUsers.Scalar<long>(server, server.TenantA,
            "select count(*) from core.user_credentials c join core.users u on u.id = c.user_id where u.built_in and c.locked_until is not null"));
    }

    [Fact]
    public async Task Unknown_name_wrong_password_and_disabled_account_answer_alike()
    {
        var (_, email) = await NewSignedInUserAsync();
        var disabledEmail = $"disabled{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        await TestUsers.AddLocalUserAsync(server, server.TenantA, disabledEmail, Password);
        await TestUsers.ExecOn(server, server.TenantA, "update core.users set status = 'disabled' where login = $1", disabledEmail);

        var answers = new List<string>();
        foreach (var (login, password) in new[] { ("nobody@corp.example.com", Password), (email, "Wrong-Password-000"), (disabledEmail, Password) })
        {
            var response = await NewClient().PostAsync("/api/v1/auth/sign-in", new { email = login, password });
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            answers.Add(await response.Content.ReadAsStringAsync());
        }

        // Same status, code and message; only the trace identifier differs.
        Assert.Single(answers.Select(a => JsonDocument.Parse(a).RootElement.GetProperty("detail").GetString()).Distinct());
        Assert.Equal(1L, await TestUsers.Scalar<long>(server, server.TenantA,
            "select count(*) from core.audit_log where action = 'core.user.sign_in_failed' and details ->> 'login' = 'nobody@corp.example.com' and actor_kind = 'service' and actor_name = 'Unknown'"));
    }

    [Fact]
    public async Task TC_CORE_08_a_pre_auth_cookie_is_not_a_session_and_a_session_cookie_is_not_a_ticket()
    {
        var (_, email) = await NewSignedInUserAsync();
        var preAuth = NewClient();
        await preAuth.PostAsync("/api/v1/auth/sign-in", new { email, password = Password });

        Assert.Equal(HttpStatusCode.Unauthorized, (await preAuth.GetAsync("/api/v1/session")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await preAuth.PostAsync("/api/v1/auth/sign-out")).StatusCode);

        var (signedIn, _) = await NewSignedInUserAsync();
        var asTicket = await signedIn.PostAsync("/api/v1/auth/mfa/enrol");
        Assert.Equal(HttpStatusCode.Unauthorized, asTicket.StatusCode);
        Assert.Equal("auth.pre_auth_expired", await AuthClient.CodeOf(asTicket));
    }

    [Fact]
    public async Task TC_CORE_09_idle_time_out_ends_the_session()
    {
        var (client, _) = await NewSignedInUserAsync();

        server.Time.Advance(TimeSpan.FromMinutes(31));
        var response = await client.GetAsync("/api/v1/session");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("auth.session_expired", await AuthClient.CodeOf(response));
    }

    [Fact]
    public async Task TC_CORE_09_the_absolute_limit_ends_an_active_session()
    {
        var (client, _) = await NewSignedInUserAsync();

        for (var elapsed = TimeSpan.Zero; elapsed < TimeSpan.FromHours(8); elapsed += TimeSpan.FromMinutes(10))
        {
            server.Time.Advance(TimeSpan.FromMinutes(10));
            if (elapsed + TimeSpan.FromMinutes(10) < TimeSpan.FromHours(8))
            {
                Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/v1/session")).StatusCode);
            }
        }

        server.Time.Advance(TimeSpan.FromMinutes(1));
        var response = await client.GetAsync("/api/v1/session");
        Assert.Equal("auth.session_expired", await AuthClient.CodeOf(response));
    }

    [Fact]
    public async Task Background_requests_do_not_keep_a_session_alive()
    {
        var (client, _) = await NewSignedInUserAsync();
        for (var i = 0; i < 6; i++)
        {
            server.Time.Advance(TimeSpan.FromMinutes(5));
            var request = client.Request(HttpMethod.Get, "/api/v1/session");
            request.Headers.Add("X-Lepide-Background", "1");
            var background = await client.Http.SendAsync(request);
            Assert.Equal(HttpStatusCode.OK, background.StatusCode);
        }

        server.Time.Advance(TimeSpan.FromMinutes(1));
        Assert.Equal("auth.session_expired", await AuthClient.CodeOf(await client.GetAsync("/api/v1/session")));
    }

    [Fact]
    public async Task TC_CORE_11_request_rules_for_cookies_forms_and_origins()
    {
        var (client, email) = await NewSignedInUserAsync();

        var noToken = await client.SendAsync(HttpMethod.Post, "/api/v1/auth/sign-out", csrf: false);
        Assert.Equal(HttpStatusCode.Forbidden, noToken.StatusCode);
        Assert.Equal("forbidden.csrf", await AuthClient.CodeOf(noToken));

        var form = NewClient().Request(HttpMethod.Post, "/api/v1/auth/sign-in");
        form.Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["email"] = email, ["password"] = Password });
        Assert.Equal(HttpStatusCode.UnsupportedMediaType, (await server.ClientFor(ServerFixture.HostA).SendAsync(form)).StatusCode);

        var foreign = await NewClient().SendAsync(HttpMethod.Post, "/api/v1/auth/sign-in", new { email, password = Password }, origin: "https://evil.example.com");
        Assert.Equal(HttpStatusCode.Forbidden, foreign.StatusCode);
        Assert.Equal("forbidden.origin", await AuthClient.CodeOf(foreign));

        var signOut = await client.PostAsync("/api/v1/auth/sign-out");
        Assert.Equal(HttpStatusCode.NoContent, signOut.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/v1/session")).StatusCode);
    }

    [Fact]
    public async Task TC_CORE_42_a_session_of_tenant_A_is_unknown_on_tenant_B_host()
    {
        var (client, _) = await NewSignedInUserAsync();
        Assert.NotNull(client.SessionCookie);

        var request = new HttpRequestMessage(HttpMethod.Get, new Uri("/api/v1/session", UriKind.Relative));
        request.Headers.Add("Cookie", $"__Host-lepide_session={client.SessionCookie}");
        var onB = await server.Factory.CreateClient(new() { BaseAddress = new Uri("https://" + ServerFixture.HostB), HandleCookies = false }).SendAsync(request);

        Assert.Equal(HttpStatusCode.Unauthorized, onB.StatusCode);
        // The same cookie still works on its own host.
        var onA = new HttpRequestMessage(HttpMethod.Get, new Uri("/api/v1/session", UriKind.Relative));
        onA.Headers.Add("Cookie", $"__Host-lepide_session={client.SessionCookie}");
        Assert.Equal(HttpStatusCode.OK, (await server.Factory.CreateClient(new() { BaseAddress = new Uri("https://" + ServerFixture.HostA), HandleCookies = false }).SendAsync(onA)).StatusCode);
    }

    [Fact]
    public async Task TC_CORE_39_ip_allow_list_refuses_requests_and_sign_in_from_outside()
    {
        var (client, email) = await NewSignedInUserAsync();
        try
        {
            await TestUsers.ExecOn(server, server.TenantA, """
                insert into core.settings (key, value) values ('core.security.ip_allow_list', '{"enabled": true, "ranges": ["203.0.113.0/24"]}')
                """);

            var request = await client.GetAsync("/api/v1/session");
            Assert.Equal(HttpStatusCode.Forbidden, request.StatusCode);
            Assert.Equal("forbidden.ip_not_allowed", await AuthClient.CodeOf(request));

            var signIn = await NewClient().PostAsync("/api/v1/auth/sign-in", new { email, password = Password });
            Assert.Equal("forbidden.ip_not_allowed", await AuthClient.CodeOf(signIn));
            Assert.True(await TestUsers.Scalar<long>(server, server.TenantA, """
                select count(*) from core.audit_log where action = 'core.user.sign_in_failed' and actor_id is null and details ->> 'reason' = 'ip_not_allowed'
                  and details ->> 'login' = $1 and ip like '198.51.100.%'
                """, email) == 1);

            var inside = new AuthClient(server, ServerFixture.HostA, "203.0.113.7");
            Assert.Equal(HttpStatusCode.OK, (await inside.PostAsync("/api/v1/auth/sign-in", new { email, password = Password })).StatusCode);
        }
        finally
        {
            await TestUsers.ExecOn(server, server.TenantA, "delete from core.settings where key = 'core.security.ip_allow_list'");
        }
    }

    [Fact]
    public async Task A_temporary_password_must_be_replaced_before_enrolment()
    {
        var client = NewClient(ServerFixture.HostB);
        var first = await client.PostAsync("/api/v1/auth/sign-in", new { email = TestInstallation.AdminEmail, password = server.AdminPasswordB });
        Assert.Equal("change_password", (await first.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("next").GetString());

        var tooShort = await client.PostAsync("/api/v1/auth/sign-in/password", new { newPassword = "short" });
        Assert.Equal(HttpStatusCode.UnprocessableEntity, tooShort.StatusCode);
        Assert.Contains("Use at least 12 characters.", await tooShort.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        var breached = await client.PostAsync("/api/v1/auth/sign-in/password", new { newPassword = "password1234" });
        Assert.Contains("known data breaches", await breached.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        var same = await client.PostAsync("/api/v1/auth/sign-in/password", new { newPassword = server.AdminPasswordB });
        Assert.Contains("must be different", await same.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        var changed = await client.PostAsync("/api/v1/auth/sign-in/password", new { newPassword = "A-New-Long-Password-2026" });
        Assert.Equal("enrol_mfa", (await changed.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("next").GetString());
    }

    [Fact]
    public async Task A_temporary_password_expires_after_72_hours()
    {
        var email = $"temp{Guid.NewGuid():N}"[..16] + "@corp.example.com";
        var id = await TestUsers.AddLocalUserAsync(server, server.TenantA, email, Password);
        await TestUsers.ExecOn(server, server.TenantA, "update core.user_credentials set must_change_password = true, temporary_expires_at = $2 where user_id = $1",
            id, server.Time.GetUtcNow().AddHours(72));

        server.Time.Advance(TimeSpan.FromHours(73));
        var response = await NewClient().PostAsync("/api/v1/auth/sign-in", new { email, password = Password });

        Assert.Equal("auth.temporary_password_expired", await AuthClient.CodeOf(response));
    }

    [Fact]
    public async Task Step_up_recovery_code_replacement_and_password_change()
    {
        var (client, email) = await NewSignedInUserAsync();

        server.Time.Advance(TimeSpan.FromSeconds(31));
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsync("/api/v1/auth/second-factor", new { code = client.CurrentCode() })).StatusCode);
        var recovery = await client.PostAsync("/api/v1/auth/second-factor", new { recoveryCode = client.RecoveryCodes[0], code = (string?)null });
        Assert.Equal(HttpStatusCode.Unauthorized, recovery.StatusCode);

        server.Time.Advance(TimeSpan.FromSeconds(31));
        var codes = await client.PostAsync("/api/v1/auth/mfa/recovery-codes", new { code = client.CurrentCode() });
        Assert.Equal(10, (await codes.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("recoveryCodes").GetArrayLength());

        var other = NewClient();
        other.TotpSecret = client.TotpSecret;
        await other.SignInAsync(email, Password);
        var change = await client.PostAsync("/api/v1/auth/password", new { currentPassword = Password, newPassword = "Another-Long-Password-2026" });
        Assert.Equal(HttpStatusCode.NoContent, change.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/v1/session")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await other.GetAsync("/api/v1/session")).StatusCode);
    }

    [Fact]
    public async Task Successful_mutating_requests_write_an_audit_entry()
    {
        var (client, _) = await NewSignedInUserAsync();
        var before = await TestUsers.Scalar<long>(server, server.TenantA, "select last_seq from core.audit_log_head");

        await client.PostAsync("/api/v1/auth/sign-out");

        Assert.Equal(before + 1, await TestUsers.Scalar<long>(server, server.TenantA, "select last_seq from core.audit_log_head"));
        Assert.Equal("core.user.signed_out", await TestUsers.Scalar<string>(server, server.TenantA, "select action from core.audit_log order by seq desc limit 1"));
    }
}

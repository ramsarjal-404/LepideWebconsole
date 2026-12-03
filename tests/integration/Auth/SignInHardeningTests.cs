using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Reflection;
using System.Text.Json;
using Lepide.Infrastructure.Audit;
using Lepide.Infrastructure.Tenancy;
using Lepide.Tests.Integration.Infrastructure;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace Lepide.Tests.Integration.Auth;

/// <summary>
/// Defects found by the M1 independent review (M1-R1 to M1-R5): the built-in administrator's second factor counted per address (core.md
/// §9.2), lock-out and the sign-in limit holding under concurrent requests, one-time items used once under concurrency, the verification
/// checkpoint recording the head it walked (§9.4), and the host lookup cache staying bounded.
/// </summary>
[Collection(DatabaseCollection.Name)]
public sealed class SignInHardeningTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private const string Password = "Long-Enough-Password-2026";
    private static int _address = 10;

    private static readonly string[] Ranges = ["192.0.2", "198.51.100", "203.0.113"];

    /// <summary>A client from an address not used before in this class: the documentation ranges, about 750 addresses in turn.</summary>
    private AuthClient NewClient()
    {
        var n = Interlocked.Increment(ref _address);
        return new(server, ServerFixture.HostA, $"{Ranges[n / 250 % 3]}.{n % 250 + 2}");
    }

    private async Task<(AuthClient Enrolled, string Email, Guid Id)> EnrolledUserAsync(bool builtIn = false)
    {
        var email = $"h{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        var id = await TestUsers.AddLocalUserAsync(server, server.TenantA, email, Password);
        if (builtIn)
        {
            // A second user marked built-in stands in for the tenant's own built-in administrator, so the fixture's account is left alone.
            await TestUsers.ExecOn(server, server.TenantA, "update core.users set built_in = true where id = $1", id);
        }

        var client = NewClient();
        await client.SignInAsync(email, Password);
        return (client, email, id);
    }

    /// <summary>A client holding a fresh second-factor ticket for the user, from its own address.</summary>
    private async Task<AuthClient> TicketAsync(string email, byte[] secret, AuthClient? from = null)
    {
        var client = from ?? NewClient();
        client.TotpSecret = secret;
        var first = await client.PostAsync("/api/v1/auth/sign-in", new { email, password = Password });
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal("second_factor", (await first.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("next").GetString());
        return client;
    }

    private static async Task<HttpResponseMessage> VerifyAsync(AuthClient client, object body) => await client.PostAsync("/api/v1/auth/sign-in/verify", body);

    [Fact]
    public async Task M1_R1_the_built_in_administrators_wrong_codes_are_counted_per_address_and_end_its_ticket()
    {
        var (enrolled, email, id) = await EnrolledUserAsync(builtIn: true);

        // Address A: five wrong codes on one ticket (the lockout threshold), then the right code.
        var a = await TicketAsync(email, enrolled.TotpSecret!);
        for (var i = 0; i < 5; i++)
        {
            await VerifyAsync(a, new { code = "000000" });
        }

        server.Time.Advance(TimeSpan.FromSeconds(31));
        var right = await VerifyAsync(a, new { code = a.CurrentCode() });
        Assert.Equal(HttpStatusCode.Unauthorized, right.StatusCode);

        // A new ticket from A is refused (generic) for the lockout period without the password being checked.
        var again = await a.PostAsync("/api/v1/auth/sign-in", new { email, password = Password });
        Assert.Equal("auth.invalid_credentials", await AuthClient.CodeOf(again));

        // Another address is unaffected, and the account is never locked.
        var b = await TicketAsync(email, enrolled.TotpSecret!);
        server.Time.Advance(TimeSpan.FromSeconds(31));
        Assert.Equal(HttpStatusCode.NoContent, (await VerifyAsync(b, new { code = b.CurrentCode() })).StatusCode);
        Assert.Equal(0L, await TestUsers.Scalar<long>(server, server.TenantA,
            "select count(*) from core.user_mfa where user_id = $1 and locked_until is not null", id));
    }

    [Fact]
    public async Task M1_R2_parallel_wrong_codes_are_all_counted_and_lock_at_the_threshold()
    {
        var (enrolled, email, id) = await EnrolledUserAsync();
        var ticket = await TicketAsync(email, enrolled.TotpSecret!);

        var answers = await Task.WhenAll(Enumerable.Range(0, 40).Select(_ => VerifyAsync(ticket, new { code = "000000" })));
        var codes = await Task.WhenAll(answers.Select(AuthClient.CodeOf));

        // At most the threshold (5) wrong codes are checked; every later one finds the ticket ended.
        Assert.True(codes.Count(c => c == "auth.invalid_code") <= 5, string.Join(",", codes.GroupBy(c => c).Select(g => $"{g.Key}={g.Count()}")));
        Assert.Equal(1L, await TestUsers.Scalar<long>(server, server.TenantA,
            "select count(*) from core.user_mfa where user_id = $1 and locked_until is not null", id));
    }

    [Fact]
    public async Task M1_R2_parallel_wrong_passwords_are_all_counted_and_lock_at_the_threshold()
    {
        var (_, email, id) = await EnrolledUserAsync();

        // From many addresses, so the per-address rate limit is not what stops them.
        await Task.WhenAll(Enumerable.Range(0, 30).Select(_ => NewClient().PostAsync("/api/v1/auth/sign-in", new { email, password = "Wrong-Password-000" })));

        Assert.Equal(1L, await TestUsers.Scalar<long>(server, server.TenantA,
            "select count(*) from core.user_credentials where user_id = $1 and locked_until is not null", id));
    }

    [Fact]
    public async Task M1_R2_the_sign_in_limit_holds_for_parallel_requests_from_one_address()
    {
        var client = NewClient();

        var answers = await Task.WhenAll(Enumerable.Range(0, 40).Select(_ =>
            client.PostAsync("/api/v1/auth/sign-in", new { email = "nobody@corp.example.com", password = "Wrong-Password-000" })));

        Assert.Equal(10, answers.Count(r => r.StatusCode != HttpStatusCode.TooManyRequests));
    }

    [Fact]
    public async Task M1_R4_a_recovery_code_and_a_code_are_each_accepted_once_under_concurrency()
    {
        for (var round = 0; round < 5; round++)
        {
            var (enrolled, email, _) = await EnrolledUserAsync();
            var recovery = enrolled.RecoveryCodes[0];
            var tickets = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => TicketAsync(email, enrolled.TotpSecret!)));
            var byRecovery = await Task.WhenAll(tickets.Select(t => VerifyAsync(t, new { code = (string?)null, recoveryCode = recovery })));
            Assert.Equal(1, byRecovery.Count(r => r.StatusCode == HttpStatusCode.NoContent));

            // The refused repeats count as wrong codes (§9.2) and lock this user, so the code half uses a user of its own.
            (enrolled, email, _) = await EnrolledUserAsync();
            tickets = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => TicketAsync(email, enrolled.TotpSecret!)));
            server.Time.Advance(TimeSpan.FromSeconds(31));
            var code = tickets[0].CurrentCode();
            var byCode = await Task.WhenAll(tickets.Select(t => VerifyAsync(t, new { code })));
            Assert.Equal(1, byCode.Count(r => r.StatusCode == HttpStatusCode.NoContent));
        }
    }

    [Fact]
    public async Task M1_R4_one_ticket_makes_one_session_under_concurrency()
    {
        for (var round = 0; round < 5; round++)
        {
            var (enrolled, email, id) = await EnrolledUserAsync();
            var before = await TestUsers.Scalar<long>(server, server.TenantA, "select count(*) from core.sessions where user_id = $1", id);
            var ticket = await TicketAsync(email, enrolled.TotpSecret!);
            var codes = enrolled.RecoveryCodes.Take(6).ToList();

            // Six different valid recovery codes on the same ticket at once: one session, and the ticket is spent.
            var answers = await Task.WhenAll(codes.Select(c => VerifyAsync(ticket, new { code = (string?)null, recoveryCode = c })));

            Assert.Equal(1, answers.Count(r => r.StatusCode == HttpStatusCode.NoContent));
            Assert.Equal(before + 1, await TestUsers.Scalar<long>(server, server.TenantA, "select count(*) from core.sessions where user_id = $1", id));
        }
    }

    [Fact]
    public async Task M1_R3_a_verification_checkpoint_records_the_head_it_walked()
    {
        var verifier = server.Factory.Services.GetRequiredService<AuditVerifier>();
        var mismatches = new ConcurrentBag<string>();

        // Entries are appended while verification runs; each checkpoint must name the head the run actually reached.
        using var stop = new CancellationTokenSource();
        var writer = Task.WhenAll(Enumerable.Range(0, 6).Select(_ => Task.Run(async () =>
        {
            // Each refused sign-in appends core.user.sign_in_failed; a new address each time keeps the rate limit out of the way.
            for (var n = 0; n < 100 && !stop.IsCancellationRequested; n++)
            {
                await NewClient().PostAsync("/api/v1/auth/sign-in", new { email = "nobody@corp.example.com", password = "Wrong-Password-000" });
            }
        })));

        for (var i = 0; i < 40; i++)
        {
            var tenant = new TenantContext();
            tenant.Set(server.TenantA);
            await using var connection = await server.Installation.OpenAsAppAsync(server.TenantA.DatabaseName);
            var result = await verifier.VerifyAsync(tenant, connection, CancellationToken.None);
            var recorded = await TestUsers.Scalar<long>(server, server.TenantA,
                "select seq from core.audit_log_checkpoints where kind = 'verification' order by created_at desc, id desc limit 1");
            if (recorded != result.HeadSeq)
            {
                mismatches.Add($"walked to {result.HeadSeq}, recorded {recorded}");
            }
        }

        await stop.CancelAsync();
        await writer;
        Assert.Empty(mismatches);
    }

    [Fact]
    public async Task M1_R5_the_host_lookup_cache_stays_bounded()
    {
        using var raw = server.Factory.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://" + ServerFixture.HostA), AllowAutoRedirect = false });
        for (var i = 0; i < 1_500; i++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/session");
            request.Headers.Host = $"x{i}.unknown.lab.lepide.test";
            await raw.SendAsync(request);
        }

        var registry = server.Factory.Services.GetRequiredService<TenantRegistry>();
        var hosts = (System.Collections.ICollection)typeof(TenantRegistry).GetField("_hosts", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(registry)!;
        Assert.True(hosts.Count <= TenantRegistry.MaxCachedHosts, $"{hosts.Count} hosts cached");
    }
}

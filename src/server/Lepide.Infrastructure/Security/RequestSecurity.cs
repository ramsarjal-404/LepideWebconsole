using System.Net;
using Lepide.Infrastructure.Api;
using Lepide.Infrastructure.Tenancy;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;

namespace Lepide.Infrastructure.Security;

/// <summary>The cookie names of core.md §9.2.</summary>
public static class AuthCookies
{
    public const string Session = "__Host-lepide_session";
    public const string PreAuth = "__Host-lepide_preauth";
    public const string CsrfHeader = "X-CSRF-Token";
    public const string BackgroundHeader = "X-Lepide-Background";

    public static void SetSession(HttpResponse response, string token) =>
        response.Cookies.Append(Session, token, new CookieOptions { HttpOnly = true, Secure = true, SameSite = SameSiteMode.Lax, Path = "/" });

    public static void SetPreAuth(HttpResponse response, string token) =>
        response.Cookies.Append(PreAuth, token, new CookieOptions { HttpOnly = true, Secure = true, SameSite = SameSiteMode.Strict, Path = "/" });

    public static void ClearSession(HttpResponse response) =>
        response.Cookies.Delete(Session, new CookieOptions { Secure = true, Path = "/", SameSite = SameSiteMode.Lax });

    public static void ClearPreAuth(HttpResponse response) =>
        response.Cookies.Delete(PreAuth, new CookieOptions { Secure = true, Path = "/", SameSite = SameSiteMode.Strict });
}

/// <summary>
/// The <c>Testing</c> build configuration's switches (core.md §9.14). Available only in a build that carries the development licence key
/// and only in the <c>Testing</c> environment; otherwise every switch reads false.
/// </summary>
public sealed class TestingSwitches(IWebHostEnvironment environment, IConfiguration configuration)
{
    private readonly bool _testingEnvironment = environment.IsEnvironment("Testing");

#if LEPIDE_DEVELOPMENT_LICENCE
    public bool Enabled => _testingEnvironment;
#else
    // A release build never enables the Testing switches, whatever the environment says.
    public bool Enabled => _testingEnvironment && false;
#endif

    public bool DisableSignInLimiter => Enabled && configuration.GetValue<bool>("Testing:DisableSignInLimiter");

    public bool DisableLockout => Enabled && configuration.GetValue<bool>("Testing:DisableLockout");

    public IPAddress RemoteAddress(HttpContext context)
    {
        if (Enabled && context.Request.Headers.TryGetValue("X-Test-Remote-Address", out var header) && IPAddress.TryParse(header.ToString(), out var test))
        {
            return test;
        }

        return context.Connection.RemoteIpAddress ?? IPAddress.Loopback;
    }

    /// <summary>
    /// The client certificate of a collector call: the one presented on the TLS connection, or in the Testing build the DER certificate in
    /// <c>X-Test-Client-Certificate</c> (base64), because the in-memory test host has no TLS.
    /// </summary>
    public async Task<System.Security.Cryptography.X509Certificates.X509Certificate2?> ClientCertificateAsync(HttpContext context)
    {
        if (Enabled && context.Request.Headers.TryGetValue("X-Test-Client-Certificate", out var header))
        {
            try
            {
                return System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(Convert.FromBase64String(header.ToString()));
            }
            catch (Exception e) when (e is FormatException or System.Security.Cryptography.CryptographicException)
            {
                return null;
            }
        }

        return context.Connection.ClientCertificate ?? await context.Connection.GetClientCertificateAsync(context.RequestAborted);
    }
}

/// <summary>
/// A fixed-window counter per tenant and key (sign-in attempts per address). Made through <see cref="TenantCacheFactory"/>, so a counter
/// for one tenant can never be read or reset by another (GT-10 check 3).
/// </summary>
public sealed class TenantRateLimiter
{
    private readonly TenantCache<string, Window> _windows;
    private readonly TimeProvider _time;
    private readonly int _limit;
    private readonly TimeSpan _window;

    public TenantRateLimiter(TenantCacheFactory factory, TimeProvider time, int limit, TimeSpan window)
    {
        _windows = factory.Create<string, Window>(window);
        _time = time;
        _limit = limit;
        _window = window;
    }

    /// <summary>Counts one attempt; false when the limit for this window is already used up.</summary>
    public async ValueTask<bool> TryAcquireAsync(TenantContext tenant, string key, CancellationToken ct)
    {
        var now = _time.GetUtcNow();
        var window = await _windows.GetOrAddAsync(tenant, key, _ => Task.FromResult(new Window(now)), ct);
        lock (window)
        {
            if (now - window.Start >= _window)
            {
                window.Start = now;
                window.Count = 0;
            }

            window.Count++;
            return window.Count <= _limit;
        }
    }

    public sealed class Window(DateTimeOffset start)
    {
        public DateTimeOffset Start { get; set; } = start;

        public int Count { get; set; }
    }
}

/// <summary>Problems used by the request rules.</summary>
public static class AuthProblems
{
    public static IResult Unauthenticated(string code = "auth.required", string detail = "Sign in to continue.") =>
        ApiProblem.Create(StatusCodes.Status401Unauthorized, code, "Unauthorized", detail);

    public static IResult SessionExpired() => Unauthenticated("auth.session_expired", "Your session has ended. Sign in again.");

    public static IResult PreAuthExpired() => Unauthenticated("auth.pre_auth_expired", "Your sign-in timed out. Enter your email and password again.");

    public static IResult Forbidden(string code, string detail) => ApiProblem.Create(StatusCodes.Status403Forbidden, code, "Forbidden", detail);

    public static IResult MissingPermission() => Forbidden("forbidden.permission", "You don't have permission to do this.");

    public static IResult InteractiveOnly() => Forbidden("forbidden.interactive_only", "This needs a person signed in to the console; an API key can't do it.");

    public static IResult IpNotAllowed() => Forbidden("forbidden.ip_not_allowed", "Sign-in is not allowed from this network address.");
}

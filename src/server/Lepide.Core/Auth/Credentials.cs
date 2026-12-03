using System.Collections.Frozen;
using System.Security.Cryptography;
using System.Text;
using Lepide.Infrastructure.Security;
using Lepide.Infrastructure.Tenancy;
using OtpNet;

namespace Lepide.Core.Auth;

/// <summary>Password rules for local accounts (core.md §9.2).</summary>
public static class PasswordPolicy
{
    // A-CORE-12: the full breached-password list (about 100,000 entries) waits for its licence review. Until then this short list of the
    // most common passwords is shipped; the check is the same.
    private static readonly FrozenSet<string> Breached = new[]
    {
        "123456789012", "1234567890123", "password1234", "passwordpassword", "qwertyuiopas", "qwerty123456", "123456123456",
        "111111111111", "000000000000", "abc123abc123", "iloveyou1234", "welcome12345", "letmein12345", "administrator",
        "administrator1", "changeme1234", "password12345", "p@ssw0rd1234", "summer2026!!", "winter2026!!", "qwertyqwerty",
        "1q2w3e4r5t6y", "zaq12wsxcde3", "trustno1trustno1", "football1234", "baseball1234", "monkey123456", "dragon123456",
        "sunshine1234", "princess1234", "superman1234", "michael12345", "shadow123456", "master123456", "correcthorsebatterystaple",
    }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>The message to show, or null when the new password is acceptable.</summary>
    public static string? Check(string newPassword, int minLength, string login, Func<string, bool>? equalsCurrent = null)
    {
        if (newPassword.Length < minLength)
        {
            return $"Use at least {minLength} characters.";
        }

        if (newPassword.Length > 128)
        {
            return "Use at most 128 characters.";
        }

        var lower = newPassword.ToLowerInvariant();
        if (Breached.Contains(lower) || lower == login.ToLowerInvariant())
        {
            return "This password appears in known data breaches. Choose another.";
        }

        if (equalsCurrent?.Invoke(newPassword) == true)
        {
            return "The new password must be different from the current one.";
        }

        return null;
    }
}

/// <summary>
/// Time-based one-time passwords per RFC 6238 (SHA-1, 6 digits, 30-second step, one step either side) and recovery codes (core.md §9.2).
/// </summary>
public sealed class SecondFactor(TimeProvider time, TenantKeyRing keys)
{
    public static byte[] NewSecret() => KeyGeneration.GenerateRandomKey(20);

    public static string OtpAuthUri(string login, byte[] secret) =>
        $"otpauth://totp/Lepide:{Uri.EscapeDataString(login)}?secret={Base32Encoding.ToString(secret)}&issuer=Lepide";

    /// <summary>The time step of a valid code, or null.</summary>
    public long? Verify(byte[] secret, string? code)
    {
        if (code is null || code.Length != 6 || !code.All(char.IsAsciiDigit))
        {
            return null;
        }

        var totp = new Totp(secret);
        return totp.VerifyTotp(time.GetUtcNow().UtcDateTime, code, out var step, new VerificationWindow(1, 1)) ? step : null;
    }

    /// <summary>For tests: the current code for a secret.</summary>
    public string Current(byte[] secret) => new Totp(secret).ComputeTotp(time.GetUtcNow().UtcDateTime);

    /// <summary>Ten codes of 10 characters from the recovery-code alphabet, shown as XXXXX-XXXXX.</summary>
    public static IReadOnlyList<string> NewRecoveryCodes() =>
        Enumerable.Range(0, 10).Select(_ => RandomText.FromAlphabet(RandomText.CodeAlphabet, 10)).Select(c => c[..5] + "-" + c[5..]).ToList();

    /// <summary>
    /// HMAC-SHA-256 of the normalised code under a per-tenant key derived from the tenant's vault key. The codes are random and high in
    /// entropy, so a slow hash adds nothing.
    /// </summary>
    public async ValueTask<string> HashRecoveryCodeAsync(TenantContext tenant, string code, CancellationToken ct)
    {
        var normalised = new string(code.Where(c => c is not '-' and not ' ').ToArray()).ToUpperInvariant();
        var key = HMACSHA256.HashData(await keys.GetKeyAsync(tenant, ct), Encoding.UTF8.GetBytes("lepide.recovery_codes.v1"));
        return Convert.ToHexString(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(normalised)));
    }

    /// <summary>The anti-forgery token: HMAC-SHA-256 of the session token under a per-tenant server key (core.md §9.11).</summary>
    public async ValueTask<string> CsrfTokenAsync(TenantContext tenant, string sessionToken, CancellationToken ct)
    {
        var key = HMACSHA256.HashData(await keys.GetKeyAsync(tenant, ct), Encoding.UTF8.GetBytes("lepide.csrf.v1"));
        return RandomText.Base64UrlEncode(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(sessionToken)));
    }

    public static byte[] TokenHash(string token) => SHA256.HashData(Encoding.UTF8.GetBytes(token));
}

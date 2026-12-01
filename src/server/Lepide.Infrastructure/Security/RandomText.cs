using System.Security.Cryptography;

namespace Lepide.Infrastructure.Security;

/// <summary>Random text for temporary passwords, recovery codes and tokens.</summary>
public static class RandomText
{
    /// <summary>The recovery-code alphabet (core.md §9.2): no I, L, O, U, 0 or 1.</summary>
    public const string CodeAlphabet = "ABCDEFGHJKMNPQRSTVWXYZ23456789";

    public const string Base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    public static string FromAlphabet(string alphabet, int length)
    {
        var chars = new char[length];
        for (var i = 0; i < length; i++)
        {
            chars[i] = alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
        }

        return new string(chars);
    }

    /// <summary>A temporary password: 20 characters from the recovery-code alphabet (core.md §9.2).</summary>
    public static string TemporaryPassword() => FromAlphabet(CodeAlphabet, 20);

    /// <summary>A URL-safe token of 256 random bits, for cookies.</summary>
    public static string Token() => Base64UrlEncode(RandomNumberGenerator.GetBytes(32));

    public static string Base64UrlEncode(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}

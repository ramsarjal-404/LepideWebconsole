using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace Lepide.Infrastructure.Security;

/// <summary>
/// ASP.NET Core Identity's hasher with PBKDF2-HMAC-SHA512 and the iteration count set explicitly to 600,000 (stack §1, core.md §9.2).
/// </summary>
public sealed class PasswordHashing
{
    public const int Iterations = 600_000;

    private readonly PasswordHasher<object> _hasher = new(Options.Create(new PasswordHasherOptions
    {
        CompatibilityMode = PasswordHasherCompatibilityMode.IdentityV3,
        IterationCount = Iterations,
    }));

    private static readonly object User = new();

    /// <summary>A fixed hash verified when no user is found, so an unknown name takes the same path and time as a wrong password.</summary>
    public string DummyHash { get; }

    public PasswordHashing() => DummyHash = Hash("not-a-real-password-" + Guid.NewGuid());

    public string Hash(string password) => _hasher.HashPassword(User, password);

    public PasswordCheck Verify(string hash, string password) => _hasher.VerifyHashedPassword(User, hash, password) switch
    {
        PasswordVerificationResult.Success => PasswordCheck.Valid,
        PasswordVerificationResult.SuccessRehashNeeded => PasswordCheck.ValidRehashNeeded,
        _ => PasswordCheck.Invalid,
    };
}

public enum PasswordCheck
{
    Invalid,
    Valid,
    ValidRehashNeeded,
}

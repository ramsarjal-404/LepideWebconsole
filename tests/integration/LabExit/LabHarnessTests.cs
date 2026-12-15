using Lepide.Contracts.Graph;
using Lepide.Tests.Integration.Collection;
using Lepide.Tests.Integration.Infrastructure;

namespace Lepide.Tests.Integration.LabExit;

/// <summary>
/// The GT-03 reader and comparison run end to end through the API over the worked-example lab (<see cref="GraphLab"/>), against a manifest
/// written the way the lab script writes it: each identity's mask is what Windows grants (ordered DACL walk, deny first; the owner's
/// READ_CONTROL and WRITE_DAC; the share, Everyone full control, narrows nothing). In the lab the masks come from AuthzAccessCheck itself;
/// this proves the harness reads every answer and fails on a wrong one before the lab exists.
/// </summary>
public sealed class LabHarnessTests(ServerFixture server) : IClassFixture<ServerFixture>
{
    private const string Password = "Long-Enough-Password-2026";
    private const long Modify = AccessRights.Modify;
    private const long DenyWrite = 0x116;
    private const long Read = 0x120089;

    private static AccessManifest WorkedExample(string domain)
    {
        string S(int rid) => $"{domain}-{rid}";
        const string host = GraphLab.Host;
        AccessManifestFolder Folder(string name, string? owner, ManifestGrant[] grants, params (int Rid, long Mask)[] access) =>
            new(name == "Finance" ? $@"\\{host}\Finance" : $@"\\{host}\Finance\{name}", owner, grants, [.. access.Select(a => new ManifestAccess(S(a.Rid), a.Mask))]);
        ManifestGrant G(string sid, bool allow, long mask) => new(sid, allow, mask, 3, 0, false);

        return new AccessManifest("ci", host,
            [new(S(1101), @"LAB\ann", "user"), new(S(1102), @"LAB\okafor", "user"), new(S(1103), @"LAB\dsilva", "user"), new(S(1104), @"LAB\comp1$", "computer")],
            [
                Folder("Finance", null, [G(S(2001), true, Modify), G(S(513), true, Read)], (1101, Modify), (1102, Read), (1103, Read)),
                Folder("Payroll", S(1101), [G(S(1102), false, DenyWrite), G(S(2002), true, Modify)], (1101, Modify | 0x60000), (1102, Modify & ~DenyWrite)),
                Folder("Public", null, [G(S(1102), false, AccessRights.FullControl), G(S(513), true, Modify)], (1101, Modify), (1103, Modify)),
                Folder("Notices", null, [G(S(513), false, DenyWrite), G("S-1-5-11", true, Modify)],
                    (1101, Modify & ~DenyWrite), (1102, Modify & ~DenyWrite), (1103, Modify & ~DenyWrite), (1104, Modify)),
            ]);
    }

    private async Task<ProductGraphReader> ReaderAsync(GraphLab lab)
    {
        var email = $"h{Guid.NewGuid():N}"[..20] + "@corp.example.com";
        await TestUsers.AddLocalUserAsync(server, server.TenantA, email, Password, "analyst");
        var client = new AuthClient(server, ServerFixture.HostA, $"192.0.2.{Random.Shared.Next(2, 250)}");
        await client.SignInAsync(email, Password);
        return new ProductGraphReader(path => client.JsonAsync(HttpMethod.Get, path), lab.Files);
    }

    [Fact]
    public async Task The_harness_finds_no_difference_on_the_worked_example_and_names_each_wrong_answer()
    {
        var lab = await GraphLab.BuildAsync(server);
        using var _ = lab.Collector;
        var reader = await ReaderAsync(lab);
        var manifest = WorkedExample(lab.Domain);

        Assert.Empty(await reader.CompareAsync(manifest));

        // The same lab against a manifest that says okafor may modify Payroll, and that Notices has one entry less: each shows up.
        var payroll = manifest.Folders[1] with { Access = [new ManifestAccess($"{lab.Domain}-1101", Modify | 0x60000), new ManifestAccess($"{lab.Domain}-1102", Modify)] };
        var notices = manifest.Folders[3] with { Grants = [manifest.Folders[3].Grants[1]] };
        var wrong = manifest with { Folders = [manifest.Folders[0], payroll, manifest.Folders[2], notices] };
        var differences = await reader.CompareAsync(wrong);
        Assert.Contains(differences, d => d.StartsWith(@"WhoCanAccess \\fs01.lab.lepide.test\Finance\Payroll: LAB\okafor", StringComparison.Ordinal)
            && d.EndsWith("Windows modify, product delete,execute,read", StringComparison.Ordinal));
        Assert.Contains(differences, d => d.StartsWith(@"EffectiveAccess LAB\okafor", StringComparison.Ordinal) && d.Contains("Payroll", StringComparison.Ordinal));
        Assert.Contains(differences, d => d.StartsWith(@"ResourceGrants \\fs01.lab.lepide.test\Finance\Notices entry 0", StringComparison.Ordinal));
        Assert.Equal(4, differences.Count);
    }
}

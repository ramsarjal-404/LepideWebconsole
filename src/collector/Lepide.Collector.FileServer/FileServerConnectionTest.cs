using System.Text.Json.Nodes;

namespace Lepide.Collector.FileServer;

/// <summary>The connection-test command's input for a file server (§9.9.6). The password is held in memory for the test only.</summary>
public sealed record FileServerTestRequest(string Host, string Mode, string? Account, string? Password, string CollectorMachine);

/// <summary>What the server says about itself: <c>NetServerGetInfo</c>, <c>NetGetJoinInformation</c> and the service list.</summary>
public sealed record ServerFacts(string OsVersion, int Build, bool IsServer, string DomainOrWorkgroup, bool InDomain, bool ClusterService);

public enum IpcLogon
{
    Accepted,
    Rejected,
}

/// <summary>
/// §9.9.7 evidence. Local mode reads the effective audit policy (<c>AuditQuerySystemPolicy</c>: File System, File Share, Handle Manipulation) and the
/// auditing entries of each share root; remote mode has only <see cref="RecentFileRecord"/>: a 4663, 4660 or 4670 under a share in the last 24 hours.
/// </summary>
public sealed record NativeAuditingFacts(bool? FileSystem, bool? FileShare, bool? HandleManipulation, IReadOnlyList<string> SharesWithoutAuditing, bool RecentFileRecord);

/// <summary>
/// Everything the connection test needs from the network and the file server. The production implementation uses DNS, TCP, <c>WNetAddConnection2</c>,
/// the NetApi and the event-log service and is verified in the lab; the evaluator is tested against fakes of this interface.
/// </summary>
public interface IFileServerEnvironment
{
    Task<bool> ResolveAsync(string host, CancellationToken ct);

    Task<bool> CanConnectAsync(string host, int port, CancellationToken ct);

    /// <summary>Remote mode: a connection to <c>\\host\IPC$</c> with the account.</summary>
    Task<IpcLogon> ConnectIpcAsync(string host, string account, string password, CancellationToken ct);

    Task<ServerFacts?> ReadServerAsync(string host, CancellationToken ct);

    /// <summary>Reads the newest record of the Security log.</summary>
    Task<bool> CanReadSecurityLogAsync(string host, CancellationToken ct);

    /// <summary><c>NetShareEnum</c> level 502; null when access is denied.</summary>
    Task<IReadOnlyList<ShareInfo>?> ListSharesAsync(string host, CancellationToken ct);

    /// <summary>Opens the share's local path through its administrative share, or the share itself, and reads its security descriptor.</summary>
    Task<bool> CanOpenShareAsync(string host, ShareInfo share, CancellationToken ct);

    Task<NativeAuditingFacts> ReadNativeAuditingAsync(string host, string mode, IReadOnlyList<ShareInfo> shares, CancellationToken ct);
}

/// <summary>§9.9.7: the native-auditing status and its detail.</summary>
public static class NativeAuditing
{
    public static (string Status, JsonObject Detail) Decide(string mode, NativeAuditingFacts facts, int shareCount)
    {
        var detail = new JsonObject();
        if (mode != "local")
        {
            return (facts.RecentFileRecord ? "enabled" : "unknown", detail);
        }

        var missing = new List<string>();
        if (facts.FileSystem != true)
        {
            missing.Add("File System");
        }

        if (facts.FileShare != true)
        {
            missing.Add("File Share");
        }

        if (facts.HandleManipulation != true)
        {
            missing.Add("Handle Manipulation");
        }

        detail["missingSubcategories"] = new JsonArray(missing.Select(m => (JsonNode)m).ToArray());
        detail["sharesWithoutAuditing"] = new JsonArray(facts.SharesWithoutAuditing.Select(s => (JsonNode)s).ToArray());
        if (missing.Count > 0 || (shareCount > 0 && facts.SharesWithoutAuditing.Count >= shareCount))
        {
            return ("not_enabled", detail);
        }

        return ("enabled", detail);
    }

    public static string Describe(JsonObject detail)
    {
        var parts = new List<string>();
        if (detail["missingSubcategories"]?.AsArray() is { Count: > 0 } missing)
        {
            parts.Add("audit " + string.Join(", ", missing.Select(m => m!.GetValue<string>())) + " is not set");
        }

        if (detail["sharesWithoutAuditing"]?.AsArray() is { Count: > 0 } shares)
        {
            parts.Add("these shares have no auditing entry: " + string.Join(", ", shares.Select(s => s!.GetValue<string>())));
        }

        return string.Join("; ", parts);
    }
}

/// <summary>
/// core-collection.md §9.9.6. Runs the seven checks in order; the first failure among checks 1 to 5 skips the rest; checks 6 and 7 never block.
/// The result is what the server stores the source with: <c>passed</c>, <c>checks</c>, <c>server</c> (<c>osVersion</c>, <c>domainOrWorkgroup</c>),
/// <c>nativeAuditing</c> and its detail.
/// </summary>
public static class FileServerConnectionTest
{
    private static readonly string[] Keys = ["name_resolution", "reachability", "credentials", "rights", "operating_system", "native_auditing", "failover_cluster"];

    private const string DomainAccountNeeded = "Use a domain account. A file server in a workgroup needs its own collector.";

    public static async Task<JsonObject> RunAsync(IFileServerEnvironment environment, FileServerTestRequest request, CancellationToken ct)
    {
        var host = request.Host;
        var local = request.Mode == "local";
        var checks = new Dictionary<string, JsonObject>();
        string? failed = null;
        ServerFacts? server = null;
        IReadOnlyList<ShareInfo> shares = [];
        var auditing = "unknown";
        JsonObject? auditingDetail = null;

        void Record(string key, string status, string message, string? field = null)
        {
            checks[key] = new JsonObject { ["key"] = key, ["status"] = status, ["message"] = message, ["field"] = field };
            if (status == "failed")
            {
                failed ??= key;
            }
        }

        // 1. Name resolution.
        if (await environment.ResolveAsync(host, ct))
        {
            Record("name_resolution", "passed", $"Found {host}.");
        }
        else
        {
            Record("name_resolution", "failed", $"The collector could not find {host}. Check the name and the collector's DNS settings.", "host");
        }

        // 2. Reachability.
        if (failed is null)
        {
            if (local)
            {
                if (IsOnHost(request.CollectorMachine, host))
                {
                    Record("reachability", "passed", "The collector runs on the file server.");
                }
                else
                {
                    Record("reachability", "failed", $"This collector runs on {request.CollectorMachine}, not on {host}. Install the collector on the file server.", "host");
                }
            }
            else if (await environment.CanConnectAsync(host, 445, ct) && await environment.CanConnectAsync(host, 135, ct))
            {
                Record("reachability", "passed", $"{host} answered on 445 and 135.");
            }
            else
            {
                Record("reachability", "failed",
                    $"{host} did not answer. Allow file sharing (445), the RPC endpoint mapper (135) and the dynamic RPC range (49152–65535, the 'Remote Event Log Management' firewall rule group) from {request.CollectorMachine}.",
                    "host");
            }
        }

        // 3. Credentials.
        if (failed is null)
        {
            if (local)
            {
                server = await environment.ReadServerAsync(host, ct);
                Record("credentials", "passed", "No account is needed: the collector service reads the file server locally.");
            }
            else if (request.Account is not { Length: > 0 } account || request.Password is not { Length: > 0 } password)
            {
                Record("credentials", "failed", "Enter the account and its password.", "account");
            }
            else if (IsLocalAccount(account, host))
            {
                Record("credentials", "failed", DomainAccountNeeded, "account");
            }
            else if (await environment.ConnectIpcAsync(host, account, password, ct) == IpcLogon.Rejected)
            {
                Record("credentials", "failed", $"{host} rejected this account or password.", "password");
            }
            else
            {
                server = await environment.ReadServerAsync(host, ct);
                if (server is { InDomain: false })
                {
                    Record("credentials", "failed", DomainAccountNeeded, "account");
                }
                else
                {
                    Record("credentials", "passed", $"{host} accepted the account.");
                }
            }
        }

        // 4. Rights.
        if (failed is null)
        {
            if (local)
            {
                if (await environment.CanReadSecurityLogAsync(host, ct) && await environment.ListSharesAsync(host, ct) is { } listed)
                {
                    shares = new ShareTable(host, listed).Shares;
                    Record("rights", "passed", $"The collector can read the Security log and {shares.Count} share(s).");
                }
                else
                {
                    Record("rights", "failed", $"The collector service cannot read the Security log on {host}. Run the collector installer again with the command shown by Install agent.", "account");
                }
            }
            else if (!await environment.CanReadSecurityLogAsync(host, ct) || await environment.ListSharesAsync(host, ct) is not { } listed)
            {
                Record("rights", "failed", $"The account must be a member of the Administrators group on {host}.", "account");
            }
            else
            {
                shares = new ShareTable(host, listed).Shares;
                var closed = new List<string>();
                foreach (var share in shares)
                {
                    if (!await environment.CanOpenShareAsync(host, share, ct))
                    {
                        closed.Add(share.Name);
                    }
                }

                if (closed.Count > 0)
                {
                    Record("rights", "failed", $"The account cannot read these shares: {string.Join(", ", closed)}. Enable administrative shares or give it Read on each.", "account");
                }
                else
                {
                    Record("rights", "passed", $"The account can read the Security log and {shares.Count} share(s).");
                }
            }
        }

        // 5. Operating system: Windows Server 2016 (build 14393) or later.
        if (failed is null)
        {
            if (server is { IsServer: true, Build: >= 14393 })
            {
                Record("operating_system", "passed", $"{host} runs {server.OsVersion}.");
            }
            else
            {
                Record("operating_system", "failed", $"{host} runs {server?.OsVersion ?? "an unknown version of Windows"}. Windows Server 2016 or later is needed.", "host");
            }
        }

        // 6. Native auditing, which never blocks.
        if (failed is null)
        {
            var facts = await environment.ReadNativeAuditingAsync(host, request.Mode, shares, ct);
            (auditing, auditingDetail) = NativeAuditing.Decide(request.Mode, facts, shares.Count);
            if (auditing == "enabled")
            {
                Record("native_auditing", "passed", local ? "Native auditing is enabled." : "A file-access record from this server was seen in the last 24 hours.");
            }
            else if (local)
            {
                Record("native_auditing", "warning", $"Native auditing is not fully enabled on {host}: {NativeAuditing.Describe(auditingDetail)}. Follow the manual steps.");
            }
            else
            {
                Record("native_auditing", "warning", $"Lepide has not yet seen a file-access record from {host}. Follow the manual steps if native auditing is not enabled.");
            }
        }

        // 7. Failover cluster, a warning only.
        if (failed is null)
        {
            if (server?.ClusterService == true)
            {
                Record("failover_cluster", "warning", "This server is a failover-cluster node. Shares owned by the cluster name are not audited in this version.");
            }
            else
            {
                Record("failover_cluster", "passed", "This server is not a failover-cluster node.");
            }
        }

        var list = new JsonArray();
        foreach (var key in Keys)
        {
            list.Add(checks.TryGetValue(key, out var check) ? check : new JsonObject { ["key"] = key, ["status"] = "skipped", ["message"] = "Not run because an earlier check failed.", ["field"] = null });
        }

        return new JsonObject
        {
            ["passed"] = failed is null,
            ["checks"] = list,
            ["server"] = server is null ? null : new JsonObject { ["osVersion"] = server.OsVersion, ["domainOrWorkgroup"] = server.DomainOrWorkgroup },
            ["shares"] = new JsonArray(shares.Select(s => (JsonNode)new JsonObject { ["name"] = s.Name, ["localPath"] = s.LocalPath, ["remark"] = s.Remark }).ToArray()),
            ["nativeAuditing"] = auditing,
            ["nativeAuditingDetail"] = auditingDetail,
        };
    }

    /// <summary>The collector's machine name is the host's first label (D-M4-04).</summary>
    public static bool IsOnHost(string machine, string host) => machine.Equals(host.Split('.')[0], StringComparison.OrdinalIgnoreCase);

    /// <summary>A local account: <c>.\user</c>, <c>HOST\user</c>, or a name with no domain at all. A domain account is <c>user@domain</c> or <c>DOMAIN\user</c>.</summary>
    public static bool IsLocalAccount(string account, string host)
    {
        var slash = account.IndexOf('\\', StringComparison.Ordinal);
        if (slash > 0)
        {
            var domain = account[..slash];
            return domain == "." || domain.Equals(host.Split('.')[0], StringComparison.OrdinalIgnoreCase);
        }

        return !account.Contains('@', StringComparison.Ordinal);
    }
}

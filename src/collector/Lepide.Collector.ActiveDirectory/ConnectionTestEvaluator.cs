using System.Text.Json.Nodes;

namespace Lepide.Collector.ActiveDirectory;

/// <summary>The connection-test command's input (§9.3, §9.8.6). The password is read into memory for the test only and never put in a result.</summary>
public sealed record ConnectionTestRequest(string DomainName, string Account, string Password, string? Address, string CollectorMachine);

/// <summary>
/// core-collection.md §9.8.6. Runs the six checks in order and stops at the first failure among the first five (the rest are skipped); check 6
/// never blocks. The result is the object the server stores a source on: <c>passed</c>, <c>checks</c>, <c>domain</c>, <c>nativeAuditing</c> and the
/// stored form of the account.
/// </summary>
public static class ConnectionTestEvaluator
{
    private static readonly string[] Keys = ["name_resolution", "reachability", "credentials", "directory_rights", "event_log_rights", "native_auditing"];

    public static async Task<JsonObject> RunAsync(IDirectoryEnvironment directory, ConnectionTestRequest request, CancellationToken ct)
    {
        var checks = new Dictionary<string, JsonObject>();
        string? failed = null;
        string? controller = null;
        string? account = null;
        DomainInfo? domain = null;
        var auditing = "unknown";

        void Record(string key, string status, string message, string? field = null)
        {
            checks[key] = new JsonObject { ["key"] = key, ["status"] = status, ["message"] = message, ["field"] = field };
            if (status == "failed")
            {
                failed = key;
            }
        }

        // 1. Name resolution.
        IReadOnlyList<string> controllers;
        if (request.Address is { Length: > 0 } address)
        {
            controllers = await directory.ReadDnsNameAsync(address, ct) is null ? [] : [address];
        }
        else
        {
            controllers = await directory.FindControllersAsync(request.DomainName, ct);
        }

        if (controllers.Count == 0)
        {
            Record("name_resolution", "failed",
                $"The collector could not find domain controllers for {request.DomainName}. Check the name and the collector's DNS settings.", "domainName");
        }
        else
        {
            Record("name_resolution", "passed", $"Found {controllers.Count} domain controller(s).");
        }

        // 2. Reachability: LDAP on 636 or 389, and 88, 445 and 135, on one controller.
        if (failed is null)
        {
            foreach (var candidate in controllers)
            {
                if (await Reachable(directory, candidate, ct))
                {
                    controller = candidate;
                    break;
                }
            }

            if (controller is null)
            {
                Record("reachability", "failed",
                    "No domain controller answered. Allow LDAP (389 or 636), Kerberos (88), SMB (445, for SYSVOL), the RPC endpoint mapper (135) and the dynamic RPC range "
                    + $"(49152–65535, the 'Remote Event Log Management' firewall rule group) from {request.CollectorMachine}.", "domainName");
            }
            else
            {
                Record("reachability", "passed", $"{controller} answered.");
            }
        }

        // 3. Credentials: an LDAP bind.
        if (failed is null)
        {
            var subCode = await directory.BindAsync(controller!, request.Account, request.Password, ct);
            if (subCode is null)
            {
                Record("credentials", "passed", "The domain accepted this account.");
                string? sam = null;
                string? dns = null;
                if (AccountName.IsDownLevel(request.Account) && await directory.ReadAccountAsync(controller!, request.Account, ct) is { } read)
                {
                    (sam, dns) = read;
                }

                account = AccountName.StoredForm(request.Account, sam, dns);
                domain = await directory.ReadDomainAsync(controller!, ct);
            }
            else
            {
                var (message, field) = subCode switch
                {
                    775 => ("This account is locked out.", "account"),
                    532 or 773 => ("This account's password has expired.", "account"),
                    533 => ("This account is disabled.", "account"),
                    _ => ("The domain rejected this account or password.", "password"),
                };
                Record("credentials", "failed", message, field);
            }
        }

        // 4. Directory rights: a DirSync search limited to one object.
        if (failed is null)
        {
            if (await directory.CanDirSyncAsync(controller!, ct))
            {
                Record("directory_rights", "passed", "The account can read directory changes.");
            }
            else
            {
                Record("directory_rights", "failed", "The account needs the 'Replicating Directory Changes' right on the domain.", "account");
            }
        }

        // 5. Event-log rights on the preferred controller.
        if (failed is null)
        {
            switch (await directory.OpenSecurityLogAsync(controller!, ct))
            {
                case SecurityLogAccess.Readable:
                    Record("event_log_rights", "passed", $"The Security log on {controller} can be read.");
                    break;
                case SecurityLogAccess.AccessDenied:
                    Record("event_log_rights", "failed",
                        $"The account cannot read the Security log on {controller}. Add it to the domain's built-in Event Log Readers group (one membership covers every domain controller).",
                        "account");
                    break;
                default:
                    Record("event_log_rights", "failed",
                        $"The Security log on {controller} could not be reached. Allow the 'Remote Event Log Management' firewall rule group (RPC 135 and the dynamic range 49152–65535) on it.",
                        "account");
                    break;
            }
        }

        // 6. Native auditing is decided on evidence only (§9.8.7) and never blocks.
        if (failed is null)
        {
            if (await directory.HasRecentChangeRecordAsync(controller!, ct))
            {
                auditing = "enabled";
                Record("native_auditing", "passed", "A change record from this domain was seen in the last 24 hours.");
            }
            else
            {
                Record("native_auditing", "warning",
                    "Lepide has not yet seen a change record from this domain. If native auditing is not enabled, changes will be recorded without who made them. Follow the manual steps.");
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
            ["domain"] = domain is null ? null : new JsonObject
            {
                ["dnsName"] = domain.DnsName, ["netbiosName"] = domain.NetbiosName, ["domainSid"] = domain.DomainSid, ["forest"] = domain.Forest,
            },
            ["nativeAuditing"] = auditing,
            ["account"] = account,
        };
    }

    private static async Task<bool> Reachable(IDirectoryEnvironment directory, string controller, CancellationToken ct)
    {
        var ldap = await directory.CanConnectAsync(controller, 636, ct) || await directory.CanConnectAsync(controller, 389, ct);
        return ldap && await directory.CanConnectAsync(controller, 88, ct) && await directory.CanConnectAsync(controller, 445, ct)
            && await directory.CanConnectAsync(controller, 135, ct);
    }
}

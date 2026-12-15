# The test lab

The lab of the QA strategy (`docs/build/06-QA-STRATEGY.md`, Lab), small size: `dc01` and `fs01` on Windows Server 2022 evaluation
editions under Hyper-V, with the product and its central collector on the build machine. It closes M2 to M8 (decision D-M2-01).

**Safety.** The build machine is joined to a real company domain and is never a test target. The lab sits on its own Internal Hyper-V
switch, `LepideLab`, on 192.0.2.0/24 (TEST-NET-1) with no NAT and no external adapter: the lab machines reach nothing but each other and the
host's lab adapter. Every script that changes a machine calls `Assert-InsideLab` (`LabSafety.psm1`) and stops unless it runs on a lab host
name, in `lab.lepide.test` (or no domain, before promotion), with addresses only on 192.0.2.0/24.

**Not done by these scripts** (each needs a person, BUILD-COMMAND.md hard stops): enabling Hyper-V on the build machine (IT's permission),
obtaining the Windows Server evaluation ISO, and installing Windows on the two machines.

| Step | Where | Script |
|---|---|---|
| 1. Switch and machines | Build machine, elevated | `new-lab-vms.ps1 -IsoPath <iso> -VmRoot <folder>` |
| 2. Install Windows, name and address the machines | Hyper-V console | dc01 192.0.2.10, fs01 192.0.2.20, DNS 192.0.2.10 |
| 3. Forest, objects, auditing | dc01, twice (it restarts after the first) | `build-domain.ps1 -Scale small` |
| 4. Join fs01 to `lab.lepide.test` | fs01 | `Add-Computer -DomainName lab.lepide.test` |
| 5. Changes and expected results (M2 exit, GT-11) | dc01 | `run-changes.ps1` |
| 6. Shares, permission patterns and the Windows access-check manifest (M4, GT-03) | fs01 | `build-shares.ps1` |
| 7. Add fs01 in the product (Settings › Add data source › File server); on its Rules tab exclude the user group `GT02-Excluded` | Browser | — |
| 8. Wait for the first scan of fs01 (or Scan now on the File servers tab) | — | — |
| 9. File changes and expected results (M4, GT-02) | dc01 | `run-file-changes.ps1` |
| 10. M4 exit tests | Build machine | `build.ps1 lab-exit` with the settings below |

`build.ps1 lab-exit` runs the tests marked `Category=Lab` (tests/integration/LabExit); ci never runs them. They read:
`LEPIDE_LAB_URL` (the product), `LEPIDE_LAB_API_KEY` (a key whose role can view resources, identities and data sources and query the
graph), `LEPIDE_LAB_SHARES_MANIFEST` and `LEPIDE_LAB_CHANGES_MANIFEST` (the files from steps 6 and 9, copied to the build machine) and
`LEPIDE_LAB_TENANT_DB` (a read-only connection to the tenant database, for GT-02's stored events). Without them the tests fail and name
what is missing.

GT-03's expected answers come from Windows itself (`LabAccessCheck.psm1`: AuthzAccessCheck on the folder and on the share, the same
check Explorer's Effective Access tab makes), never from a rule of the product. GT-02's Word save is Word's own sequence of file
operations made by the script, because Word is not installed in the lab (it costs money).

Manifests are written to `lab/out/` (not committed). The lab administrator password is generated once, kept for the current Windows
user with DPAPI under `%LOCALAPPDATA%\LepideLab`, and never committed; every directory password is random and synthetic.

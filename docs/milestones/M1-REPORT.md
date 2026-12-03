# M1 report: Core foundation

**Status: closed on 3 December 2026.** Exit test passed. No open defect of severity 1 or 2.

## What was built

- **Database foundation.** Control plane (`lepide_control`) and one database per tenant, with migrations; `Lepide.Admin` `init`, `create-tenant` (cleans up after a failure at any step) and `list-tenants`; DPAPI master key, wrapped tenant keys, secret vault; tenant-keyed cache, limiter and breaker factory.
- **Platform audit log.** RFC 8785 canonical writer; keyed hash chain appended in the request's tenant session; verification in one REPEATABLE READ snapshot, anchoring to the control plane and the Windows event log, retention pruning with checkpoints; `GET /audit-log`, `GET /audit-log/{seq}`, `GET /audit-log/integrity`; the run-time audit-entry rule (a successful change that wrote no entry becomes a 500).
- **Sign-in.** Local accounts with password rules and breached-password list, TOTP second factor with recovery codes, pre-sign-in tickets, sessions (`__Host-` cookies, HttpOnly, Secure), CSRF and Origin rules, IP allow list, lock-out, the built-in administrator throttled per address and never locked, API keys; HTTPS-only listening with a self-signed certificate.
- **Access.** Built-in roles and custom roles with the permission catalogue; members (add local user with a one-time temporary password, change role and scope, reset password and second factor, unlock, disable, remove); API keys (create, rotate, revoke); no caller can grant a permission they don't hold; the built-in administrator cannot be changed from the console.
- **Settings.** Tenant settings with per-key write permission, versions and before/after audit; Application URL in three ordered steps with a start-up reconciler; installation settings in the primary tenant with their own start-up reconciler.
- **Jobs and outbox.** Idempotent enqueue, schedules (Cronos), `SKIP LOCKED` leases renewed each minute, retries, time limits, cancellation; outbox dispatcher with per-handler deliveries, back-off and dead-lettering; the Core jobs (audit verify, anchor, prune; sessions, jobs and secrets clean-up; licence check and meter).
- **Licensing.** Ed25519-signed licence files, status by date, entitlements, a development licence enabling everything, module gating for jobs, licence banners.
- **Web console.** API client generated from the OpenAPI document; sign-in pages (`/login`, password, enrol, verify, help); console shell with account menu (change password, recovery codes, theme, sign out) and licence banners; Home; Settings with General settings, Role management (Members, Roles, API keys), Logs and Application URL.
- **Testing hooks** (Testing environment only): advance the clock, run a job now, override entitlements, set the caller's address.

## Exit test

Build order M1: "GT-10 passes for every endpoint; a new user enrols a second factor and signs in; role differences are visible; the audit chain verifies."

| Check | Result | Evidence |
|---|---|---|
| GT-10 check 1: A's session cookie and A's API key on B's host | passed | `IsolationTests`: 401 on every non-anonymous `/api/v1` endpoint, read from the running server's route table |
| GT-10 check 2: nothing of B reaches A | passed | `IsolationTests`: as A's Platform admin, every endpoint, also with B's user, role, key and assignment IDs: no B marker in any body, header or log line; B's IDs answer exactly as an ID that exists nowhere; B's objects unchanged. Shown red by planting the marker in A |
| GT-10 check 3: state that outlives a request is keyed by tenant | passed | `SharedStateTests` (architecture), with a second test that every listed exception still exists. It found one real case (M1-D15) |
| A new user enrols a second factor and signs in | passed | `05-m1-exit.spec.ts`: an Auditor added in Role management replaces the temporary password, enrols, signs out and signs in with the code |
| Role differences are visible | passed | Same file: the Auditor sees Role management read-only (no add, select or row actions), the server refuses the change with `forbidden.permission`, the administrator has the actions |
| The audit chain verifies | passed | Same file: `core.audit_log.verify` succeeds, integrity is `ok`, Logs shows no warning and holds the new user's entry |

**Stack §7 rules shown red** (the M0 report deferred these to M1). Each break was a temporary endpoint in `Lepide.Core`, never committed, then removed:

| Rule | Break | Result |
|---|---|---|
| Every endpoint declares exactly one kind of access | `GET /rule-break/no-access` | `EndpointAccessRuleTests` and `AuthorisationMatrixTests` failed, naming the endpoint |
| Every successful change writes an audit entry | `POST /rule-break/no-audit` with a permission, no entry | TC-CORE-24 failed ("No recipe for POST /api/v1/rule-break/no-audit"); calling it answered `500 server.audit_entry_missing` from the run-time filter |
| The OpenAPI document matches the running server | either endpoint | `Committed_document_matches_running_server` failed |
| No tenant database without a `TenantContext` | (real code) | The new `TenantConnectionTests` failed on two Core classes (M1-D14) before their fix |
| Module boundaries; style lint | — | Shown red at M0 |

## Suites

Command: `./build.ps1 ci` (all stages), 3 December 2026, on the commit that closes M1.

| Suite | Passed | Failed | Skipped |
|---|---|---|---|
| Unit, server (xUnit) | 48 | 0 | 0 |
| Unit, web (Vitest) | 64 | 0 | 0 |
| Architecture | 30 | 0 | 0 |
| Integration (PostgreSQL 17) | 123 | 0 | 0 |
| Contract (OpenAPI) | 1 | 0 | 0 |
| End to end (Playwright, Chromium, with axe) | 32 | 0 | 0 |
| Deploy smoke (HTTPS only, health, web page, no API description) | passed | | |

One earlier full run failed at integration: an Npgsql connection timeout while a test fixture created its tenants, so 6 audit-chain tests never ran. The class passed alone, the stage passed 115/115 on the rerun, and PostgreSQL held 6 to 15 of 100 connections during a run, so it was taken as load on the machine. It is recorded in `docs/build-state.json` as an observation to watch.

## TC-LOGIN-18 design conformance

`validate_code` (design-system server) passes on the five sign-in step pages with no error or warning. `05b-login-conformance.spec.ts` captures `/login/help`, `/login/password`, the three enrol steps and `/login/verify` in light, dark and high contrast at 1440, 860 and 620 px (54 images in `artifacts/screenshots/login/`), each without horizontal overflow and passing axe. **Approving the screenshots beside `/login` is a person's decision and is open.**

## Independent review

A separate agent with no knowledge of how the code was written reviewed M1, read-only, for tenant isolation, authentication, authorisation, audit integrity, injection and correctness. Tenant isolation, authorisation, SQL, cookies and CSRF, and the web app: no findings. Its findings and what was done (`SignInHardeningTests` holds a test for each fixed one):

| # | Sev | Finding | Outcome |
|---|---|---|---|
| R1 | 1 | The built-in administrator's second factor could be guessed without limit: wrong codes were not counted per address, the ticket never ended, and a right password cleared the count | Fixed. The test failed first (a right code after 5 wrong ones gave 204). Wrong codes now count per address with wrong passwords; at the threshold the ticket ends and the address is refused; only a complete sign-in clears the count |
| R2 | 2 | Lock-out counts were read then written, so parallel failures counted about once per burst; the cache could give concurrent callers separate rate-limit windows | Fixed. Tests failed first (40 parallel wrong codes all checked; 30 parallel wrong passwords, no lock). Counting and locking are one statement; a verification holds the ticket and the second-factor row until it commits; the cache shares one factory call per key. The limiter race did not reproduce before the fix; that part rests on reading the code |
| R3 | 3 | The verification checkpoint recorded the live head, not the head the run walked | Fixed: the checkpoint is written in the same snapshot. The race did not reproduce in a test (40 verifications against 6 parallel writers); the test stays as a regression check |
| R4 | 3 | A recovery code, a code and a ticket could each be used twice by concurrent requests | Fixed. Tests failed first (one recovery code accepted on 5 tickets; one ticket made 6 sessions); each is now spent at most once |
| R5 | 4 | The host lookup cache grew without limit with made-up Host headers | Fixed. Test failed first (1,501 entries); now at most 1,000, known hosts always kept |
| R6 | 4 | The application-URL check could be fooled by DNS rebinding (needs `core.settings.manage`; answers only true or false) | **Open, fix by M2** with `IOutboundDestinationGuard` (TC-CORE-51) |
| R7 | 3 | The per-session and per-key limit of 600 requests a minute (API §1.5) is not built | **Open, fix by M2** |
| R8 | 4 | A job whose lease expires is taken again after its last attempt | **Open, fix by M2** |

No test was weakened, skipped or deleted. One review test was corrected after the fix: its second half reused a user whose refused recovery-code repeats had (correctly, §9.2) locked the account, so that half now uses a user of its own.

## Defects found and fixed during the build itself

| # | Sev | Defect |
|---|---|---|
| M1-D1 | 2 | The audit canonical writer threw on values built by the serializer (a 500 for any request-bound value in audit details) |
| M1-D2 | 3 | `GET /audit-log/integrity` could report an older verification when two shared a timestamp |
| M1-D3 | 2 | `Lepide.Admin` did not compile in Release since the database slice |
| M1-D4 | 2 | `build.ps1` judged a stage only by the last native exit code, so a script error inside a stage passed |
| M1-D5 | 3 | The M0 vendor-checksum fix called a misspelt script, so checksums were never verified (see the correction in the M0 report) |
| M1-D6 | 2 | The first HTTPS server loaded its certificate with an ephemeral key that Schannel cannot use |
| M1-D7 | 2 | Web: body-less POSTs had no JSON content type, so enrolment was refused (415) |
| M1-D8 | 3 | Web: signing out showed "Your session has ended" |
| M1-D9 | 3 | Web: the step pages' illustration did not draw |
| M1-D10 | 3 | General settings: two number fields had no accessible name (axe, critical) |
| M1-D11 | 3 | Time-zone list offered superseded names and could miss the saved zone |
| M1-D12 | 2 | The Members row menu was clipped by the table's scroll box |
| M1-D13 | 3 | End-to-end helper read the enrolment key before the page showed it |
| M1-D14 | 3 | Two Core classes opened tenant databases without a `TenantContext` |
| M1-D15 | 4 | A static mutable set for the breached-password list |

Each had a failing test first; the evidence is in `docs/build-state.json`.

## Defects open

| # | Sev | Fix by |
|---|---|---|
| R7 Per-session and per-key rate limit not built | 3 | M2 |
| R6 Application-URL check open to DNS rebinding | 4 | M2 |
| R8 Expired lease re-taken after the last attempt | 4 | M2 |
| DS-CR-1 Design system: an empty `role="tooltip"` element stays in the page (axe `aria-tooltip-name`); the check leaves out that one hidden element | 3 | Design system change request |
| DS-CR-2 Design system: `Menu` draws inside its parent and is clipped in a `DataTable`; the app uses its own `RowMenu` meanwhile | 3 | Design system change request |
| TC-LOGIN-18 screenshots await approval | — | Ram |

## Carried to later milestones

- Directory users and groups in Role management, `GET /directory-search`, TC-CORE-12 and 15(c) for groups: M2 (need `core.identities`).
- `IOutboundDestinationGuard` (TC-CORE-51), the licence-activation start-up reconciler (§9.11), licence notifications (notification service): M2.
- TC-CORE-31 (fairness across tenants and suspension, measured): with the performance suite.
- Approver cooling-off facts and `core.user.approver_changed.v1`: M8, with the action framework.
- A module endpoint refused with `forbidden.licence`: wired; first testable endpoint at M3.

## Decisions

56 decisions, D-M1-01 to D-M1-56, are in [`../decisions/M1-decisions.md`](../decisions/M1-decisions.md), to be brought back into the pack at review. The ones that change the pack's text:

- **D-M1-01: data access is Npgsql with hand-written SQL, not EF Core.** Stack §1 names EF Core for ordinary reads and writes. Reversal cost: medium. This needs confirming.
- **D-M1-54:** the stack §7 rule "no tenant database without a `TenantContext`" is now checked automatically (`TenantConnectionTests`). Installation-wide jobs reach each tenant through a scope with its own `TenantContext`.
- **D-M1-55:** an Auditor holds every view permission, so role differences at M1 show as read-only pages, not hidden ones.

## Next: M2, Collection and Active Directory

M2 needs the small lab: two Windows Server evaluation virtual machines (a domain controller and a file server), and SMTP capture. This machine has no Hyper-V. Without the lab, M2 is built and tested against fixtures but cannot close (BUILD-COMMAND, prerequisites).

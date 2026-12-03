# Decisions taken during M1

Where the build baseline was silent or did not fit, the builder decided. Each is to be brought back into the pack (`docs/build/`) at review. The text is as recorded when the decision was taken; `docs/build-state.json` holds the same list.

| ID | Decision |
|---|---|
| D-M1-01 | data access uses Npgsql with hand-written SQL, not EF Core (stack 1 says EF Core for ordinary reads and writes); reversal cost medium; to be confirmed in the M1 report |
| D-M1-02 | every assembly is marked Windows-only (stack 5) |
| D-M1-03 | core.address_throttle table holds the built-in administrator's per-address failure count (core.md 9.2 names no table) |
| D-M1-04 | roles.built_in_key identifies built-in roles; test installations use their own database prefix and role names (server.json holds the role names) |
| D-M1-05 | POST /auth/sign-in is exempt from the audit-entry rule on success (it creates only a five-minute ticket); the sign-in is audited at completion (core.user.signed_in) or failure (core.user.sign_in_failed). core.md 9.11 lists no such exemption |
| D-M1-06 | recovery-code hashes and the anti-forgery token use per-tenant keys derived (HMAC) from the tenant's vault key rather than separate vault rows |
| D-M1-07 | until A-CORE-12 (licence of the breached-password list) is settled, a short list of common passwords is shipped; the check is the same |
| D-M1-08 | an anonymous or pre-sign-in POST with no Origin header is accepted (only browsers send Origin, and a cross-site browser POST always carries one); a mismatched Origin is refused |
| D-M1-09 | a member has one version, kept on users.version and mirrored on its role assignment, so PATCH /users/{id} and PATCH /role-assignments/{id} both check the single version the Members list shows (core.md 4.2 gives the list item one version) |
| D-M1-10 | core.api_keys.role_id becomes nullable with on delete set null (migration 0004), so a custom role can be removed once no member and no active key holds it; DELETE /roles/{id} answers 409 conflict.role_in_use while an active key holds the role (core.md 4.2 names members only) |
| D-M1-11 | the access filter answers 403 forbidden.interactive_only before the permission check for an API key on an interactive-only endpoint (TC-CORE-14 expects that code for POST /users, whose permission no key can hold); an architecture-level integration test requires every endpoint whose permissions no key can hold to be marked interactive only |
| D-M1-12 | POST /users with signInMethod sso answers 422 'Single sign-on is not set up.' until single sign-on exists (M11) |
| D-M1-13 | a refused change (forbidden.role_exceeds_caller) is written to the audit log with outcome failure in its own transaction, the attempted change rolled back (TC-CORE-15); POST /role-assignments/remove writes an entry for every item, refused ones included |
| D-M1-14 | a repeat answered from its Idempotency-Key is exempt from the audit-entry rule at run time, because it changes nothing (core.md 9.11 lists no such exemption) |
| D-M1-15 | until IOutboundDestinationGuard (core.md 9.15) is built later in M1, POST /application-url/check refuses only link-local and cloud metadata addresses (the self-hosted profile's rule) |
| D-M1-16 | the Application URL reconciler logs and lets the server start when it cannot reach the control plane; it is a repair, not a gate |
| D-M1-17 | a setting write by a caller holding neither write permission of the key is 403 forbidden.permission; by an API key on a key whose write permission no key can hold, 403 forbidden.interactive_only |
| D-M1-18 | the job host loop can be turned off with Jobs:Run = false; the integration suite turns it off and drives the engine one pass at a time, and one test runs the loop as production does |
| D-M1-19 | a job's error stored in core.jobs.error carries a category (the exception type or time_limit) and a fixed message; details go to the diagnostic log only |
| D-M1-20 | outbox back-off after attempts 1 to 9 is 1, 5, 15, 30 minutes, 1, 2, 4, 6 and 10 hours (about 24 hours in all, API 2.1) |
| D-M1-21 | core.audit_log_checkpoints gets an insertion ordinal (migration 0005); 'the last verification' and 'the newest unanchored checkpoint' are read by it, not by created_at, which two runs can share |
| D-M1-22 | Ed25519 comes from BouncyCastle.Cryptography 2.6.2 (MIT, fully managed): .NET 10 has no standalone Ed25519. Reversal cost low (one class, Lepide.Infrastructure.Licensing.LicenceCodec) |
| D-M1-23 | the development licence's test signing key is committed at tests/fixtures/licences/development-signing.key; only builds with LEPIDE_DEVELOPMENT_LICENCE trust its public key (key ID dev-test-2026), and a release build trusts no key until the release key exists (A-04, M11) |
| D-M1-24 | a development licence refused by a release build answers validation.licence_signature ('This file is not a valid Lepide licence.'); core.md 9.5 names no separate code |
| D-M1-25 | a tenant mismatch (SaaS licence for another tenant) answers validation.licence_installation; core.md 9.5 names no separate code |
| D-M1-26 | IModule.Built marks a module as existing at the current milestone; none is built at M1, so IsLicensed is false for every product module whatever the licence says |
| D-M1-27 | the pipeline's build stage also compiles the Release configuration with warnings as errors, because it compiles different code |
| D-M1-28 | the API description (/openapi/v1.json) is served only in the Development and Testing environments; an installed server does not publish it (M0-R13). The web client is generated from the committed document |
| D-M1-29 | the server's TLS certificate is server-certificate.pfx in the keys folder, created self-signed on first start (RSA 2048, five years, the machine's names and localhost); its password is kept beside it protected with DPAPI. Replacing it is a file swap until Lepide.Admin offers it (M11) |
| D-M1-30 | the development server listens on LEPIDE_HTTPS_PORT (the Vite proxy expects 5001); there is no HTTP listener in any environment except the in-memory test host |
| D-M1-31 | the audit-log list answers 400 request.filter_required without both ends of the date range and 400 request.range_too_long beyond 366 days; core.md 4.5 names no codes |
| D-M1-32 | the sign-in illustration shows six slides (the mark, Auditor, Identify, Protect, Trust, Detect) with the design system's own text, as login.md 2.1 lists; the kit's seventh slide is Lepide AI, not AI Shield, and is left out because the specification lists only the mark and the five security modules (A-CORE-02 verified: the shapes exist) |
| D-M1-33 | openapi-typescript 7.13 needs TypeScript 5 while the web project uses TypeScript 7, so the generator runs through npx with exact versions (typescript 5.9.3, openapi-typescript 7.13.0) apart from the project; the contract stage checks the committed types against the OpenAPI document |
| D-M1-34 | endpoints declare their response types (.Produces<T>) so the generated client has typed answers; /session and the sign-in responses are named records with the same JSON as before |
| D-M1-35 | the end-to-end suite is its own npm package in tests/e2e (Playwright 1.65.2, @axe-core/playwright 4.14.1); its global set-up makes a throwaway installation with Lepide.Admin init (new --server-json option; the server reads LEPIDE_CONFIG) and starts the real server over HTTPS in the Testing configuration |
| D-M1-36 | the design specification's shell sample names the brand link 'Lepide home' and the account button 'Account', which fail WCAG 2.5.3 (label in name) under axe; the shell gives them no aria-label, so each is named by its visible text |
| D-M1-37 | the password step's help text shows the default minimum ('At least 12 characters.') because the configured minimum is not readable before sign-in; the server enforces the configured value and its message appears on the field |
| D-M1-38 | the account menu shows name, login, role chip, a theme Dropdown and Sign out at this slice; Change password and Recovery codes (core.md 9.9) arrive with web part 2 |
| D-M1-39 | the server's JSON number handling is strict: numbers written as strings are refused (the web defaults accepted them, and the OpenAPI document then typed every integer as number or string) |
| D-M1-40 | time-zone options map names browsers still list but IANA has replaced to the current ones (Asia/Calcutta to Asia/Kolkata and ten others), and always include the saved zone |
| D-M1-41 | General settings has no footer card of its own in the design system, so Save settings sits in the footer of a last, empty SetCard (the page's one primary) |
| D-M1-42 | the accessibility check waits for running animations to finish before measuring, so a dialog is checked as people see it once it has faded in (it failed colour contrast mid-fade) |
| D-M1-43 | the end-to-end spec files run in a fixed order (01-, 02-) and share the built-in administrator's second-factor secret through the run's own folder; each file signs in once and reuses the page |
| D-M1-44 | the Add local user dialog uses the icon 'user'; the spec's 'user_plus' is not in the design system's icon set |
| D-M1-45 | table row menus use the app's RowMenu (design-system FloatingPop with the same .pop__item entries, keyboard handling and disabled reasons) because the design system's Menu is clipped inside a DataTable's scroll box (DS-CR-2) |
| D-M1-46 | fmtDate takes a Date, so tenant dates go through toTenantDate (a local Date carrying the tenant's wall-clock fields); fmtDateTime keeps taking toTenantTime's text |
| D-M1-47 | header actions of Role management live on the page and the tab bodies get open/close props; the Remove members button is enabled by a count of removable selected rows that the Members tab reports |
| D-M1-48 | the licence banners have no 'Open licence management' action until that screen exists (M11); the read-only banner reuses the server's forbidden.licence_expired text; over-limit metrics are shown as the server words them |
| D-M1-49 | end-to-end cases that move the server clock run in the last spec file (06-clock), each from its own documentation address (X-Test-Remote-Address), because one-time codes worked out from real time stop matching once the clock moves |
| D-M1-50 | at M1 no module is built, so Home has no tiles; TC-HOME-09 walks the whole page (sidebar and content) in document order, and the tiles join the walk when the first module exists (re-checked at M3) |
| D-M1-51 | the installation-settings reconciler records a gap once: it skips a key whose newest update entry is already followed by an update_failed entry for that key |
| D-M1-52 | the breached-password list is a FrozenSet (immutable after start-up) rather than an allow-listed static HashSet, so GT-10 check 3 needs no exception for it |
| D-M1-53 | the GT-10 data walk leaves out A's own sign-in steps (/auth/*: a wrong code counts towards A's lock-out, sign-out ends the walk) and the Testing hooks; both are covered by the wrong-host checks |
| D-M1-54 | the stack §7 rule 'code cannot open a tenant database without a TenantContext' is checked by TenantConnectionTests: modules and the host may not depend on NpgsqlDataSource(Builder), NpgsqlConnectionStringBuilder or TenantDataSources, nor construct NpgsqlConnection or call ServerConfiguration's *ConnectionString methods (Mono.Cecil IL scan). Installation-wide jobs reach each tenant through a scope with TenantContext.Set and ITenantDatabase |
| D-M1-55 | an Auditor holds every *.view permission, so the M1 exit test shows the role difference as read-only pages (no add, select or row actions) plus the server's forbidden.permission, not as hidden pages |
| D-M1-56 | the clock spec moved to 06-clock so the M1 exit spec (05) runs before the server clock is advanced |

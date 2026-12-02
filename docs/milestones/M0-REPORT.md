# M0 report: Skeleton

**Status: closed on 1 December 2026.** Exit test passed. No open defect of severity 1 or 2.

## What was built

- Repository `C:\src\lepide-platform` with the layout of stack §2: server host and the seven module projects (Core, Auditor, Trust, Identify, Protect, Detect, Ai), Contracts, Infrastructure, the collector host and its four connector projects, `Lepide.Classification`, the three tools (Migrator, Admin, LicenceIssuer), the React web application, `db/`, `tests/` (unit, integration, architecture, contract, e2e, performance, lab), `lab/`, `installer/`, `vendor/`, `docs/`. `core.longpaths` is set.
- Central package versions in `Directory.Packages.props` on the 10.x lines (stack §6), lock files committed, restore in locked mode, warnings as errors, nullable on.
- Design-system packages `@lepide/ds-css` and `@lepide/ds-react` 0.1.0 in `vendor/` with `SHA256SUMS`, checked by the pipeline's restore stage.
- Empty server: modules registered through `IModule`; `GET /api/v1/health`; the OpenAPI document generated and committed (`src/server/openapi/v1.json`); unknown `/api` addresses answer `404 not_found.route` as problem JSON; the web build served from `wwwroot`. Every endpoint declares its access kind (metadata only at M0; enforced from M1).
- Empty web shell: React 18 with the design-system providers, TanStack Query, strict TypeScript 7.
- Pipeline `build.ps1` with stages restore, lint, build, unit, architecture, integration, contract, e2e, deploy and `ci`; `.gitlab-ci.yml` calling it (unverified: no GitLab Windows runner exists).
- Rules checked automatically now: style lint rule (stack §7); module boundaries (no module references another; shared projects reference no module; modules discovered from `IModule`); every endpoint declares exactly one access kind; the committed OpenAPI document matches the running server.
- Deploy to this development machine: `scripts/deploy-dev.ps1` publishes the server with the web build to `artifacts\dev\server`, starts it, checks health and the web page, stops it.

## Exit test

`tests/milestones/m0-exit.ps1`, run on 1 December 2026 on commit `c985e94` (output `artifacts/m0-exit.log`):

| Check | Result | Evidence |
|---|---|---|
| `build.ps1 ci` is green on the skeleton | passed | exit 0 |
| `build.ps1 ci` turns red at the lint stage when the style rule is broken (hex colour, pixel font size, stylesheet file) | passed | exit 1; findings no-hex-colour, no-px-font-size, no-stylesheet |
| lint is green again after the break is removed | passed | exit 0 |
| architecture stage turns red when Auditor references Trust, while build stays green | passed | build exit 0; architecture exit 1 |
| `build.ps1 ci` is green again after both breaks are removed | passed | exit 0 |
| the working tree is as it was before | passed | `git status` identical before and after |

The module-boundary break is run from the build stage, not through `ci`, because `ci` starts with a locked-mode restore that refuses the deliberately changed project references before the rule could be reached.

## Suites

Command: `./build.ps1 ci` (all stages), 1 December 2026.

| Suite | Passed | Failed | Skipped | Command |
|---|---|---|---|---|
| Unit, server (xUnit) | 2 | 0 | 0 | `build.ps1 unit` |
| Unit, web (Vitest), including the lint rule's own 16 cases | 19 | 0 | 0 | `build.ps1 unit` |
| Architecture (NetArchTest, reflection) | 20 | 0 | 0 | `build.ps1 architecture` |
| Integration | 4 | 0 | 0 | `build.ps1 integration` |
| Contract (OpenAPI) | 1 | 0 | 0 | `build.ps1 contract` |
| End to end | — | — | whole suite | Skipped: Playwright is added at M1 |
| Deploy smoke | passed | | | `build.ps1 deploy` |

## Independent review

A separate agent with no knowledge of how the code was written reviewed M0 for correctness and security and ran `build.ps1 ci`. It found no defect of severity 1 or 2. Its findings, and what was done:

| # | Sev | Finding | Outcome |
|---|---|---|---|
| R1 | 3 | Style lint rule could be evaded (font shorthand, JSX, multi-line values, `setProperty`, more stylesheet types, `.mjs`/`.svg`, foreign stylesheet imports, `public/`, `<style>` in `index.html`) | Fixed. A fixture per evasion was added first and failed (11 of 18); the rule was rewritten; all pass |
| R2 | 4 | Lint flagged `'Ticket #1234'` and `'#add'` as hex colours | Fixed, with a fixture |
| R3 | 3 | Module-boundary rule did not check shared projects; module list hard-coded | Fixed. Modules are discovered from `IModule`; shared projects are checked. The new check was shown red with a deliberate reference from Classification to Auditor, then green |
| R4 | 3 | Access declarations are metadata only, not enforced | **Open, fix by M1.** Enforcement arrives with sign-in, sessions and permissions; TC-CORE-02 tests it |
| R5 | 3 | Unknown `/api/*` addresses returned the web page with 200 | Fixed. Failing test first (`UnknownRouteTests`, 3 cases), then the fix |
| R6 | 3 | Vite dev proxy pointed at a port the server does not use | Fixed: `LEPIDE_API_URL` or `http://localhost:5000` |
| R7 | 3 | Server does not listen on HTTPS only (stack §3) | **Open, fix by M1** (decision D-M0-04) |
| R8 | 4 | Exit test proved stage-level red only, did not break the pixel-font rule, did not fail on a changed tree | Fixed (see the exit test above) |
| R9 | 4 | `$LASTEXITCODE` not reset per stage | Fixed |
| R10 | 4 | Deploy smoke could be answered by an old server on the port; publish restored again without locked mode | Fixed: busy port refused; publish uses `--no-restore` |
| R11 | 4 | Empty §2 folders missing from a clone | Fixed with placeholder files |
| R12 | 4 | Vendor checksums never verified | Fixed: `scripts/verify-vendor.ps1` in the restore stage |
| R13 | 4 | OpenAPI document served anonymously in every environment | **Open, fix by M1**, when the environment and access rules exist |

No test was weakened, skipped or deleted. The lint rule's earlier fixtures were replaced by a larger set that includes their cases.

## Defects found and fixed during the build itself

- The first exit-test runs reported a false failure (exit code -196608): the script's `$build` variable overwrote `$Build`, the script path, because PowerShell names are case-insensitive. Fixed by renaming; Windows PowerShell's handling of redirected stderr was also removed from the picture (decision D-M0-08).

## Defects open

| # | Sev | Fix by |
|---|---|---|
| R4 Access declarations not enforced | 3 | M1 |
| R7 HTTPS-only listening | 3 | M1 |
| R13 OpenAPI document anonymous | 4 | M1 |

## Assumptions

M0 depends on none of `08-ASSUMPTIONS-TO-VERIFY.md`. Stack §6's four findings were applied: `src/ds-css.d.ts`, the no-op `ResizeObserver` in the Vitest set-up, packages pinned to 10.x (no .NET 11 package), and tone names (no screen yet uses them).

## Decisions

Recorded in [`../decisions/M0-decisions.md`](../decisions/M0-decisions.md): D-M0-01 (`IModule` in Infrastructure), D-M0-02 (lint rule as a repository script), D-M0-03 (`deploy` and `openapi` entries in the pipeline), D-M0-04 (HTTP smoke at M0; HTTPS at M1), D-M0-05 (design-system checksums differ from 25 November: the website serves the latest build), D-M0-06 (OpenAPI document path), D-M0-07 (resolved web package versions; Npgsql 10.0.4), D-M0-08 (stages judged by exit code). To be brought back into the pack's `docs/build/` at review.

## Correction (2026-12-02, during M1)

R12 was reported above as fixed. It was not effective: the fix in `7dac619` wrote the script path in `build.ps1` with a vertical-tab
character in place of `\v` (`scripts<VT>erify-vendor.ps1`), so the restore stage called a command that does not exist. Because the
pipeline then judged a stage only by the last native exit code, the error was ignored and the stage reported `passed`; the vendor
checksums were never verified from M0 until this correction. Both defects were found in M1 and fixed together: the path is corrected, and a
stage now fails on any error thrown inside it (recorded as M1-D4 and M1-D5 in `docs/build-state.json`). The first run after the fix
verified both packages against `vendor/SHA256SUMS`: they match.

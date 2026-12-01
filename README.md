# Lepide Data Security Platform

The application repository. The reference pack (specifications, build baseline) lives separately; see
`docs/build/` in the pack. Layout and stack: pack `docs/build/02-STACK-AND-REPOSITORY.md`.

## Build

```powershell
./build.ps1 ci        # restore, lint, build, unit, architecture, integration, contract, e2e, deploy
./build.ps1 unit      # one stage
./build.ps1 openapi   # accept a reviewed OpenAPI change
```

Prerequisites: .NET SDK 10, Node.js 20+, PostgreSQL 17 (from M1).

## Where things are

- `src/server` – server modules; `src/collector` – collector service; `src/web` – React application
- `db/` – migrations; `tests/` – test suites; `vendor/` – design-system packages and `SHA256SUMS`
- `docs/build-state.json` – where the build is; `docs/milestones/` – milestone reports; `docs/decisions/` – decisions taken during the build

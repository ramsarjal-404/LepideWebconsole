# Decisions taken during M0

Where the build baseline was silent or did not fit, the builder decided. Each is to be brought back into the pack (`docs/build/`) at the end of the milestone.

| ID | Decision | Why | Cost to reverse |
|---|---|---|---|
| D-M0-01 | `IModule` lives in `Lepide.Infrastructure`, not `Lepide.Contracts` | It takes ASP.NET Core types (`IServiceCollection`, `IEndpointRouteBuilder`); Contracts stays free of framework references so the collector could share it later | Low: move one interface |
| D-M0-02 | The style lint rule is a repository script (`src/web/scripts/lint-styles.mjs`) run by `npm run lint`, not an ESLint plug-in | `typescript-eslint` support for TypeScript 7 is unproven; the rule is three patterns and a file-type check. It also rejects literal `rgb()`/`hsl()` colours, which stack §7 implies. Its own tests use fixtures in `scripts/fixtures/` | Low |
| D-M0-03 | `build.ps1` has two extra entries: `deploy` (publish the server with the web build, start it on a loopback port, check `/api/v1/health` and `/`, stop it), which is part of `ci`; and `openapi`, which rewrites the committed OpenAPI document after a reviewed change | Build order M0 says the skeleton "builds and deploys to a development machine"; the contract rule needs a way to accept a reviewed change | Low |
| D-M0-04 | The M0 deploy smoke test uses HTTP on 127.0.0.1. HTTPS-only listening with a self-signed certificate (stack §3) is built at M1 with sign-in, where cookies need it | Creating a certificate in the machine store is an install step outside M0's scope | Low |
| D-M0-05 | The design-system packages downloaded at M0 have different checksums from those recorded on 25 November 2026 (the website serves the latest build). The new checksums are in `vendor/SHA256SUMS`; both are version 0.1.0 | Stack §6: "M0 records whatever it downloads" | — |
| D-M0-06 | The OpenAPI document is committed at `src/server/openapi/v1.json` | Stack §7 needs a committed document; the path was not given | Low |
| D-M0-07 | Web packages resolved at M0: React 18.3.1, TypeScript 7.0.2, Vite 8.4.0, Vitest 5.1.2, React Router 7.18.7, TanStack Query 5.108.4, React Hook Form 7.92.0, Zod 4.6.7. Npgsql is pinned at 10.0.4 because the EF Core provider 10.0.4 requires it | Lock files record the exact versions | — |
| D-M0-08 | `build.ps1` and the exit test judge every stage by its exit code and run with `$ErrorActionPreference = 'Continue'`; the exit test runs each stage in its own process with output files | Windows PowerShell 5.1 turns redirected native stderr into terminating errors, which produced false exit codes during the first exit-test runs | Low |

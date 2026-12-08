# Decisions

Short ADR log. One entry per decision: date, decision, reason.

- **2026-12-08 (Task 0.1) — Workspace scope `@auditdeck/*` and `APP_NAME` constant:** Internal workspace packages use `@auditdeck/{core,db,api-client,report,web}`, while user-facing product naming comes exclusively from `APP_NAME` in `@auditdeck/core` (to be wired to `env.ts` in Task 0.2) per the SPEC header note.
- **2026-12-08 (Task 0.1) — Pin TypeScript to `~6.0.3` (`<6.1.0`):** `typescript@7.0.x` is tagged `latest` on npm, but `typescript-eslint@8.75.0` declares peer support for `typescript >=4.8.4 <6.1.0`. Pinning `~6.0.3` uses the latest compatible stable compiler without peer-dependency conflicts.
- **2026-12-08 (Task 0.1) — Compile packages with `tsc` (`NodeNext`) and isolate `packages/core` globals:** Shared packages build directly with `tsc` (`NodeNext`) to emit standard Node-compatible ESM without extra bundler dependencies, and `packages/core/tsconfig.json` sets `"lib": ["ES2022"]` and `"types": []` alongside ESLint `no-restricted-imports` to prevent Node, DOM, React, or ORM coupling in `packages/core/src`.
- **2026-12-08 (Task 0.1) — Keep `pnpm` v12 supply-chain `minimumReleaseAgeExclude` in `pnpm-workspace.yaml`:** `pnpm@12.26.0` enforces release-age supply-chain verification by default and records explicit exclusions in `pnpm-workspace.yaml` for recently published stable versions (`next@16.5.1`, `typescript-eslint@8.75.0`).

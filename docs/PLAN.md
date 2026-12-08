# AuditDeck — Implementation Plan (for Gemini)

> Read `01-SPEC.md` first. FR-/NFR- IDs refer to it. Seed content is `03-checklist-library.yaml`.
> Workflow: one task = one branch = one pull request. Claude reviews each PR (see `04-HANDOFF.md`).

## Ground rules for the coder

1. **Small PRs.** Each task below is one PR, ideally < 400 changed lines excluding generated files and lockfiles.
2. **Tests in the same PR** as the code they cover. A task is done only when its "Verify" commands pass.
3. **No business logic outside `packages/core`** except data access (`packages/db`) and HTTP glue (`apps/web/src/server`).
4. **Every DB query is org-scoped.** Repository functions take `orgId` first. Never export an unscoped `findMany`.
5. **Every route handler** follows: authenticate → authorize → validate (Zod) → service → DTO. Use the shared `handler()` wrapper from task 2.3.
6. **No secrets in code.** Config through `env.ts` validated with Zod; `.env.example` lists every variable.
7. **Don't invent requirements.** If the spec is unclear, pick the simplest option, write it under "Decisions" in the PR description, and continue.
8. **Strict TypeScript**, no `any` without a comment explaining why. ESLint + Prettier clean.
9. Keep `docs/DECISIONS.md` (short ADR log) and `docs/PROGRESS.md` (task checklist) updated in each PR.

## Definition of done (every task)

- `pnpm lint && pnpm typecheck && pnpm test` pass locally and in CI.
- New endpoints have integration tests for: happy path, unauthenticated (401), wrong role (403), other org (404), invalid input (422).
- New UI has at least one Playwright step in the relevant E2E spec, or a note why not.
- PR description: what, why, FR IDs covered, decisions, how to verify, screenshots for UI.

---

## Milestone 0 — Foundation

### 0.1 Monorepo scaffold
- Create the layout from SPEC §7.1 with pnpm workspaces and Turborepo. Packages: `core`, `db`, `api-client`, `report`; app: `web`.
- Shared `tsconfig.base.json` (strict, `noUncheckedIndexedAccess`), ESLint (typescript-eslint, import order, no-restricted-imports to enforce §7.2 layering), Prettier.
- Root scripts: `dev`, `build`, `lint`, `typecheck`, `test`, `test:e2e`, `db:migrate`, `db:seed`.
- **Verify:** `pnpm install && pnpm lint && pnpm typecheck && pnpm build` succeed on a clean clone.

### 0.2 Local infrastructure
- `docker-compose.yml`: Postgres 16+, MinIO (bucket `evidence` created by an init container), Mailpit.
- `.env.example`, `apps/web/src/env.ts` (Zod-validated env; app fails fast on missing vars).
- README "Getting started" in ≤ 6 commands.
- **Verify:** `docker compose up -d` then `pnpm dev` shows a placeholder home page at http://localhost:3000.

### 0.3 CI pipeline
- GitHub Actions: install (cached), lint, typecheck, unit tests, integration tests (Postgres service container), build, Playwright E2E (on PRs to main), `gitleaks` secret scan, `pnpm audit --prod` (warn only at first).
- Pin actions by commit SHA; `permissions: contents: read`.
- **Verify:** CI green on the PR.

## Milestone 1 — Domain core (`packages/core`, pure TS, no I/O)

### 1.1 Types and schemas
- Enums: `TargetType`, `Role`, `AuditStatus`, `ItemResult`, `RiskLevel`, `FindingStatus`, `ActionStatus`.
- Zod schemas: `TemplateContentSchema` (SPEC §8.1; ignore top-level keys starting with `x-`), `TargetInput`, `ScopeInput`, `AuthorizationInput`, `FindingInput`, `ActionInput`, `OrgSettings` (with defaults).
- Export inferred types.
- **Verify:** unit tests parse `03-checklist-library.yaml` (copied to `content/checklist-library.yaml`) successfully: 10 areas, 57 items, unique keys; and reject: duplicate item key, unknown severity, empty `appliesTo`.

### 1.2 Risk engine (FR-41, FR-42, FR-44)
- `riskScore(likelihood, impact)`, `riskLevel(score)`, `severityToLikelihoodImpact(severity)`, `buildRiskMatrix(findings)` → 5×5 counts, `dueDateFor(level, from, settings)`.
- **Verify:** table-driven tests over all 25 cells; boundary tests (4→LOW, 5→MEDIUM, 9→MEDIUM, 10→HIGH, 16→HIGH, 20→CRITICAL); inputs outside 1–5 throw.

### 1.3 Checklist generator (FR-22, FR-30, FR-35)
- `generateAuditItems(templateContent, targetType)` → ordered items with snapshot of guidance; excludes items whose `appliesTo` lacks the target type; keeps areas with zero items out of progress math but still lists them in the report as "No applicable items".
- `progress(items)` per area and overall.
- **Verify:** WEBSITE target gets no `MOBILE_*`-only items (e.g. no SC-07, EH-06); MOBILE_IOS gets no SM-04; counts per area asserted in a snapshot test.

### 1.4 Status machines and publish gate (FR-31, FR-43, FR-11)
- `canTransition(from, to, role)` and `publishBlockers(audit, findings)` → list of reasons: missing authorization, unverified High/Critical findings, items still `NOT_STARTED` (warning, not blocker), findings without remediation (warning).
- Finding status transitions (e.g. `VERIFIED` only from `FIXED`).
- **Verify:** tests for each allowed and forbidden transition and each blocker.

### 1.5 Permissions (SPEC §2)
- `can(role, action, ctx)` with a single permission table; actions like `audit.create`, `audit.publish`, `item.update`, `finding.verify`, `template.edit`, `member.manage`, `report.view`, `action.updateStatus`.
- Context covers "assigned to audit" and "shared with viewer".
- **Verify:** exhaustive test matrix (role × action) matching SPEC §2.

### 1.6 Next-steps and follow-up logic (FR-51, FR-52)
- `draftActionsFromFindings(findings, settings, now)` (group findings with identical remediation text), `proposeFollowUps(audit, findings, settings, now)`.
- **Verify:** unit tests: one Critical + two Medium → 3 actions with 7/90/90-day due dates; re-test date = latest Critical/High due + 7 days; periodic = publish date + `reauditMonths`.

### 1.7 Report model builder (FR-61)
- `buildReportModel(audit, items, findings, actions, followUps, org)` → a plain JSON `ReportModel` (this is what gets snapshotted). Includes title rule (Website vs App), per-area item lines with icons (✅ ❌ ⚠️ ➖ ⬜), top 5 findings by risk, risk matrix, actions table, appendix data.
- **Verify:** snapshot test from a fixture audit.

## Milestone 2 — Data and auth

### 2.1 Prisma schema and migrations
- Implement SPEC §8 with enums, relations, indexes, `onDelete` rules (cascade audit → items/findings/comments; restrict template version deletion if used).
- **Verify:** `pnpm db:migrate` on a fresh DB; `prisma validate`.

### 2.2 Seed and repositories
- Idempotent seed: system template + version 1 from `content/checklist-library.yaml` (upsert by `key` + `version`); in dev only, a demo org with owner `owner@example.test` and a demo website target.
- Repositories per aggregate (`targets`, `templates`, `audits`, `items`, `findings`, `actions`, `evidence`, `reports`, `members`, `activity`), all `orgId`-first.
- **Verify:** integration tests with Testcontainers: seeding twice creates one template version; a repository call with org B's id never returns org A's rows.

### 2.3 Auth and API wrapper (FR-1…FR-5)
- Better Auth with email/password, `twoFactor` (TOTP + backup codes), `organization` plugin mapped to our `Membership.role`; session cookie for web, bearer for future mobile.
- `handler({ auth, permission, input }, fn)` wrapper: resolves session + active org + membership, checks `can()`, parses input with Zod, maps known errors to the SPEC §10 error format, adds no-store cache headers.
- Rate limit login and reset endpoints (DB- or memory-backed token bucket behind an interface).
- MFA enforcement: Owner/Lead without MFA are redirected to MFA setup and API returns 403 `MFA_REQUIRED`.
- Pages: sign up, sign in, MFA setup/challenge, forgot/reset password.
- **Verify:** integration tests for 401/403/404/422 via a sample `/api/v1/me` route; E2E: sign up → enable MFA → sign out → sign in with TOTP (use `otplib` in test to compute codes).

### 2.4 Security middleware (NFR-1)
- Headers on all responses: CSP with per-request nonce, HSTS (prod), X-Content-Type-Options, Referrer-Policy `strict-origin-when-cross-origin`, Permissions-Policy, `frame-ancestors 'none'`. No X-XSS-Protection (or `0`).
- CSRF: rely on SameSite=Lax + origin check for mutating requests from cookies.
- Append-only `ActivityLog` writer used by auth events.
- **Verify:** test asserting headers on `/`, `/api/v1/me`; mutating request with foreign `Origin` → 403.

### 2.5 Org, members, invites (FR-3)
- Org settings page and API (SLA days, re-audit months, retention, MFA policy), members list, invite by email (Mailpit in dev), change role, remove member (cannot remove last Owner).
- **Verify:** integration + E2E: owner invites auditor, auditor accepts and sees an empty dashboard.

## Milestone 3 — Targets and templates

### 3.1 Targets (FR-10)
- API + list/detail/create/edit UI. Identifier fields change with target type (URLs/domains for web, bundle IDs/store links for mobile).
- **Verify:** standard endpoint tests; E2E creates a WEBSITE target.

### 3.2 Template library (FR-20, FR-21, FR-23)
- Library page listing system + org templates and versions; item viewer.
- Clone system template to org; editor for areas/items (form-based, reorder via up/down buttons — no drag-and-drop needed in v1); save = new version; versions used by an audit are `locked`.
- YAML import (with Zod errors shown with path) and export.
- **Verify:** export → import round-trip equals original; editing a locked version is rejected (409).

## Milestone 4 — The audit workspace

### 4.1 New audit wizard (FR-30, FR-11)
- Steps: target → template version → scope + authorization (upload doc via evidence flow from 4.4, or allow later but publish is blocked) → summary showing item counts per area → create.
- **Verify:** E2E creates an audit; DB has items matching the generator count.

### 4.2 Workspace layout and item results (FR-32, FR-33, FR-37)
- Three-pane layout from SPEC §9.5; area progress; filters; keyboard shortcuts (P pass, F fail, R partial, N n/a, J/K next/prev item).
- `PATCH /audits/:id/items/:itemId` with optimistic UI and debounced notes autosave; Saved/Saving/Offline indicator; retry queue on network failure.
- Responsive: on narrow screens panes become stacked views (this is the mobile web fallback).
- **Verify:** E2E marks 3 items, reloads, results persist; Axe accessibility check has no serious violations on this page.

### 4.3 Custom items, comments, activity (FR-35, FR-36)
- **Verify:** custom item appears only in that audit; comment visible to assignees; activity feed lists result changes.

### 4.4 Evidence (FR-33, NFR-1, SPEC §7.3)
- Presign → direct upload to MinIO/S3 → confirm (size, magic-byte type check against allowlist: png, jpeg, webp, pdf, txt, json, har) → listed on item/finding. Download via authorized route issuing a 60 s presigned GET with `Content-Disposition: attachment`. `internalOnly` toggle.
- **Verify:** uploading an `.png` that is really HTML is rejected; viewer cannot download internal evidence (404).

### 4.5 Assignment and audit status flow (FR-31)
- Assign auditors; transition endpoint using `canTransition` and `publishBlockers`; UI shows blockers list.
- **Verify:** auditor cannot publish (403); publish blocked with an unverified High finding.

## Milestone 5 — Findings and risk

### 5.1 Findings CRUD (FR-34, FR-40)
- "Create finding" from a failed item pre-fills via `severityToLikelihoodImpact`; finding editor with likelihood/impact selects, live risk badge (icon + text + color), CVSS vector field (optional, validated by regex; score computed only if a well-tested library is used — otherwise store as entered), evidence, references. Codes `F-001…` per audit.
- **Verify:** creating from item AC-03 links the item and pre-fills CRITICAL 5×5.

### 5.2 Manual verification (FR-43)
- "Mark as manually verified" (Lead/Owner or the auditor with note) records `verifiedById`.
- **Verify:** covered by publish-gate E2E.

### 5.3 Risk matrix view (FR-42)
- 5×5 grid (likelihood on Y, impact on X), counts per cell, legend; click → filtered findings list. Accessible table fallback.
- **Verify:** fixture with known findings renders correct counts (component test).

## Milestone 6 — Next steps, reports, dashboard

### 6.1 Actions (FR-50, FR-51)
- Inline-editable table; "Generate next steps" uses `draftActionsFromFindings`; owner can be member or external.
- **Verify:** generation from fixture findings creates expected actions; editing persists.

### 6.2 Report preview and publish (FR-60, FR-61)
- `packages/report`: `toMarkdown(model)` and `toHtml(model)` (server-rendered, print CSS, no external assets).
- Preview page; publish = `publishBlockers` empty → build model → save `ReportSnapshot` (version n+1) → enqueue PDF job.
- PDF job renders the snapshot HTML route with Playwright Chromium to PDF and stores it in object storage.
- Downloads: `.md`, `.pdf`.
- **Verify:** golden-file test for Markdown output from the fixture; E2E publishes and downloads both formats; the Markdown begins with `🔒 **Website Security Audit Checklist for`.

### 6.3 Follow-ups (FR-52)
- On publish, create proposed `ScheduledAudit` rows (re-test + periodic); Lead can edit dates; "Start follow-up audit" pre-fills the wizard with the same target and the failed items highlighted.
- **Verify:** unit-covered in 1.6; integration test for rows on publish.

### 6.4 Viewer portal and share links (FR-62)
- Viewer sees shared published reports and can update status of actions assigned to them. Share links: random 32-byte token (store SHA-256 hash), expiry ≤ 30 days, revoke.
- **Verify:** revoked/expired link → 404; viewer cannot see draft audit (404).

### 6.5 Dashboard (FR-70)
- **Verify:** counts match seeded fixture.

## Milestone 7 — Hardening and release (MVP)

### 7.1 Self-audit
- Run the app's own checklist against a staging deploy (headers, cookies, IDOR across orgs, upload, rate limits). Fix findings. Add a `tests/security/` integration suite for cross-org access on **every** `/api/v1` route (generated from the route list).
- **Verify:** suite green; securityheaders.com grade A on staging.

### 7.2 Deployment
- Two documented paths: (a) Vercel + Neon/Supabase Postgres + Cloudflare R2, PDF rendering in a separate small Node worker (Chromium does not fit well in serverless); (b) single VPS with Docker Compose (web, worker, Postgres, MinIO, Caddy for TLS).
- Backups for Postgres and the evidence bucket documented (the app must pass area 9 too).
- **Verify:** fresh deploy from README succeeds; SPEC §11 acceptance criteria all pass.

### 7.3 MVP acceptance
- Walk through SPEC §11 items 1–8; record a short checklist in `docs/PROGRESS.md`.

## Milestone 8 — Phase 2 (after MVP)

- 8.1 Passive checks worker (FR-80) with SSRF guard per SPEC §7.3; results as `NEEDS_REVIEW` + evidence JSON.
- 8.2 Scanner import (FR-81): ZAP JSON, nuclei JSONL, Trivy JSON → draft findings with de-duplication.
- 8.3 AI assist (FR-82) behind an org setting, provider interface, "AI draft" label, no evidence sent.
- 8.4 OpenAPI generation published at `/api/v1/openapi.json`; `packages/api-client` generated from it.

## Milestone 9 — Mobile app (Phase 3)

- 9.1 `apps/mobile` with Expo Router, auth via bearer tokens, reuse `core` and `api-client`.
- 9.2 Audit list → workspace (single column) → item detail with camera evidence capture.
- 9.3 Offline queue (SQLite) for item results and evidence uploads; sync with conflict rule from FR-37.
- 9.4 Secure storage of tokens (Keychain/Keystore via `expo-secure-store`); the app must pass areas SC-07 and EH-06 of its own checklist.

---

## Suggested order and rough size

| Milestone | Tasks | Size (PRs) |
|---|---|---|
| M0 Foundation | 0.1–0.3 | 3 |
| M1 Core | 1.1–1.7 | 7 |
| M2 Data & auth | 2.1–2.5 | 5 |
| M3 Targets & templates | 3.1–3.2 | 2–3 |
| M4 Workspace | 4.1–4.5 | 5 |
| M5 Findings | 5.1–5.3 | 3 |
| M6 Steps, reports | 6.1–6.5 | 5 |
| M7 Hardening | 7.1–7.3 | 3 |
| **MVP total** | | **~34 PRs** |

M1 can be built in parallel with M2 since `core` has no dependencies.

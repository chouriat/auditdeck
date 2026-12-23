# AuditDeck — Implementation Plan (for Gemini)

> Read `docs/SPEC.md` first. FR-/NFR- IDs refer to it. Seed content is in `content/`: `audit-profiles.yaml`, `frameworks.yaml`, `templates/*.yaml`.
> **v1.1 (2026-12-08):** audit parties and objectives added (SPEC §3A, §4.10). Tasks 1.1–1.9, 2.1–2.2, 3.1, 4.1, 6.2, 6.5 changed and milestone 5B added. Tasks 0.1–0.3 are unaffected.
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

Build order: 1.1 → 1.2 → 1.3 → 1.8 → 1.4 → 1.5 → 1.6 → 1.9 → 1.7 (1.4 and 1.7 use the profile engine from 1.8).

### 1.1 Types and schemas
- Enums: `TargetType` (incl. `INFRASTRUCTURE`, `ORGANIZATION`), `Role` (incl. `AUDITEE_RESPONDER`), `AuditStatus`, `ItemResult`, `RiskLevel`, `FindingStatus`, `ActionStatus`, `AuditParty`, `AuditObjective`, `FindingClassification`, `AuditOpinion`, `ControlStatus`, `EvidenceRequestStatus`, `CapDecision`, `RiskTreatment`, `RiskStatus`, `SeCampaignType`, `EventTrigger`, `ModuleKey`, `GateKey`, `ReportSectionKey`.
- Zod schemas: `TemplateContentSchema` (SPEC §8.1; ignore top-level keys starting with `x-`), `AuditProfilesConfigSchema` (SPEC §8.2), `FrameworkCatalogSchema`, `TargetInput`, `AuditeeInput`, `ScopeInput`, `AuthorizationInput`, `FindingInput`, `ActionInput`, `OrgSettings` (with defaults).
- A `loadContent(files)` function that validates the whole content set together (cross-file checks): item keys unique across all templates, every `controls` ref exists in the catalog, every `triggers` value is a known trigger, every `suggestedTemplates` key exists. It takes parsed objects (no file I/O in `core`); a small loader in `packages/db` reads the YAML files.
- Export inferred types.
- **Verify:** unit tests load the real `content/` set: 6 templates, 120 items, 5 frameworks, 3 parties, 5 objectives, all cross-checks pass. Rejection tests: duplicate item key across two templates, unknown severity, empty `appliesTo`, unknown control ref, unknown module key in profiles.

### 1.2 Risk engine (FR-41, FR-42, FR-44)
- `riskScore(likelihood, impact)`, `riskLevel(score)`, `severityToLikelihoodImpact(severity)`, `buildRiskMatrix(findings)` → 5×5 counts, `dueDateFor(level, from, settings)`.
- **Verify:** table-driven tests over all 25 cells; boundary tests (4→LOW, 5→MEDIUM, 9→MEDIUM, 10→HIGH, 16→HIGH, 20→CRITICAL); inputs outside 1–5 throw.

### 1.3 Checklist generator (FR-22, FR-30, FR-35, FR-93)
- `generateAuditItems(templates[], targetTypes[], trigger?)` → ordered items (template order, then area, then item) with `templateKey` and a snapshot of guidance; keeps an item if any target type is in its `appliesTo`; items with `triggers` are kept only if `trigger` is listed; areas with zero items stay out of progress math but are listed in the report as "No applicable items".
- `progress(items)` per template, per area and overall.
- **Verify:** WEBSITE target gets no `MOBILE_*`-only items (e.g. no SC-07, EH-06); MOBILE_IOS gets no SM-04; WEBSITE + MOBILE_IOS gets both; `event-driven-review` with `SECURITY_INCIDENT` yields only EVI items; with `NEW_CRITICAL_VENDOR` yields EVC-01 and EVC-04; snapshot test of counts per area.

### 1.4 Status machines and publish gate (FR-31, FR-43, FR-11)
- `canTransition(from, to, role, profile, audit)` and `publishBlockers(audit, profile, data)` → list of reasons. Always: missing authorization, unverified High/Critical findings (FR-43); warnings: items still `NOT_STARTED`, findings without remediation. Plus every `GateKey` in the resolved profile (e.g. `opinion_recorded`, `all_findings_classified`, `rules_of_engagement_signed`, `risks_above_appetite_have_treatment`, `root_cause_recorded_for_incidents`). Leaving `DRAFT` also requires the profile's required fields (e.g. independence declaration, rules of engagement).
- Implement each gate as a small pure function in a `gates` map keyed by `GateKey`, so the YAML can only refer to gates that exist.
- Finding status transitions (e.g. `VERIFIED` only from `FIXED`).
- **Verify:** tests for each allowed and forbidden transition and each blocker.

### 1.5 Permissions (SPEC §2)
- `can(role, action, ctx)` with a single permission table; actions like `audit.create`, `audit.publish`, `item.update`, `finding.verify`, `template.edit`, `member.manage`, `report.view`, `action.updateStatus`.
- Context covers "assigned to audit", "shared with viewer" and "responder on audit". `AUDITEE_RESPONDER` can only: read findings with `sharedWithAuditee`, answer evidence requests addressed to them, upload evidence for those, create corrective action plans.
- **Verify:** exhaustive test matrix (role × action) matching SPEC §2.

### 1.6 Next-steps and follow-up logic (FR-51, FR-52)
- `draftActionsFromFindings(findings, settings, now)` (group findings with identical remediation text), `proposeFollowUps(audit, findings, settings, now)`.
- **Verify:** unit tests: one Critical + two Medium → 3 actions with 7/90/90-day due dates; re-test date = latest Critical/High due + 7 days; periodic = publish date + `reauditMonths`.

### 1.7 Report model builder (FR-61, FR-102)
- `buildReportModel(audit, profile, items, findings, actions, followUps, moduleData, org)` → a plain JSON `ReportModel` (this is what gets snapshotted). Includes the title from the primary objective's pattern (Website vs App for technical audits), cover block (party, objectives, auditee, period, assessor), profile sections in the order fixed by FR-102, per-template per-area item lines with icons (✅ ❌ ⚠️ ➖ ⬜), top 5 findings by risk, risk matrix, actions table, appendix data.
- **Verify:** snapshot tests from fixture audits: internal vulnerability audit (original format), external ISO 27001 compliance audit, second-party vendor audit, pentest with SE campaign, risk assessment, incident-driven review.

### 1.8 Audit profile engine (FR-90, FR-91, FR-95, FR-96)
- `resolveProfile(config, party, objectives, context?)` → `{ requiredFields, optionalFields, modules, suggestedTemplates, findingScheme, reportTitle, reportSections, publishGates, recommendations }`. Union of modules, sections and gates, de-duplicated; report title from the primary objective; finding scheme `CONFORMITY` wins over `RISK_LEVEL`.
- `validateAuditDetails(profile, partyDetails, objectiveDetails)` → field errors for missing/invalid required fields.
- `recommend(config, party, objectives, trigger?)` → suggestion list (non-blocking).
- **Verify:** test every party × every non-empty objective set (3 × 31 = 93 combinations) resolves without error; EXTERNAL always has `CONFORMITY` and `opinion_recorded`; PENETRATION_SOCIAL_ENGINEERING always has `rules_of_engagement_signed`; objective order changes only the title.

### 1.9 Module calculations (FR-97, FR-99, FR-100, FR-101)
- Compliance: `deriveControlStatus(mappedItems)` (rules in FR-97) and `coverage(controls)` per framework.
- Social engineering: `campaignRates(metrics)` → open, click, submit, report rates and validation (e.g. clicked ≤ delivered ≤ sent).
- Risk register: `riskEntryLevels(entry)` (inherent and residual via 1.2), `aboveAppetite(entry, appetite)`, `buildRiskMatrices(entries)` → inherent and residual 5×5.
- Event-driven: `deadlineStatus(deadline, now)` → `ON_TRACK | DUE_SOON (≤ 3 days) | OVERDUE`.
- **Verify:** table-driven tests for each function, including the control-status precedence (FAIL beats PARTIAL beats NOT_STARTED) and invalid campaign metrics.

## Milestone 2 — Data and auth

### 2.1 Prisma schema and migrations
- Implement SPEC §8 (including auditees, audit party/objectives, audit targets and templates, the compliance, second-party, pentest/SE, risk and event-driven models) with enums, relations, indexes, `onDelete` rules (cascade audit → items/findings/comments; restrict template version deletion if used).
- **Verify:** `pnpm db:migrate` on a fresh DB; `prisma validate`.

### 2.2 Seed and repositories
- Idempotent seed via the 1.1 `loadContent` validation: all system templates from `content/templates/*.yaml` (upsert by `key` + `version`), framework catalog from `content/frameworks.yaml`. Audit profiles are read from `content/audit-profiles.yaml` at startup (validated, cached), not stored in the DB. In dev only, a demo org (with its `isSelf` auditee) and owner `owner@example.test`, a demo supplier auditee, and a demo website target.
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

### 3.1 Auditees and targets (FR-10, FR-92)
- API + list/detail/create/edit UI for auditees and their targets. The org's `isSelf` auditee is created with the org and cannot be deleted. Identifier fields change with target type (URLs/domains for web, bundle IDs/store links for mobile, IP ranges/cloud accounts for infrastructure, none for organization).
- **Verify:** standard endpoint tests; E2E creates a supplier auditee with a WEBSITE target.

### 3.2 Template library (FR-20, FR-21, FR-23)
- Library page listing system + org templates and versions; item viewer.
- Clone system template to org; editor for areas/items (form-based, reorder via up/down buttons — no drag-and-drop needed in v1); save = new version; versions used by an audit are `locked`.
- YAML import (with Zod errors shown with path) and export.
- **Verify:** export → import round-trip equals original; editing a locked version is rejected (409).

## Milestone 4 — The audit workspace

### 4.1 New audit wizard (FR-30, FR-11, FR-90 to FR-93)
- Steps: audit type (3 party cards, 5 objective cards with their question, multi-select, first selected = primary, recommendations shown) → auditee and targets (internal = own org, preselected) → details form generated from the profile's field definitions → templates (preselected from `suggestedTemplates`, editable) → scope + authorization (upload doc via evidence flow from 4.4, or allow later but publish is blocked) → summary with item counts per template and area → create.
- Event-driven: trigger is asked in the details step and filters items.
- **Verify:** E2E creates (a) an internal vulnerability audit of a website and (b) an external ISO 27001 compliance audit; DB items match the generator; missing required details block "Create" with field errors.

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

## Milestone 5B — Audit-type modules

Each task adds one module tab to the workspace, shown only when the resolved profile includes that module.

### 5.4 External audit: classification and opinion (FR-95)
- Classification select on findings when the scheme is `CONFORMITY`; opinion form (value + statement) for Lead/Owner; independence declaration step enforced at `DRAFT → IN_PROGRESS`.
- **Verify:** publish blocked until all findings classified and opinion recorded; integration tests for the gates.

### 5.5 Compliance: control mapping and coverage (FR-97)
- Framework catalog API (+ YAML import); "Controls" tab per in-scope framework with derived status (recomputed when an item result changes), override with justification, coverage %.
- **Verify:** failing GOV-01 sets ISO27001-2022/A.5.1 and SOC2/CC5.3 to Not met; override without justification → 422.

### 5.6 Evidence requests and auditee responders (FR-94, FR-97)
- Evidence request list; invite responder (email, scoped to one audit); responder portal to upload evidence and answer requests.
- **Verify:** responder sees only their audit's requests and shared findings; 404 on another audit; internal evidence never visible.

### 5.7 Second-party corrective action plans (FR-94)
- "Share with auditee" toggle on findings; CAP form for responders; accept/reject by the lead; accepted CAP → Next Steps action owned by the auditee with the CAP date.
- **Verify:** E2E: lead shares a finding, responder submits a CAP, lead accepts, action appears.

### 5.8 Rules of engagement and attack narrative (FR-99)
- RoE form with signed document (evidence) and gate at `DRAFT → IN_PROGRESS`; attack narrative as an ordered list of steps linked to findings and evidence; CVSS vector required for High/Critical findings in this profile.
- **Verify:** start blocked without RoE; reorder steps persists; High finding without CVSS → 422.

### 5.9 Social engineering campaigns (FR-99)
- Campaign form: type, approval (required before metrics), dates, population, metrics; rates from `campaignRates`; aggregate-only storage and display.
- **Verify:** metrics entry blocked until approval; invalid metrics (clicked > delivered) → 422; report shows rates and no names.

### 5.10 Risk register (FR-100)
- Asset register per auditee; risks table with inherent/residual scoring, treatment, owner, acceptance; above-appetite flag; inherent and residual matrices; "Create actions from mitigations".
- **Verify:** ACCEPT by an Auditor role → 403; risk above appetite without treatment blocks publish; matrices show correct counts.

### 5.11 Event-driven: trigger and timeline (FR-101)
- Trigger panel with deadline status; timeline entries with evidence; root cause and lessons learned fields; dashboard shortcut "Start event-driven audit".
- **Verify:** incident audit cannot publish without root cause; overdue deadline shows a warning badge.

## Milestone 6 — Next steps, reports, dashboard

### 6.1 Actions (FR-50, FR-51)
- Inline-editable table; "Generate next steps" uses `draftActionsFromFindings`; owner can be member or external.
- **Verify:** generation from fixture findings creates expected actions; editing persists.

### 6.2 Report preview and publish (FR-60, FR-61)
- `packages/report`: `toMarkdown(model)` and `toHtml(model)` (server-rendered, print CSS, no external assets).
- Preview page; publish = `publishBlockers` empty → build model → save `ReportSnapshot` (version n+1) → enqueue PDF job.
- PDF job renders the snapshot HTML route with Playwright Chromium to PDF and stores it in object storage.
- Downloads: `.md`, `.pdf`.
- Renderers implement every `ReportSectionKey` (opinion, trigger summary, timeline, control conformity, coverage, risk register, matrices, attack narrative, SE results, corrective action plan, evidence request status).
- **Verify:** golden-file tests for Markdown output from the six 1.7 fixtures; E2E publishes and downloads both formats; the vulnerability audit's Markdown begins with `🔒 **Website Security Audit Checklist for`; the external compliance report contains the opinion and control table.

### 6.3 Follow-ups (FR-52)
- On publish, create proposed `ScheduledAudit` rows (re-test + periodic); Lead can edit dates; "Start follow-up audit" pre-fills the wizard with the same target and the failed items highlighted.
- **Verify:** unit-covered in 1.6; integration test for rows on publish.

### 6.4 Viewer portal and share links (FR-62)
- Viewer sees shared published reports and can update status of actions assigned to them. Share links: random 32-byte token (store SHA-256 hash), expiry ≤ 30 days, revoke.
- **Verify:** revoked/expired link → 404; viewer cannot see draft audit (404).

### 6.5 Dashboard (FR-70, FR-103)
- Filters and counts by party and objective; overdue event-driven deadlines; open CAPs awaiting decision.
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

## Milestone 10 — Penetration test module

Full requirements, rules and "Verify" steps are in `docs/PENTEST-SPEC.md`. Build in order, one PR at a time.

- 10.1 OWASP WSTG 4.2 template (FR-110).
- 10.2 Signed scope and rules of engagement (FR-111).
- 10.3 CVSS 4.0 scoring and finding proof (FR-112).
- 10.4 Re-test flow (FR-113).
- 10.5 Pen test report (FR-114).

## Milestone 11 — Built-in scanning

Full requirements, safety rules and "Verify" steps are in `docs/SCANNING-SPEC.md`. Build in order, one PR at a time.

- 11.1 Signed permission to scan (FR-120).
- 11.2 Scan jobs (FR-121).
- 11.3 Scan server and nuclei (FR-122).
- 11.4 Results and scan screen (FR-123).
- 11.5 Website scan with ZAP (FR-124).
- 11.6 Port scan (FR-125).
- 11.7 Website scan behind a login (FR-126).

---

## Suggested order and rough size

| Milestone | Tasks | Size (PRs) |
|---|---|---|
| M0 Foundation | 0.1–0.3 | 3 |
| M1 Core | 1.1–1.9 | 9 |
| M2 Data & auth | 2.1–2.5 | 5 |
| M3 Targets & templates | 3.1–3.2 | 2–3 |
| M4 Workspace | 4.1–4.5 | 5 |
| M5 Findings | 5.1–5.3 | 3 |
| M5B Audit-type modules | 5.4–5.11 | 8 |
| M6 Steps, reports | 6.1–6.5 | 5 |
| M7 Hardening | 7.1–7.3 | 3 |
| **MVP total** | | **~44 PRs** |

M1 can be built in parallel with M2 since `core` has no dependencies. Milestone 5B tasks are independent of each other and can be done in any order after 5.1.

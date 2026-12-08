# AuditDeck — Product Specification (v1.0)

> Working name: **AuditDeck**. Rename freely; nothing in the code should hard-code it except `APP_NAME` in config.
> Audience: the coding model (Gemini) that builds it, and Claude, who reviews it.
> Companion files: `02-PLAN.md` (build plan), `03-checklist-library.yaml` (seed content), `04-HANDOFF.md` (prompts and review process).

---

## 1. Purpose

A web app (and later a mobile app) that security auditors use **while performing an audit** of any website, web API or mobile app. It turns the 10-area audit framework into a guided, reusable workflow:

1. Define the target and the authorized scope.
2. Generate a checklist tailored to the target type from a versioned template library.
3. Work through each item: mark Pass / Fail / N/A, write notes, attach evidence.
4. Turn failures into **findings** scored on a likelihood × impact risk matrix.
5. Produce the deliverable: the **Audit Report** in the required format (🔒 title, ✅ checklist per area, Audit Summary with risk matrix, Next Steps with owners, timelines, resources and follow-up schedule).

"Generative" here means **generic and template-driven**: one engine produces a checklist for any target. The template library, not the code, holds the audit content. An optional AI assist (drafting summaries and remediation text) is a later phase and is never required.

### 1.1 Non-goals (v1)

- It is **not a vulnerability scanner**. It does not run active attacks (SQLi, XSS, brute force) against targets. Auditors use their own tools (OWASP ZAP, Burp Suite, nuclei, sqlmap, etc.) and record results here.
- No billing, no public marketplace of templates, no real-time collaborative editing.
- Passive checks (TLS, headers, cookies, DNS) are **Phase 2** and only run against targets with recorded authorization (see §7.4).

---

## 2. Users and roles

Multi-user, multi-tenant from day one (an **Organization** = an audit firm or an internal security team). Single-auditor use is just an organization with one member.

| Role | Can do |
|---|---|
| **Owner** | Everything, incl. billing-free org settings, member management, delete org. |
| **Lead Auditor** | Create/close audits, assign auditors, approve findings, publish reports, edit org templates. |
| **Auditor** | Work on audits assigned to them: update items, add findings and evidence. |
| **Viewer (Client)** | Read-only access to published reports and the Next Steps tracker of audits shared with them. Can update status of remediation actions assigned to them. |

Rules: every query is scoped by `organizationId` (tenant isolation). An Auditor cannot see audits they are not assigned to. A Viewer never sees draft findings or evidence marked internal.

---

## 3. Core concepts (glossary)

| Term | Meaning |
|---|---|
| **Target** | The thing audited: a website, web API, or mobile app (iOS/Android). Has a type, identifiers (URLs, domains, bundle IDs), environment (prod/staging) and owner contact. |
| **Engagement scope** | What is in and out of scope, testing windows, and the authorization record (who authorized, when, signed document). Required before an audit can start. |
| **Template** | A versioned checklist: 10 areas → items. System templates ship with the app (from `03-checklist-library.yaml`); orgs can clone and edit their own. |
| **Checklist item** | One verifiable control: title, why it matters, how to test, pass criteria, suggested tools, references (OWASP ASVS / WSTG / MASVS), default severity if failed, applicable target types. |
| **Audit** | One run of a template against a target. Snapshots the template version so later template edits never change a past audit. |
| **Audit item** | The audit's copy of a checklist item with a result: `NOT_STARTED`, `PASS`, `FAIL`, `PARTIAL`, `NA`, `NEEDS_REVIEW`. |
| **Finding** | A vulnerability or weakness. Linked to one or more audit items. Has likelihood (1–5), impact (1–5), computed risk level, optional CVSS 4.0 vector, remediation, status. |
| **Action** | A Next Steps entry: what to do, owner, due date, resources needed, linked findings, status. |
| **Report** | A rendered, immutable snapshot of an audit at publication (HTML + PDF + Markdown). |

---

## 4. Functional requirements

IDs are referenced by the plan and by review comments.

### 4.1 Organizations, users, auth
- **FR-1** Email + password sign-up and login; passwords hashed with Argon2id (or the auth library's default if it is bcrypt/scrypt with a strong cost).
- **FR-2** TOTP multi-factor auth; **mandatory** for Owner and Lead Auditor, optional for others. Recovery codes (10, single use, shown once).
- **FR-3** Invite members by email with a role; invites expire after 7 days.
- **FR-4** Password reset by emailed single-use token, valid 30 minutes; response is identical whether the email exists or not.
- **FR-5** Login rate limiting (e.g. 5 failures / 15 min per account + per IP) and generic error messages.

### 4.2 Targets and scope
- **FR-10** CRUD targets with type `WEBSITE | WEB_API | MOBILE_IOS | MOBILE_ANDROID | OTHER`, identifiers, environment, tech-stack notes, owner contact.
- **FR-11** Engagement scope per audit: in-scope list, out-of-scope list, testing window (start/end), authorization (authorizer name, role, date, uploaded document). An audit cannot move past `DRAFT` without an authorization record.

### 4.3 Templates
- **FR-20** Seed the system template "Web & App Security Audit v1" from `03-checklist-library.yaml` on first run (idempotent).
- **FR-21** Orgs can clone a system template and edit areas/items; saving creates a new **TemplateVersion** (immutable once used by an audit).
- **FR-22** Each item declares `appliesTo` target types; audit generation filters by the target's type.
- **FR-23** Import/export templates as YAML using the same schema as the seed file (validated with Zod; reject with line-level errors).

### 4.4 Audits (the auditor's working screen)
- **FR-30** Create audit: pick target → pick template version → confirm scope → generate audit items (filtered by target type).
- **FR-31** Audit status flow: `DRAFT → IN_PROGRESS → IN_REVIEW → PUBLISHED → CLOSED` (plus `ARCHIVED`). Only Lead Auditor/Owner can move to `PUBLISHED`.
- **FR-32** Area-by-area checklist UI with progress per area and overall (% items with a result other than `NOT_STARTED`).
- **FR-33** For each item: result, notes (Markdown), evidence attachments (images, PDFs, text, HAR; max 25 MB each), "tested by" and timestamp set automatically.
- **FR-34** Marking an item `FAIL` or `PARTIAL` prompts "Create finding" pre-filled from the item (title, area, default severity → suggested likelihood/impact, remediation hint).
- **FR-35** Auditors can add **custom items** to an audit (not to the template) for target-specific checks.
- **FR-36** Item-level comments and an audit activity feed (who changed what, when).
- **FR-37** Offline-tolerant autosave on the web (debounced, with a visible "Saved / Saving / Offline" indicator); conflict = last write wins per field, with the activity feed showing both.

### 4.5 Findings and risk
- **FR-40** Finding fields: title, description, affected asset/URL, area, linked items, likelihood 1–5, impact 1–5, optional CVSS 4.0 vector + score, evidence, steps to reproduce, remediation, references, status (`OPEN | IN_REMEDIATION | FIXED | VERIFIED | ACCEPTED_RISK | FALSE_POSITIVE`), verified-by.
- **FR-41** Risk score = likelihood × impact (1–25). Risk level: **1–4 Low, 5–9 Medium, 10–16 High, 20–25 Critical** (15 and 16 are High; 20 and 25 are Critical). Implemented once in `packages/core` and unit-tested for all 25 cells.
- **FR-42** Risk matrix view: 5×5 grid, each cell shows the count of open findings; clicking a cell filters the findings list.
- **FR-43** High and Critical findings must have `manuallyVerified = true` before the audit can be published (the framework's "manually verify high-risk findings").
- **FR-44** Default remediation SLA by level (org-configurable): Critical 7 days, High 30, Medium 90, Low 180.

### 4.6 Next steps (actions)
- **FR-50** Actions: title, description, linked findings, owner (member or external name/email), due date (default from the SLA of the highest linked finding), resources required (people, tools, budget text), status (`TODO | IN_PROGRESS | DONE | BLOCKED`).
- **FR-51** "Generate next steps" creates one draft action per open finding (grouped when several findings share a remediation), which the Lead Auditor edits.
- **FR-52** Follow-up audit scheduling: on publish, propose a follow-up (re-test) date = latest Critical/High due date + 7 days, plus a periodic full re-audit (default every 12 months; quarterly for orgs that set it). Store as `ScheduledAudit` and show on the dashboard.

### 4.7 Reports
- **FR-60** Report preview and publish. Publishing freezes a `ReportSnapshot` (JSON) and renders HTML, PDF and Markdown from it.
- **FR-61** The report follows the required format exactly:
  - Title: `🔒 Website Security Audit Checklist for {target}` (use "App" instead of "Website" for mobile targets).
  - One section per area (1–10) listing items as checkboxes: `✅` pass, `❌` fail, `⚠️` partial, `➖` N/A, `⬜` not tested — each with a one-line note.
  - **Audit Summary**: most critical vulnerabilities (top findings by risk score), key recommendations, and the **risk assessment matrix** (5×5 with counts) plus a findings table sorted by risk.
  - **Next Steps**: actions table with timeline (due date), responsible party, required resources, status, and the follow-up audit schedule.
  - Appendix: scope and authorization, methodology, tools used, evidence index.
- **FR-62** Viewer (client) share: give a Viewer access to a published report; optional expiring share link (signed token, max 30 days, revocable).

### 4.8 Dashboard
- **FR-70** Org dashboard: audits by status, open findings by risk level, overdue actions, upcoming follow-up audits.

### 4.9 Phase 2 (designed now, built later)
- **FR-80** Passive checks for WEBSITE/WEB_API targets, run from the server only when the target host is in scope and authorization is recorded: TLS version/cert validity and expiry, HTTP→HTTPS redirect, security headers (HSTS, CSP, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, frame-ancestors / X-Frame-Options), cookie flags (Secure, HttpOnly, SameSite), `security.txt`, exposed common files (`/.git/HEAD`, `/.env`) via a single GET each. Results pre-fill the matching items as `NEEDS_REVIEW` with evidence — never as `PASS` automatically. SSRF protection is mandatory (§7.3).
- **FR-81** Import scanner output (OWASP ZAP JSON/XML, nuclei JSONL, Trivy JSON for dependencies) into draft findings.
- **FR-82** AI assist (optional, org opt-in): draft the Audit Summary and remediation text from findings. Output is always editable and marked "AI draft" until a human edits or approves it. No evidence files sent to the model.
- **FR-83** Mobile app (Expo/React Native) for field work: run checklists, capture photo/screen evidence, offline queue that syncs.

---

## 5. Non-functional requirements

- **NFR-1 Security of the app itself.** The app stores sensitive vulnerability data, so it must pass its own checklist. Specifically: CSP with nonces, HSTS, `SameSite=Lax` + `HttpOnly` + `Secure` session cookies, CSRF protection on mutations, server-side authorization on every endpoint, Zod validation on every input, parameterized DB access only (ORM), evidence files served only through authorized download routes with `Content-Disposition: attachment` and the stored content type, uploads type-checked by magic bytes, no secrets in the repo, audit log of security-relevant events.
- **NFR-2 Tenant isolation.** Every repository function takes `orgId` and filters by it; integration tests prove cross-org access returns 404.
- **NFR-3 Mobile-ready architecture.** All business rules live in `packages/core` (pure TypeScript, no framework imports). All data access goes through a versioned REST API (`/api/v1`) documented with OpenAPI, so the mobile app uses the same API. No business logic in React components or server actions only.
- **NFR-4 Accessibility.** WCAG 2.2 AA: keyboard navigation through the checklist, visible focus, labels on all inputs, color is never the only signal for result or risk (always icon + text).
- **NFR-5 Performance.** Audit screen with 150 items interactive in < 2 s on a mid-range laptop; item save round trip < 300 ms p95 on the server.
- **NFR-6 Internationalization-ready.** UI strings through an i18n layer (English first; French easy to add). Dates stored UTC, shown in the user's time zone.
- **NFR-7 Data retention.** Org setting for evidence retention (default: keep). Deleting an audit soft-deletes for 30 days, then hard-deletes evidence from storage.
- **NFR-8 Testing.** Unit tests for `packages/core` (≥ 90% lines), integration tests for API routes (auth + tenant isolation), Playwright E2E for the main flow (create target → audit → fail item → finding → publish report).

---

## 6. Recommended stack (defaults chosen; change only with a reason)

| Layer | Choice | Why |
|---|---|---|
| Language | TypeScript (strict) everywhere | One language for web, API, mobile. |
| Repo | pnpm workspaces + Turborepo monorepo | Share `core` and `api-client` with the future Expo app. |
| Web | Next.js (App Router), React, Tailwind CSS, shadcn/ui | Mature, server components, easy hosting. |
| API | Next.js route handlers under `/api/v1/*`, Zod schemas, OpenAPI generated from Zod (`zod-to-openapi`) | Same API for web and mobile. |
| DB | PostgreSQL + Prisma | Relational data, migrations, type safety. |
| Auth | Better Auth (email/password, `twoFactor`, `organization` plugins) | Supports MFA, orgs and bearer tokens for mobile. |
| Files | S3-compatible storage (AWS S3 / Cloudflare R2 / MinIO locally), presigned uploads | Evidence can be large; keeps DB small. |
| PDF | Playwright/Chromium printing the report HTML route | Report HTML and PDF stay identical. |
| Email | Resend or SMTP via Nodemailer (adapter interface) | Invites, password reset. |
| Jobs | Simple DB-backed job table + cron route (Phase 1); BullMQ later if needed | PDF rendering, reminders. |
| Tests | Vitest, Playwright, Testcontainers (Postgres) | |
| Hosting | Vercel (web) + Neon or Supabase Postgres + R2; or one Docker Compose on a VPS | Both documented; Docker Compose is the reference dev setup. |
| Mobile (later) | Expo (React Native) + `packages/core` + `packages/api-client` | Code sharing. |

Use the latest stable version of each at scaffold time and commit the lockfile.

---

## 7. Architecture

### 7.1 Monorepo layout

```
auditdeck/
  apps/
    web/                 # Next.js app: UI + /api/v1 route handlers
    mobile/              # (Phase 3) Expo app
  packages/
    core/                # pure TS: types, Zod schemas, risk engine, checklist generator,
                         # status machines, SLA/due-date logic, report model builder
    db/                  # Prisma schema, migrations, seed, repositories (org-scoped)
    api-client/          # typed fetch client generated from OpenAPI (used by web + mobile)
    report/              # report renderers: snapshot -> Markdown, snapshot -> HTML
    ui/                  # (optional) shared web components
  content/
    checklist-library.yaml   # = 03-checklist-library.yaml
  docker-compose.yml     # postgres, minio, mailpit
  .github/workflows/ci.yml
```

### 7.2 Layering rules
- `core` imports nothing from `db`, `web`, React or Node-only APIs.
- `db` repositories take `orgId` as the first argument; there is no unscoped query function exported.
- Route handlers: `authenticate → authorize(role, resource) → validate(Zod) → call service → map to DTO`. Services live in `apps/web/src/server/services`, call repositories and `core`.
- UI calls the API through `api-client` (client components) or services directly (server components) — never Prisma from a component.

### 7.3 Security design notes
- Session cookies for web; bearer tokens (short-lived access + refresh) for mobile, both from Better Auth.
- Authorization helper `can(user, action, resource)` with a single permission table derived from §2; unit-tested.
- Evidence: upload via presigned PUT to a private bucket, then `POST /evidence/confirm` which verifies size and magic bytes; downloads via a route that checks access and issues a 60-second presigned GET.
- Phase 2 passive checks: resolve DNS first, refuse private/loopback/link-local/metadata IP ranges (IPv4 and IPv6), no redirects to non-public IPs, timeout 10 s, max response 1 MB, run only against hosts in the audit's in-scope list.
- Audit log table (append-only): login, MFA change, role change, report publish, share link create/revoke, evidence download.

### 7.4 Ethics and authorization
The app is for authorized audits. The UI shows a scope/authorization step before testing starts, and the report appendix prints the authorization record. Phase 2 network checks are blocked without it.

---

## 8. Data model (Prisma-style outline)

```prisma
model Organization { id String @id @default(cuid()); name String; slug String @unique
  settings Json  // { slaDays: {CRITICAL:7,HIGH:30,MEDIUM:90,LOW:180}, reauditMonths: 12, evidenceRetentionDays: null }
  createdAt DateTime @default(now()) }

model User { id String @id; email String @unique; name String; mfaEnabled Boolean @default(false); createdAt DateTime @default(now()) }

model Membership { id String @id; orgId String; userId String; role Role  // OWNER|LEAD_AUDITOR|AUDITOR|VIEWER
  @@unique([orgId, userId]) }

model Target { id String @id; orgId String; name String; type TargetType
  identifiers Json   // { urls: [], domains: [], bundleIds: [], apiBaseUrls: [] }
  environment String; techStack Json?; ownerContact Json?; createdAt DateTime @default(now()) }

model Template { id String @id; orgId String?  /* null = system */; key String; name String; description String? }
model TemplateVersion { id String @id; templateId String; version Int; content Json /* validated TemplateContent */; locked Boolean @default(false); createdAt DateTime @default(now())
  @@unique([templateId, version]) }

model Audit { id String @id; orgId String; targetId String; templateVersionId String
  title String; status AuditStatus; leadId String
  scope Json          // { inScope: [], outOfScope: [], windowStart, windowEnd }
  authorization Json? // { name, role, date, documentEvidenceId }
  methodology String?; toolsUsed String[]
  startedAt DateTime?; publishedAt DateTime?; closedAt DateTime?; deletedAt DateTime? }

model AuditAssignee { auditId String; userId String; @@id([auditId, userId]) }

model AuditItem { id String @id; auditId String; areaKey String; itemKey String  // e.g. "AC-03"
  title String; guidance Json /* snapshot of item from template */; isCustom Boolean @default(false)
  result ItemResult @default(NOT_STARTED); notes String?; testedById String?; testedAt DateTime?; sortOrder Int
  @@unique([auditId, itemKey]) }

model Finding { id String @id; orgId String; auditId String; code String /* F-001 */
  title String; description String; affectedAsset String?; areaKey String
  likelihood Int; impact Int; riskScore Int; riskLevel RiskLevel
  cvssVector String?; cvssScore Float?
  stepsToReproduce String?; remediation String?; references String[]
  status FindingStatus; manuallyVerified Boolean @default(false); verifiedById String?
  internalOnly Boolean @default(false); createdAt DateTime @default(now()) }

model FindingItem { findingId String; auditItemId String; @@id([findingId, auditItemId]) }

model Evidence { id String @id; orgId String; auditId String; auditItemId String?; findingId String?
  storageKey String; fileName String; contentType String; size Int; sha256 String
  internalOnly Boolean @default(false); uploadedById String; createdAt DateTime @default(now()) }

model Action { id String @id; orgId String; auditId String; title String; description String?
  ownerUserId String?; ownerExternal Json?  // { name, email }
  dueDate DateTime; resources String?; status ActionStatus; createdAt DateTime @default(now()) }
model ActionFinding { actionId String; findingId String; @@id([actionId, findingId]) }

model ScheduledAudit { id String @id; orgId String; targetId String; sourceAuditId String?; kind String /* RETEST|PERIODIC */; dueDate DateTime; createdAuditId String? }

model ReportSnapshot { id String @id; orgId String; auditId String; version Int; data Json; markdown String; htmlKey String?; pdfKey String?; publishedById String; publishedAt DateTime }

model ShareLink { id String @id; orgId String; reportId String; tokenHash String; expiresAt DateTime; revokedAt DateTime? }

model Comment { id String @id; orgId String; auditId String; auditItemId String?; findingId String?; authorId String; body String; createdAt DateTime @default(now()) }

model ActivityLog { id String @id; orgId String; actorId String?; action String; entityType String; entityId String; meta Json?; createdAt DateTime @default(now()) }
```

Add indexes on every `orgId`, `auditId` and foreign key. Enums as named in §3/§4.

### 8.1 Template content schema (also used by YAML import)

```ts
TemplateContent = {
  key: string; name: string; version: number;
  areas: Array<{
    key: string;            // "IG", "VS", "AC", "SM", "IV", "SC", "EH", "TP", "BR", "CM"
    number: number;         // 1..10
    title: string;
    objective: string;
    items: Array<{
      key: string;          // "AC-03", unique in template
      title: string;
      why: string;
      howToTest: string[];
      passCriteria: string;
      tools: string[];
      references: string[]; // e.g. "ASVS 5.0 V6.2", "WSTG-ATHN-07", "MASVS-AUTH-1"
      defaultSeverity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
      appliesTo: TargetType[];
      remediationHint: string;
    }>
  }>
}
```

Severity → suggested likelihood/impact pre-fill: CRITICAL 5×5, HIGH 4×4, MEDIUM 3×3, LOW 2×2 (auditor adjusts).

---

## 9. Screens

1. **Sign in / Sign up / MFA setup / Reset password**
2. **Dashboard** (FR-70)
3. **Targets** list + detail (audits history for the target)
4. **New Audit wizard**: target → template → scope & authorization → review item count per area → create
5. **Audit workspace** (the main screen):
   - Left: 10 areas with progress rings; filter (All / Not started / Failed / Needs review / Assigned to me).
   - Center: item list for the selected area; each row shows key, title, result chip, evidence count.
   - Right drawer: item detail — why, how to test (numbered), pass criteria, tools, references, result buttons (keyboard shortcuts P/F/R/N), notes editor, evidence dropzone, comments, "Create finding".
   - Top bar: status, overall %, autosave indicator, "Findings (n)", "Risk matrix", "Next steps", "Report".
6. **Findings** list + detail editor with likelihood/impact pickers and a live risk badge.
7. **Risk matrix** (5×5) with drill-down.
8. **Next steps** table (inline editable) + follow-up schedule.
9. **Report** preview + publish + export (PDF/Markdown) + share.
10. **Templates** library: system and org templates, version history, clone, edit, YAML import/export.
11. **Organization settings**: members and roles, SLA days, re-audit interval, retention, MFA policy.
12. **Client (Viewer) portal**: list of shared reports, action tracker.

---

## 10. API surface (`/api/v1`, JSON, all org-scoped via the session's active org)

```
GET/POST        /targets                 GET/PATCH/DELETE /targets/:id
GET             /templates               GET /templates/:id/versions/:v
POST            /templates/:id/clone     POST /templates/import   GET /templates/:id/export
GET/POST        /audits                  GET/PATCH /audits/:id     POST /audits/:id/transition
GET             /audits/:id/items        PATCH /audits/:id/items/:itemId   POST /audits/:id/items (custom)
GET/POST        /audits/:id/findings     GET/PATCH/DELETE /findings/:id
GET             /audits/:id/risk-matrix
GET/POST        /audits/:id/actions      PATCH/DELETE /actions/:id   POST /audits/:id/actions/generate
POST            /evidence/presign        POST /evidence/confirm      GET /evidence/:id/download
GET/POST        /audits/:id/comments
GET             /audits/:id/report/preview   POST /audits/:id/report/publish
GET             /reports/:id(.pdf|.md)   POST /reports/:id/share-links   DELETE /share-links/:id
GET             /dashboard
GET/PATCH       /org/settings            GET/POST /org/members   PATCH/DELETE /org/members/:id
```

Errors: `{ error: { code, message, fields? } }` with 400/401/403/404/409/422/429. Cross-tenant access returns 404, not 403.

---

## 11. Acceptance criteria for v1 (MVP is done when)

1. A new org owner can sign up, enable MFA, invite an auditor.
2. They can create a WEBSITE target and an audit from the system template; the audit has items in all 10 areas and no mobile-only items.
3. The auditor can mark items, attach a screenshot, and create a High finding from a failed item; the risk matrix shows it in cell (4,4).
4. Publishing is blocked until the High finding is manually verified and authorization is recorded.
5. "Generate next steps" creates an action due in 30 days; publish proposes a re-test date and a 12-month re-audit.
6. The published report (HTML, PDF, Markdown) matches the format in FR-61, and a Viewer can see it but not internal evidence.
7. An auditor from another org gets 404 on every resource of the first org (automated test).
8. CI runs lint, type-check, unit, integration and E2E tests green; security headers present on all pages.

---

## 12. Changes to the original framework (deliberate)

- **X-XSS-Protection** is deprecated and ignored by modern browsers; the checklist asks for it to be absent or `0` and relies on **Content-Security-Policy** instead.
- Added items the original list implies but does not name: CSRF, SSRF, access-control (IDOR) testing, rate limiting, CORS, subdomain takeover, secrets in client bundles, mobile storage/pinning, logging of security events, and an authorization/scope gate.
- Each area is mapped to OWASP ASVS 5.0, OWASP WSTG and OWASP MASVS references so reports are defensible.

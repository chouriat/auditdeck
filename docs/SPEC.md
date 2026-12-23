# AuditDeck — Product Specification (v1.0)

> Version 1.1 (2026-12-08): adds the 3 audit parties and 5 audit objectives (§3A, §4.10).
> Working name: **AuditDeck**. Rename freely; nothing in the code should hard-code it except `APP_NAME` in config.
> Audience: the coding model (Gemini) that builds it, and Claude, who reviews it.
> Companion files: `docs/PLAN.md` (build plan), `docs/HANDOFF.md` (prompts and review process), `content/audit-profiles.yaml` (audit types), `content/templates/*.yaml` (seed checklists), `content/frameworks.yaml` (compliance control catalog).

---

## 1. Purpose

A web app (and later a mobile app) that security auditors use **while performing an audit** of any website, web API, mobile app, infrastructure or whole organization. It turns the 10-area audit framework, and the other audit types in §3A, into a guided, reusable workflow:

1. Choose the **audit type**: who runs it (internal, second-party or external) and what it is for (compliance, vulnerability and configuration, penetration testing and social engineering, risk assessment, or event-driven).
2. Define the auditee, the targets and the authorized scope.
3. Generate a checklist tailored to the audit type and target types from a versioned template library.
4. Work through each item: mark Pass / Fail / N/A, write notes, attach evidence. Use the modules the audit type turns on (control mapping, risk register, rules of engagement, social engineering campaigns, incident timeline).
5. Turn failures into **findings** scored on a likelihood × impact risk matrix (plus a conformity classification for external audits).
6. Produce the deliverable: the **Audit Report** in the required format (🔒 title, ✅ checklist per area, Audit Summary with risk matrix, Next Steps with owners, timelines, resources and follow-up schedule).

"Generative" here means **generic and template-driven**: one engine produces a checklist for any target. The template library, not the code, holds the audit content. An optional AI assist (drafting summaries and remediation text) is a later phase and is never required.

### 1.1 Non-goals (v1)

- It is **not a vulnerability scanner**. It does not run active attacks (SQLi, XSS, brute force) against targets. Auditors use their own tools (OWASP ZAP, Burp Suite, nuclei, sqlmap, etc.) and record results here. Milestone 11 changes this for signed penetration tests only: see `docs/SCANNING-SPEC.md`.
- It does **not send phishing emails, place calls or run physical intrusions**. Social engineering tests are run with approved external tools; results are recorded here.
- It does not issue certificates or attestation opinions on its own: an external assessor records their opinion in it.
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
| **Auditee Responder** | External person at the audited organization (mainly second-party and external audits), invited to specific audits only. Answers evidence requests, uploads requested evidence, and submits corrective action plans for findings shared with them. Never sees internal notes or other audits. |

Rules: every query is scoped by `organizationId` (tenant isolation). An Auditor cannot see audits they are not assigned to. A Viewer or Auditee Responder never sees draft findings or evidence marked internal.

---

## 3. Core concepts (glossary)

| Term | Meaning |
|---|---|
| **Auditee** | The organization being audited. For an internal audit it is the auditor's own organization (`isSelf`). For second-party and external audits it is the supplier or client. |
| **Target** | A thing audited, belonging to an auditee: website, web API, mobile app (iOS/Android), infrastructure (networks, cloud accounts, servers) or the organization as a whole (policies, people, processes). Has a type, identifiers (URLs, domains, bundle IDs, IP ranges, cloud accounts), environment (prod/staging) and owner contact. An audit covers one or more targets. |
| **Audit party** | Who runs the audit: `INTERNAL`, `SECOND_PARTY` or `EXTERNAL` (§3A). |
| **Audit objective** | What the audit is for: `COMPLIANCE`, `VULNERABILITY_CONFIGURATION`, `PENETRATION_SOCIAL_ENGINEERING`, `RISK_ASSESSMENT`, `EVENT_DRIVEN` (§3A). |
| **Audit profile** | The behaviour resolved from party + objectives: fields, modules, templates, finding scheme, report sections, publish gates. Defined in `content/audit-profiles.yaml`. |
| **Engagement scope** | What is in and out of scope, testing windows, and the authorization record (who authorized, when, signed document). Required before an audit can start. |
| **Template** | A versioned checklist: areas → items, tagged with the objectives it serves. System templates ship with the app (from `content/templates/`); orgs can clone and edit their own. The original 10-area checklist is the `web-app-security-audit` template. |
| **Checklist item** | One verifiable control: title, why it matters, how to test, pass criteria, suggested tools, references (OWASP ASVS / WSTG / MASVS), mapped framework controls, default severity if failed, applicable target types, and (for event-driven items) the triggers it applies to. |
| **Framework control** | A requirement of a standard or law (e.g. ISO 27001 A.8.8, SOC 2 CC7.1, PCI DSS 11.4, NIS2 Art. 21(2)(j), GDPR Art. 32) from `content/frameworks.yaml` or an imported catalog. |
| **Audit** | One audit of an auditee's targets, with a party, objectives and one or more template versions. Snapshots the template versions so later template edits never change a past audit. |
| **Audit item** | The audit's copy of a checklist item with a result: `NOT_STARTED`, `PASS`, `FAIL`, `PARTIAL`, `NA`, `NEEDS_REVIEW`. |
| **Finding** | A vulnerability, weakness or nonconformity. Linked to one or more audit items. Has likelihood (1–5), impact (1–5), computed risk level, optional CVSS 4.0 vector, conformity classification (external audits), remediation, status. |
| **Risk entry** | A row of the risk register (risk assessment audits): asset, threat, vulnerability, inherent and residual risk, treatment. |
| **Action** | A Next Steps entry: what to do, owner, due date, resources needed, linked findings, status. |
| **Report** | A rendered, immutable snapshot of an audit at publication (HTML + PDF + Markdown). |

---

## 3A. Audit types

Every audit has exactly **one party** (who runs it) and **one or more objectives** (what it is for; the first one is the primary objective and sets the report title). Any party can be combined with any objectives, for example an external penetration test or an internal compliance readiness check. The combination resolves to an **audit profile** (§4.10, FR-91) from `content/audit-profiles.yaml`.

### 3A.1 By party

| Party | Who runs it | Typical goal | Extra information the wizard asks for | Report audience | Finding scheme |
|---|---|---|---|---|---|
| **Internal (first-party)** | The organization's own security, audit or GRC team, or a contractor acting for it | Check internal controls; prepare for outside reviews | Purpose (routine, readiness for an external audit, management request); auditor independence note; optional upcoming external audit | Management | Risk level |
| **Second-party** | A customer, partner or parent company | Verify how a supplier protects their data under a contract or vendor program | Auditee (supplier); contract, DPA or vendor program reference; data categories shared; contractual requirements; days allowed for a corrective action plan | The requesting customer; a findings extract goes to the supplier | Risk level, and "contract requirement met / not met" |
| **External (third-party)** | An independent assessor: CPA firm, ISO certification body, PCI QSA, other accredited body | Formal attestation, certification or regulatory proof | Auditee (client); assessing firm; accreditation; engagement type (SOC 2 Type 1/2, ISO 27001 stage 1/2/surveillance/recertification, PCI DSS ROC, regulatory, independent pentest); independence declaration; period under review; sampling method | The client and, where applicable, the certification body or regulator | Risk level **plus** conformity classification: Major nonconformity, Minor nonconformity, Observation, Opportunity for improvement; and an overall opinion |

### 3A.2 By objective

| Objective | Question it answers | Modules turned on | Seed templates | Extra information | Report adds |
|---|---|---|---|---|---|
| **Compliance** | Do we meet a framework, regulation or contract? | Control mapping, evidence requests | `security-program-compliance`, `vendor-security-assessment` | Frameworks in scope (ISO 27001:2022, SOC 2, PCI DSS 4.0.1, NIS2, GDPR, or imported) | Control conformity table, coverage per framework, evidence request status |
| **Vulnerability & configuration** | Are systems free of known weaknesses and hardened to a baseline? | Scanner import (Phase 2), configuration baselines | `web-app-security-audit` (the original 10 areas) | Baselines (e.g. CIS benchmark and version) | The 10-area checklist (original format), scan coverage |
| **Penetration testing & social engineering** | Can an attacker get in, through technology or people? | Rules of engagement, attack narrative, social engineering campaigns | `web-app-security-audit`, `social-engineering` | Rules of engagement (signed); test approach (black, grey, white box) | Attack narrative, checklist, social engineering metrics (aggregate only) |
| **Risk assessment** | What are our biggest risks, and are they treated? | Asset register, risk register | `risk-assessment` | Methodology (ISO 27005, NIST SP 800-30, FAIR, custom); risk appetite (1–25) | Risk register, inherent vs residual matrices, treatment plan |
| **Event-driven** | Something happened or changed: are we still secure? | Trigger record, timeline | `event-driven-review` (items filtered by trigger) | Trigger (incident, data breach, major change or release, merger or acquisition, new regulation, new critical vendor, regulator or customer request), event date, deadline, reference | Trigger summary, timeline, root cause and lessons learned |

### 3A.3 Rules
- Recommendations (never blocking): external and second-party audits suggest the Compliance objective; second-party suggests `vendor-security-assessment`; an event-driven audit triggered by an incident suggests adding Vulnerability & configuration.
- Templates suggested by the selected objectives are pre-selected in the wizard; the auditor can add or remove templates.
- Publish gates are the union of the party's and every objective's gates (§4.10, FR-91), on top of FR-43.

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
- **FR-10** CRUD targets with type `WEBSITE | WEB_API | MOBILE_IOS | MOBILE_ANDROID | INFRASTRUCTURE | ORGANIZATION | OTHER`, belonging to an auditee (FR-92), with identifiers, environment, tech-stack notes, owner contact.
- **FR-11** Engagement scope per audit: in-scope list, out-of-scope list, testing window (start/end), authorization (authorizer name, role, date, uploaded document). An audit cannot move past `DRAFT` without an authorization record.

### 4.3 Templates
- **FR-20** Seed every system template in `content/templates/*.yaml`, the framework catalog `content/frameworks.yaml` and the audit profiles `content/audit-profiles.yaml` on first run (idempotent). Seeding fails if an item key is not globally unique, a mapped control is not in the catalog, or a trigger is unknown.
- **FR-21** Orgs can clone a system template and edit areas/items; saving creates a new **TemplateVersion** (immutable once used by an audit).
- **FR-22** Each item declares `appliesTo` target types; audit generation keeps an item if any of the audit's targets has one of those types. Event-driven items may declare `triggers`; they are kept only when the audit's trigger is listed. Templates declare the `objectives` they serve and `recommendedParties`.
- **FR-23** Import/export templates as YAML using the same schema as the seed file (validated with Zod; reject with line-level errors).

### 4.4 Audits (the auditor's working screen)
- **FR-30** Create audit: audit type (party + objectives) → auditee and targets → party/objective details (fields from the profile) → templates (pre-selected from the profile) → scope & authorization → review item counts per template and area → create (FR-90 to FR-93).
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
  - Title: `🔒 Website Security Audit Checklist for {target}` (use "App" instead of "Website" for mobile targets) for Vulnerability & configuration audits; other primary objectives use their own title pattern (FR-102), always starting with `🔒`.
  - A cover block with audit party, objectives, auditee and period (FR-102), then the profile-specific sections.
  - One section per area of each template used, listing items as checkboxes: `✅` pass, `❌` fail, `⚠️` partial, `➖` N/A, `⬜` not tested — each with a one-line note.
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

### 4.10 Audit types (parties and objectives)

- **FR-90** Every audit stores `party` (required) and `objectives` (one or more, ordered; first is primary). The first wizard step is "Audit type". Party and objectives can be changed only while the audit is `DRAFT`.
- **FR-91** Profile engine in `packages/core`: `resolveProfile(profilesConfig, party, objectives, context)` returns required/optional fields, enabled modules, suggested templates, finding scheme, report title and sections, and publish gates (union of party and objective gates). The config comes from `content/audit-profiles.yaml`, validated by Zod. Party- and objective-specific details are stored as JSON on the audit (`partyDetails`, `objectiveDetails`) and validated against the resolved required fields.
- **FR-92** Auditees: CRUD auditees (name, contacts, `isSelf`). Each org has one `isSelf` auditee created with the org. Targets belong to an auditee. An audit has one auditee and one or more of its targets. Target types add `ORGANIZATION` and `INFRASTRUCTURE`.
- **FR-93** An audit can use **several template versions** (e.g. compliance + technical). Audit items are generated per template and filtered by the union of the audit's target types and, for event-driven items, by the trigger. Item keys stay unique because template item keys are globally unique (enforced at seed/import).
- **FR-94** Second-party: invite **Auditee Responders** (email, scoped to one audit). They see findings shared with them and evidence requests addressed to them. Per finding they submit a **corrective action plan** (planned action, owner, target date, comments). The lead auditor accepts or rejects it with a comment; accepted plans become Next Steps actions owned by the auditee. Deadline = publish date + `correctiveActionDeadlineDays`.
- **FR-95** External: every finding requires a conformity classification (`MAJOR_NONCONFORMITY`, `MINOR_NONCONFORMITY`, `OBSERVATION`, `OPPORTUNITY_FOR_IMPROVEMENT`). Before publishing, the lead records an **opinion** (`CONFORMS`, `CONFORMS_WITH_EXCEPTIONS`, `DOES_NOT_CONFORM`, `NO_OPINION`) and an opinion statement. The independence declaration is required before the audit leaves `DRAFT`. Period under review is shown on the report cover.
- **FR-96** Internal: independence note required before leaving `DRAFT`. When purpose is "readiness for external audit", the report adds a readiness section listing non-conforming controls of the target framework.
- **FR-97 Compliance module.** Framework catalog (`Framework`, `FrameworkControl`) seeded from `content/frameworks.yaml` and importable as YAML. Template items map to controls (`controls: ["ISO27001-2022/A.8.8", ...]`). For each in-scope framework the audit shows each control's **derived status** from its mapped items (any `FAIL` → Not met; any `PARTIAL` → Partially met; all `PASS`/`NA` → Met; otherwise Not assessed), with a manual override that requires a justification. Controls with no mapped items are listed as "Not covered by this audit". **Evidence requests** (a "provided by client" list): title, description, linked controls/items, requested from (responder or name), due date, status (`REQUESTED`, `PROVIDED`, `ACCEPTED`, `REJECTED`), linked evidence. Coverage % per framework = controls assessed / controls in scope.
- **FR-98 Vulnerability & configuration module.** Items may reference configuration baselines; the audit records which baselines were used. Scanner import stays FR-81 (Phase 2).
- **FR-99 Penetration testing & social engineering module.**
  - Rules of engagement (required before `IN_PROGRESS`): allowed and forbidden techniques, testing windows, source IPs, emergency stop contact, data handling, signed-by and date (evidence).
  - Attack narrative: ordered steps (description, timestamp, linked findings and evidence) shown as a chain in the report.
  - Social engineering campaigns: type (`PHISHING`, `VISHING`, `SMISHING`, `PHYSICAL`, `PRETEXTING`), approval (who, role, date, evidence; required before results can be entered), start and end, target population size, metrics (sent, delivered, opened, clicked, submitted, reported, time to first report), notes. Rates are computed in `core`. **Only aggregate numbers are stored by default**; storing individual identities needs an org setting and is never shown in reports.
  - High and Critical technical findings require a CVSS 4.0 vector when this objective is selected.
- **FR-100 Risk assessment module.** Asset register per auditee (name, type, owner, confidentiality/integrity/availability 1–5). Risk entries: title, asset(s), threat, vulnerability, existing controls, inherent likelihood/impact, residual likelihood/impact (risk engine of FR-41), treatment (`MITIGATE`, `TRANSFER`, `AVOID`, `ACCEPT`), owner, due date, status, linked findings. `ACCEPT` requires an approver with Lead Auditor or Owner role (or a named external approver) and a date. Risks with residual score above the appetite are flagged and must have a treatment before publish. Two matrices: inherent and residual. `MITIGATE` treatments can generate Next Steps actions.
- **FR-101 Event-driven module.** Trigger record (type, date, reference, description) and deadline shown prominently, with overdue warning. Timeline entries (timestamp, description, source, linked evidence). Root cause and lessons learned fields; for `SECURITY_INCIDENT` and `DATA_BREACH` the root cause is required before publish. "Start event-driven audit" shortcut on the dashboard pre-selects the objective and template.
- **FR-102 Reports adapt to the profile.** Title: from the primary objective's `reportTitle` pattern (the original `🔒 Website Security Audit Checklist for {target}` stays for Vulnerability & configuration). A cover block shows party, objectives, auditee, targets, auditors, assessor firm and period where present. Every report still has: per-area checkbox lists (all templates used), **Audit Summary** with risk matrix, **Next Steps**. Profile sections are inserted from `reportSections` in a fixed order: assessor statement and opinion → trigger summary and timeline → control conformity and coverage → risk register and treatment plan → attack narrative and social engineering results → area checklists → corrective action plan → evidence request status.
- **FR-103** Audit lists, dashboard and search filter by party and objective; the dashboard shows open audits per type and overdue event-driven deadlines.
- **FR-110 to FR-114 Penetration test module.** WSTG template, signed scope and rules of engagement, CVSS 4.0 and finding proof, re-test flow, pen test report. Defined in `docs/PENTEST-SPEC.md`, which wins over FR-61 and FR-102 on the section order of pen test reports.
- **FR-120 to FR-126 Built-in scanning.** Signed permission to scan, scan jobs, a separate scan server, results as draft findings, website scan, port scan, website scan behind a login. Defined in `docs/SCANNING-SPEC.md`.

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
    audit-profiles.yaml      # parties, objectives, finding schemes (data, read by core)
    frameworks.yaml          # compliance control catalog
    templates/*.yaml         # seed checklist templates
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

model Membership { id String @id; orgId String; userId String; role Role  // OWNER|LEAD_AUDITOR|AUDITOR|VIEWER|AUDITEE_RESPONDER
  @@unique([orgId, userId]) }
// AUDITEE_RESPONDER memberships only see audits listed in AuditResponder.

model Auditee { id String @id; orgId String; name String; isSelf Boolean @default(false); contacts Json?; createdAt DateTime @default(now()) }

model Target { id String @id; orgId String; auditeeId String; name String; type TargetType
  identifiers Json   // { urls: [], domains: [], bundleIds: [], apiBaseUrls: [], ipRanges: [], cloudAccounts: [] }
  environment String; techStack Json?; ownerContact Json?; createdAt DateTime @default(now()) }

model Template { id String @id; orgId String?  /* null = system */; key String; name String; description String? }
model TemplateVersion { id String @id; templateId String; version Int; content Json /* validated TemplateContent */; locked Boolean @default(false); createdAt DateTime @default(now())
  @@unique([templateId, version]) }

model Audit { id String @id; orgId String; auditeeId String
  title String; status AuditStatus; leadId String
  party AuditParty                  // INTERNAL | SECOND_PARTY | EXTERNAL
  objectives AuditObjective[]       // ordered, first = primary
  partyDetails Json                 // validated against the resolved profile (FR-91)
  objectiveDetails Json             // { COMPLIANCE: { frameworks: [] }, PENETRATION_SOCIAL_ENGINEERING: { rulesOfEngagement, testApproach }, RISK_ASSESSMENT: { methodology, riskAppetite }, EVENT_DRIVEN: { trigger, triggerDate, deadline, triggerReference, rootCause, lessonsLearned } }
  opinion Json?                     // external: { value: CONFORMS|..., statement, decidedById, decidedAt }
  scope Json          // { inScope: [], outOfScope: [], windowStart, windowEnd }
  authorization Json? // { name, role, date, documentEvidenceId }
  methodology String?; toolsUsed String[]
  startedAt DateTime?; publishedAt DateTime?; closedAt DateTime?; deletedAt DateTime? }

model AuditTarget { auditId String; targetId String; @@id([auditId, targetId]) }
model AuditTemplate { auditId String; templateVersionId String; sortOrder Int; @@id([auditId, templateVersionId]) }
model AuditAssignee { auditId String; userId String; @@id([auditId, userId]) }
model AuditResponder { auditId String; userId String; @@id([auditId, userId]) }

model AuditItem { id String @id; auditId String; templateKey String?; areaKey String; itemKey String  // e.g. "AC-03"
  title String; guidance Json /* snapshot of item from template */; isCustom Boolean @default(false)
  result ItemResult @default(NOT_STARTED); notes String?; testedById String?; testedAt DateTime?; sortOrder Int
  @@unique([auditId, itemKey]) }

model Finding { id String @id; orgId String; auditId String; code String /* F-001 */
  title String; description String; affectedAsset String?; areaKey String
  likelihood Int; impact Int; riskScore Int; riskLevel RiskLevel
  cvssVector String?; cvssScore Float?
  classification FindingClassification?  // external audits: MAJOR_NONCONFORMITY|MINOR_NONCONFORMITY|OBSERVATION|OPPORTUNITY_FOR_IMPROVEMENT
  sharedWithAuditee Boolean @default(false)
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

// ---- Compliance module (FR-97)
model Framework { id String @id; orgId String? /* null = system */; key String; name String; kind String; version Int }
model FrameworkControl { id String @id; frameworkId String; controlId String; title String; @@unique([frameworkId, controlId]) }
model AuditFramework { auditId String; frameworkId String; @@id([auditId, frameworkId]) }
model AuditControlStatus { id String @id; orgId String; auditId String; frameworkControlId String
  derivedStatus ControlStatus  // MET|PARTIALLY_MET|NOT_MET|NOT_ASSESSED|NOT_COVERED (recomputed on item change)
  overrideStatus ControlStatus?; overrideJustification String?; overriddenById String?
  @@unique([auditId, frameworkControlId]) }
model EvidenceRequest { id String @id; orgId String; auditId String; title String; description String?
  controlRefs String[]; auditItemIds String[]; requestedFromUserId String?; requestedFromName String?
  dueDate DateTime?; status EvidenceRequestStatus; createdAt DateTime @default(now()) }
model EvidenceRequestEvidence { evidenceRequestId String; evidenceId String; @@id([evidenceRequestId, evidenceId]) }

// ---- Second-party module (FR-94)
model CorrectiveActionPlan { id String @id; orgId String; findingId String; submittedById String
  plannedAction String; ownerName String; targetDate DateTime; comment String?
  decision CapDecision @default(PENDING) /* PENDING|ACCEPTED|REJECTED */; decisionComment String?; decidedById String?
  createdAt DateTime @default(now()) }

// ---- Pentest & social engineering module (FR-99)
model AttackStep { id String @id; orgId String; auditId String; order Int; at DateTime?; description String; findingIds String[]; evidenceIds String[] }
model SocialEngineeringCampaign { id String @id; orgId String; auditId String; type SeCampaignType
  approval Json /* { name, role, date, evidenceId } */; startAt DateTime?; endAt DateTime?; populationSize Int
  metrics Json /* { sent, delivered, opened, clicked, submitted, reported, minutesToFirstReport } */; notes String? }

// ---- Risk assessment module (FR-100)
model Asset { id String @id; orgId String; auditeeId String; name String; type String; owner String?
  confidentiality Int; integrity Int; availability Int }
model RiskEntry { id String @id; orgId String; auditId String; code String /* R-001 */; title String
  assetIds String[]; threat String; vulnerability String; existingControls String?
  inherentLikelihood Int; inherentImpact Int; residualLikelihood Int; residualImpact Int  // levels via the risk engine
  treatment RiskTreatment? /* MITIGATE|TRANSFER|AVOID|ACCEPT */; treatmentDetails String?; ownerName String?; dueDate DateTime?
  acceptedById String?; acceptedByExternal String?; acceptedAt DateTime?
  status RiskStatus /* OPEN|TREATING|CLOSED */; findingIds String[] }

// ---- Event-driven module (FR-101)
model TimelineEntry { id String @id; orgId String; auditId String; at DateTime; description String; source String?; evidenceIds String[] }

model Comment { id String @id; orgId String; auditId String; auditItemId String?; findingId String?; authorId String; body String; createdAt DateTime @default(now()) }

model ActivityLog { id String @id; orgId String; actorId String?; action String; entityType String; entityId String; meta Json?; createdAt DateTime @default(now()) }
```

Add indexes on every `orgId`, `auditId` and foreign key. Enums as named in §3/§3A/§4. Arrays of ids (`findingIds`, `assetIds`, ...) may be replaced by join tables if the coder prefers; record the choice in DECISIONS.md.

### 8.1 Template content schema (also used by YAML import)

```ts
// Top-level keys starting with "x-" (YAML anchors helpers) are ignored.
TemplateContent = {
  key: string; name: string; version: number;
  description?: string;
  objectives: AuditObjective[];        // at least one
  recommendedParties: AuditParty[];    // at least one
  reportTitle?: string;                // pattern with {target} {targetKind} {auditee} {frameworks} {trigger}
  areas: Array<{
    key: string;            // e.g. "IG", "AC", "GOV", "RSK"; unique in template
    number: number;         // 1..n, contiguous
    title: string;
    objective: string;
    items: Array<{
      key: string;          // "AC-03"; unique across ALL templates (seed/import check)
      title: string;
      why: string;
      howToTest: string[];
      passCriteria: string;
      tools: string[];
      references: string[]; // e.g. "ASVS 5.0 V6.2", "WSTG-ATHN-07", "MASVS-AUTH-1"
      defaultSeverity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
      appliesTo: TargetType[];
      remediationHint: string;
      controls?: string[];  // "<framework key>/<control id>", must exist in the framework catalog
      triggers?: EventTrigger[]; // event-driven items only
    }>
  }>
}
```

### 8.2 Audit profiles config (`content/audit-profiles.yaml`)

```ts
AuditProfilesConfig = {
  version: number;
  parties: Array<{ key: AuditParty; label; description; auditeeIsSelf: boolean;
    requiredFields: FieldDef[]; optionalFields?: FieldDef[]; findingScheme: "RISK_LEVEL" | "CONFORMITY";
    modules?: ModuleKey[]; reportAudience: string; reportSections: string[]; publishGates: GateKey[] }>;
  objectives: Array<{ key: AuditObjective; label; question; modules: ModuleKey[]; suggestedTemplates: string[];
    requiredFields?: FieldDef[]; optionalFields?: FieldDef[]; reportTitle: string; reportSections: string[]; publishGates: GateKey[] }>;
  findingSchemes: Record<string, { description; classifications?: {key,label,help}[]; opinions?: string[] }>;
  recommendations: Array<{ when: { party?; objective?; trigger? }; suggestObjectives?; suggestTemplates?; note? }>;
}
FieldDef = { key; label; type: "text"|"enum"|"list"|"number"|"date"|"dateRange"|"auditee"|"frameworkList"|"rulesOfEngagement"|"trigger"; options?: string[]; default?; help? }
```

`ModuleKey`, `GateKey` and report section keys are closed enums in `core`; the Zod schema rejects unknown keys so a typo in the YAML fails at startup, not at publish time.

Severity → suggested likelihood/impact pre-fill: CRITICAL 5×5, HIGH 4×4, MEDIUM 3×3, LOW 2×2 (auditor adjusts).

---

## 9. Screens

1. **Sign in / Sign up / MFA setup / Reset password**
2. **Dashboard** (FR-70)
3. **Auditees and targets**: list + detail (targets, assets, audit history)
4. **New Audit wizard** (FR-30): audit type cards (3 parties, 5 objectives with their one-line question) → auditee and targets → details from the profile → templates → scope & authorization → review → create
5. **Audit workspace** (the main screen):
   - Left: templates and their areas with progress rings, then the profile's module tabs (Controls, Evidence requests, Risk register, Rules of engagement, Attack narrative, SE campaigns, Timeline); filter (All / Not started / Failed / Needs review / Assigned to me).
   - Center: item list for the selected area; each row shows key, title, result chip, evidence count.
   - Right drawer: item detail — why, how to test (numbered), pass criteria, tools, references, result buttons (keyboard shortcuts P/F/R/N), notes editor, evidence dropzone, comments, "Create finding".
   - Top bar: audit type badges (party, objectives), event deadline when event-driven, status, overall %, publish blockers, autosave indicator, "Findings (n)", "Risk matrix", "Next steps", "Report".
6. **Findings** list + detail editor with likelihood/impact pickers and a live risk badge.
7. **Risk matrix** (5×5) with drill-down.
8. **Next steps** table (inline editable) + follow-up schedule.
9. **Report** preview + publish + export (PDF/Markdown) + share.
10. **Templates** library: system and org templates, version history, clone, edit, YAML import/export.
11. **Organization settings**: members and roles, SLA days, re-audit interval, retention, MFA policy.
12. **Client (Viewer) portal**: list of shared reports, action tracker.
13. **Auditee responder portal** (FR-94, FR-97): evidence requests to answer, shared findings with corrective action plan forms.
14. **Compliance view** (FR-97): per framework, controls with derived/override status and coverage %.
15. **Risk register** (FR-100): assets, risks table, inherent and residual matrices side by side.
16. **Social engineering campaign** form and results (FR-99); **Timeline** (FR-101).

---

## 10. API surface (`/api/v1`, JSON, all org-scoped via the session's active org)

```
GET             /audit-profiles          POST /audit-profiles/resolve   (party + objectives -> profile)
GET/POST        /auditees                GET/PATCH/DELETE /auditees/:id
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
GET             /frameworks              GET /frameworks/:id/controls   POST /frameworks/import
GET             /audits/:id/controls     PATCH /audits/:id/controls/:controlStatusId (override)
GET/POST        /audits/:id/evidence-requests      PATCH /evidence-requests/:id
GET/POST        /findings/:id/corrective-action-plans  PATCH /corrective-action-plans/:id (decision)
GET/POST        /audits/:id/responders   DELETE /audits/:id/responders/:userId
GET/POST        /audits/:id/attack-steps PATCH/DELETE /attack-steps/:id
GET/POST        /audits/:id/se-campaigns PATCH/DELETE /se-campaigns/:id
GET/POST        /auditees/:id/assets     PATCH/DELETE /assets/:id
GET/POST        /audits/:id/risks        PATCH/DELETE /risks/:id     GET /audits/:id/risk-matrix?kind=inherent|residual
GET/POST        /audits/:id/timeline     PATCH/DELETE /timeline/:id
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
9. The wizard offers the 3 parties and 5 objectives; each combination resolves to a profile (unit test over all 3 × 31 non-empty objective sets).
10. An **external compliance** audit (ISO 27001) with `security-program-compliance` shows control statuses derived from items, refuses to publish until every finding is classified and an opinion is recorded, and the report contains the opinion and control conformity table.
11. A **second-party** audit lets an invited auditee responder answer an evidence request and submit a corrective action plan; the responder gets 404 on any other audit.
12. A **penetration test** cannot start without signed rules of engagement; an SE phishing campaign shows computed click and report rates and no individual names.
13. A **risk assessment** flags a risk above appetite and blocks publish until it has a treatment; the report shows inherent and residual matrices.
14. An **event-driven** audit for a `SECURITY_INCIDENT` includes only incident items of `event-driven-review`, shows the deadline, and requires a root cause before publish.

---

## 12. Changes to the original framework (deliberate)

- **X-XSS-Protection** is deprecated and ignored by modern browsers; the checklist asks for it to be absent or `0` and relies on **Content-Security-Policy** instead.
- Added items the original list implies but does not name: CSRF, SSRF, access-control (IDOR) testing, rate limiting, CORS, subdomain takeover, secrets in client bundles, mobile storage/pinning, logging of security events, and an authorization/scope gate.
- Each area is mapped to OWASP ASVS 5.0, OWASP WSTG and OWASP MASVS references so reports are defensible.
- v1.1: the framework covers the 3 audit parties and 5 audit objectives (§3A). The original 10 areas are the `web-app-security-audit` template, used mainly by Vulnerability & configuration and Penetration testing audits; other objectives add their own templates and modules.

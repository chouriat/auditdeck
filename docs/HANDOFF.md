# AuditDeck — Handoff: Gemini builds, Claude reviews

## 1. Workflow

1. The repo `chouriat/auditdeck` holds `docs/SPEC.md`, `docs/PLAN.md`, this file, and the seed content in `content/`.
2. For each task in `PLAN.md`, in order: give Gemini the **kickoff prompt** once per session, then the **task prompt** with the task number.
3. Gemini opens one pull request per task.
4. Ask Claude (in this project) to review the PR: "Review PR #N against the spec". Claude checks it with the **review checklist** below, comments on the PR, and can push fixes ("improvements") on the same branch when you ask.
5. Merge when CI is green and review issues are resolved. Update `docs/PROGRESS.md`.

## 2. Kickoff prompt (paste to Gemini once per session)

```
You are the implementing engineer for AuditDeck, a multi-tenant web app that security
auditors use to run checklist-based audits of websites, APIs and mobile apps.

Source of truth, in this repository:
- docs/SPEC.md   (requirements; FR-/NFR- IDs)
- docs/PLAN.md   (ordered tasks with "Verify" steps and ground rules)
- content/audit-profiles.yaml (3 audit parties, 5 audit objectives -> profiles)
- content/frameworks.yaml (compliance control catalog)
- content/templates/*.yaml (seed checklists; the original 10 areas are web-app-security-audit.yaml)

Rules:
- Implement exactly one PLAN task per pull request. Do not start the next task.
- Follow PLAN "Ground rules" and "Definition of done" strictly.
- Business rules only in packages/core (pure TypeScript). DB access only through
  org-scoped repositories in packages/db. Route handlers use the handler() wrapper.
- Write the tests listed under "Verify" in the same PR, and run them.
- Use the latest stable versions of dependencies; commit the lockfile.
- If something is ambiguous, choose the simplest option consistent with the spec,
  record it under "Decisions" in the PR description and in docs/DECISIONS.md.
- Never weaken a security requirement to make a test pass.
- PR description sections: Summary, FR/NFR covered, Decisions, How to verify,
  Screenshots (UI only), Follow-ups.
```

## 3. Task prompt (one per PR)

```
Implement PLAN task <X.Y> "<title>".
Branch: task/<X.Y>-<short-name>
Read the task, its Verify steps, and every FR/NFR it references in docs/SPEC.md.
Before coding, list the files you will create or change and the tests you will write.
Then implement, run `pnpm lint && pnpm typecheck && pnpm test` (and test:e2e if UI changed),
fix failures, update docs/PROGRESS.md, and open the PR.
```

## 3A. Note for Gemini about spec v1.1 (audit types)

Paste this once if your session started before the audit-types update:

```
The spec changed to v1.1 (docs/SPEC.md §3A and §4.10; PLAN Milestone 1 and new Milestone 5B).
Every audit now has a party (INTERNAL, SECOND_PARTY, EXTERNAL) and one or more objectives
(COMPLIANCE, VULNERABILITY_CONFIGURATION, PENETRATION_SOCIAL_ENGINEERING, RISK_ASSESSMENT,
EVENT_DRIVEN). Behaviour per type is data in content/audit-profiles.yaml, resolved by a pure
function in packages/core (task 1.8). Do not hard-code per-type behaviour in UI or route
handlers: read it from the resolved profile. Seed content moved to content/templates/ (6
templates, 120 items) plus content/frameworks.yaml. Item keys are unique across all templates.
Follow the Milestone 1 build order stated in PLAN.md (1.8 comes before 1.4 and 1.7).
```

## 4. Claude review checklist (used on every PR)

**Scope and spec**
- [ ] Only the stated task; FR/NFR IDs actually satisfied; "Verify" steps implemented as tests.
- [ ] Decisions are reasonable and recorded.

**Architecture**
- [ ] Business logic in `packages/core`; no Prisma in components; no React/Node imports in `core`.
- [ ] Repositories are `orgId`-first; no unscoped queries.
- [ ] Per-audit-type behaviour comes from the resolved profile, not `if (party === ...)` scattered in UI or handlers.
- [ ] Route handlers use `handler()` with permission + Zod input.

**Security (the app holds vulnerability data)**
- [ ] Authorization checked server-side for every read and write; cross-org → 404; auditee responders limited to their audit.
- [ ] Input validated; no string-built SQL; no `dangerouslySetInnerHTML` on user content without sanitization.
- [ ] No secrets, tokens or personal data in logs, URLs or client bundles.
- [ ] Cookies, headers, CSRF/origin checks intact; file handling per SPEC §7.3.
- [ ] New dependencies are maintained, needed and free of known High/Critical CVEs.

**Quality**
- [ ] Tests cover happy path + 401/403/404/422; meaningful assertions, no skipped tests.
- [ ] Types strict, no unexplained `any`; errors handled; no dead code.
- [ ] UI accessible (labels, keyboard, icon + text for status/risk), responsive.
- [ ] PR small enough to review; docs updated.

Review output: a verdict (Approve / Request changes), a list of issues tagged **Blocker / Should fix / Nit** with file:line, and optional fix commits when asked.

## 5. Defaults chosen in this spec (change any before starting)

| Decision | Default | Alternative |
|---|---|---|
| Users | Multi-user, multi-org with roles | Single-user (simpler; drop Membership/roles) |
| Stack | TypeScript monorepo: Next.js + Postgres/Prisma + Better Auth, Expo later | Supabase backend; Flutter for mobile |
| Hosting | Vercel + Neon + R2, or one Docker Compose VPS | Any Node host |
| Scope of automation | Checklist + findings + reports; passive checks in Phase 2; scanning only on signed pen tests, from Milestone 11 | — |
| "Generative" | Generic template engine for any target; optional AI drafts in Phase 2 | AI-generated checklists per target (could be added to 8.3) |
| Audit types | 3 parties × 5 objectives, any combination, behaviour driven by `content/audit-profiles.yaml` | Fixed list of audit kinds |
| Social engineering | Recorded from external tools, aggregate results only | Built-in phishing sender (not recommended) |
| Framework texts | Short paraphrased control titles; licensed catalogs imported by the org | Bundling full standard texts (licensing issue) |
| Language | English UI, i18n-ready | French first |

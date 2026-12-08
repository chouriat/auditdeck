# AuditDeck — Handoff: Gemini builds, Claude reviews

## 1. Workflow

1. Create an empty private GitHub repo (e.g. `auditdeck`). Add `docs/SPEC.md`, `docs/PLAN.md` (files 01 and 02) and `content/checklist-library.yaml` (file 03) in the first commit.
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
- content/checklist-library.yaml (seed checklist)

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

## 4. Claude review checklist (used on every PR)

**Scope and spec**
- [ ] Only the stated task; FR/NFR IDs actually satisfied; "Verify" steps implemented as tests.
- [ ] Decisions are reasonable and recorded.

**Architecture**
- [ ] Business logic in `packages/core`; no Prisma in components; no React/Node imports in `core`.
- [ ] Repositories are `orgId`-first; no unscoped queries.
- [ ] Route handlers use `handler()` with permission + Zod input.

**Security (the app holds vulnerability data)**
- [ ] Authorization checked server-side for every read and write; cross-org → 404.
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
| Scope of automation | Checklist + findings + reports; no active scanning; passive checks in Phase 2 | — |
| "Generative" | Generic template engine for any target; optional AI drafts in Phase 2 | AI-generated checklists per target (could be added to 8.3) |
| Language | English UI, i18n-ready | French first |

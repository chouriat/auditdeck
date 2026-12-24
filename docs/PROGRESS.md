# Progress

See docs/PLAN.md for tasks. Mark each task done here when its PR merges.

## Milestone 0 — Foundation

- [x] 0.1 Monorepo scaffold
- [x] 0.2 Local infrastructure
- [x] 0.3 CI pipeline

## Milestone 1 — Domain core (`packages/core`)

- [x] 1.1 Types and schemas
- [x] 1.2 Risk engine
- [x] 1.3 Checklist generator
- [x] 1.4 Status machines and publish gate
- [x] 1.5 Permissions
- [x] 1.6 Next-steps and follow-up logic
- [x] 1.7 Report model builder
- [x] 1.8 Audit profile engine
- [x] 1.9 Module calculations

## Milestone 2 — Data and auth

- [x] 2.1 Prisma schema and migrations
- [x] 2.2 Seed and repositories
- [x] 2.3 Auth and API wrapper
- [x] 2.4 Security middleware
- [x] 2.5 Org, members, invites

## Milestone 3 — Targets and templates

- [x] 3.1 Auditees and targets
- [x] 3.2 Template library

## Milestone 4 — The audit workspace

- [x] 4.1 New audit wizard
- [x] 4.2 Workspace layout and item results
- [x] 4.3 Custom items, comments, activity
- [x] 4.4 Evidence
- [x] 4.5 Assignment and audit status flow

## Milestone 5 — Findings and risk

- [x] 5.1 Findings CRUD
- [x] 5.2 Manual verification
- [x] 5.3 Risk matrix view

## Milestone 5B — Audit-type modules

- [x] 5.4 External audit: classification and opinion
- [x] 5.5 Compliance: control mapping and coverage
- [x] 5.6 Evidence requests and auditee responders
- [x] 5.7 Second-party corrective action plans
- [x] 5.8 Rules of engagement and attack narrative
- [x] 5.9 Social engineering campaigns
- [x] 5.10 Risk register
- [x] 5.11 Event-driven: trigger and timeline

## Milestone 6 — Next steps, reports, dashboard

- [x] 6.1 Actions
- [x] 6.2 Report preview and publish
- [x] 6.3 Follow-ups
- [x] 6.4 Viewer portal and share links
- [x] 6.5 Dashboard

## Milestone 7 — Hardening and release (MVP)

- [x] 7.1 Self-audit (securityheaders.com grade re-checked in 7.2)
- [x] 7.2 Deployment (docs/DEPLOYMENT.md; live header check on a fresh VPS-stack deploy: grade A)
- [x] 7.3 MVP acceptance (walkthrough below)

## Milestone 8 — Phase 2

- [x] 8.1 Passive checks with SSRF guard
- [x] 8.2 Scanner import: ZAP JSON and XML, nuclei JSONL, Trivy JSON
- [x] 8.3 AI assist behind an org setting
- [x] 8.4 OpenAPI document and generated client types

## Milestone 9 — Mobile app (Phase 3)

- [ ] 9.1 `apps/mobile` (Expo SDK 58, Expo Router), bearer-token sign-in with TOTP, reuses `core` and `api-client` (in review)
- [ ] 9.2 Audit list, single-column workspace, item detail with camera evidence (in review)
- [ ] 9.3 Offline queue in SQLite for results, notes and photos; FR-37 sync rule (in review)
- [ ] 9.4 Keychain/Keystore token storage, encrypted database, SC-07 and EH-06 checks (in review; device checks in docs/MOBILE.md)

## Milestone 10 — Penetration test module (docs/PENTEST-SPEC.md)

- [x] 10.1 OWASP WSTG 4.2 template
- [x] 10.2 Signed scope and rules of engagement
- [x] 10.3 CVSS 4.0 scoring and finding proof
- [x] 10.4 Re-test flow
- [x] 10.5 Pen test report
- [x] 10.5b Report polish (client-readable dates, enum labels, Key Recommendations lists, A4 table widths)

## Milestone 11 — Built-in scanning (docs/SCANNING-SPEC.md)

- [x] 11.1 Signed permission to scan
- [x] 11.2 Scan jobs
- [ ] 11.3 Scan server and nuclei
- [ ] 11.4 Results and scan screen
- [ ] 11.5 Website scan with ZAP
- [ ] 11.6 Port scan
- [ ] 11.7 Website scan behind a login

## MVP acceptance walkthrough (Task 7.3, 2026-12-18)

Walked through SPEC §11 on the `claude/project-thread-oz4pjt` branch (Tasks 7.1 and 7.2 applied).
Runs: `pnpm lint`, type-check of every package, unit tests (521 passed), integration tests on
PostgreSQL 16 (230 passed), Playwright E2E against a production build (26 of 26 passed). A fresh
deploy of the VPS stack (`deploy/vps`, Caddy TLS, `REPORT_PDF_MODE=deferred` web tier plus PDF
worker) passed the sign-up/MFA, home/headers, wizard, findings and evidence, risk matrix,
follow-ups and report publish/PDF E2E specs, the backup, the restore drill and a full restore.

| #   | Criterion                                                                                                | Result | Evidence                                                                                                                                                                        |
| --- | -------------------------------------------------------------------------------------------------------- | ------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | Owner signs up, enables MFA, invites an auditor                                                          | Pass   | `e2e/auth-mfa.spec.ts`, `e2e/org-invites.spec.ts`; sign-up + MFA also on the deployed stack                                                                                     |
| 2   | WEBSITE target and audit from the system template: all 10 areas, no mobile-only items                    | Pass   | `e2e/auditees-targets.spec.ts`, `e2e/new-audit-wizard.spec.ts`, `packages/core/tests/checklist.test.ts`                                                                         |
| 3   | Auditor marks items, attaches a screenshot, creates a High finding from a failed item; matrix cell (4,4) | Pass   | `e2e/audit-workspace.spec.ts`, `e2e/evidence.spec.ts`, `e2e/findings-crud.spec.ts`, `e2e/risk-matrix.spec.ts`                                                                   |
| 4   | Publish blocked until the High finding is verified and authorization recorded                            | Pass   | `e2e/manual-verification.spec.ts`, `e2e/assignment-and-status.spec.ts`                                                                                                          |
| 5   | Next steps: action due in 30 days; publish proposes re-test and 12-month re-audit                        | Pass   | `e2e/actions.spec.ts`, `e2e/follow-ups.spec.ts`, `tests/actions.integration.test.ts`, `tests/follow-ups.integration.test.ts`                                                    |
| 6   | Report in HTML, PDF and Markdown per FR-61; Viewer sees it but not internal evidence                     | Pass   | `e2e/reports.spec.ts`, `e2e/viewer-and-share-links.spec.ts`, `packages/report` golden files; PDF rendered by the worker on the deployed stack                                   |
| 7   | Auditor from another org gets 404 on every resource (automated)                                          | Pass   | `tests/security/cross-org.integration.test.ts` over every `/api/v1` route (Task 7.1)                                                                                            |
| 8   | CI green; security headers on all pages                                                                  | Pass   | CI jobs run lint, types, unit, integration, E2E; `e2e/home.spec.ts`; `scripts/check-security-headers.mjs` on the deployed stack: grade A (warning: `style-src 'unsafe-inline'`) |
| 9   | Wizard offers 3 parties and 5 objectives; all 3 × 31 combinations resolve                                | Pass   | `packages/core/tests/profile.test.ts` (93 combinations), `e2e/new-audit-wizard.spec.ts`                                                                                         |
| 10  | External ISO 27001 compliance audit: control statuses, classification and opinion gates, report tables   | Pass   | `e2e/external-audit-opinion.spec.ts`, `e2e/compliance-controls.spec.ts`, `tests/reports.integration.test.ts`                                                                    |
| 11  | Second-party responder answers an evidence request and submits a CAP; 404 elsewhere                      | Pass   | `e2e/evidence-requests-and-responders.spec.ts`, `e2e/corrective-action-plans.spec.ts`                                                                                           |
| 12  | Pentest needs signed RoE; SE campaign shows click and report rates, no names                             | Pass   | `e2e/pentest-roe-narrative.spec.ts`, `e2e/se-campaigns.spec.ts`                                                                                                                 |
| 13  | Risk above appetite blocks publish until treated; inherent and residual matrices                         | Pass   | `e2e/risk-register.spec.ts`                                                                                                                                                     |
| 14  | Event-driven `SECURITY_INCIDENT` audit: incident items only, deadline, root cause before publish         | Pass   | `e2e/event-driven.spec.ts`, `tests/event-driven.integration.test.ts`                                                                                                            |

Still to do on a real production deploy (needs the owner's domain, server and accounts):
confirm grade A on https://securityheaders.com and SSL Labs, set the off-site backup target, and
schedule `backup.sh` and `restore-test.sh` in cron (docs/DEPLOYMENT.md, go-live checklist).

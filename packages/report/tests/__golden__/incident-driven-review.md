🔒 **Event-Driven Security Review: Security Incident at Acme Corp**

## Engagement Overview

- **Organization:** Acme Corp
- **Audit ID:** `audit-incident-006`
- **Audit Party:** Internal (First-Party)
- **Objectives:** Event-Driven Review *(Primary)*
- **Auditee:** Acme Corp
- **Targets:** Acme Identity & CI/CD Environment (Organization, production)
- **Report Audience:** Management of the audited organization
- **Lead Auditor:** Amira Haddad
- **Audit Team:** Amira Haddad
- **Publication Timestamp:** 14 April 2026, 10:00 UTC

## Event Trigger Summary

- **Trigger:** Security Incident
- **Event Date:** 2 April 2026
- **Review Deadline:** 16 April 2026 — **Due Soon (<= 3 days)**
- **Reference:** INC-2026-0412
- **Summary:** Unauthorized staging deployment API call detected from unrecognized ASN using an unrotated CI token; contained within 18 minutes with zero production or customer data impact.

## Event & Incident Timeline

| Timestamp (UTC) | Description | Source | Evidence IDs |
| --- | --- | --- | --- |
| 2 April 2026, 18:24 UTC | Anomalous CI token used to query staging parameter store metadata. | AWS CloudTrail Lake | ev-inc-cloudtrail |
| 2 April 2026, 18:42 UTC | SIEM alert triggered on staging AssumeRole call from anomalous IP. | CloudTrail / GuardDuty Alert GD-9981 | ev-inc-cloudtrail |
| 2 April 2026, 19:00 UTC | On-call security engineer revoked static IAM access key and rotated staging secrets. | Incident ticket INC-2026-0412 | — |
| 3 April 2026, 09:30 UTC | Forensic review confirmed zero access to production accounts or customer data. | IR Lead Summary | — |

## Root Cause & Lessons Learned

- **Root Cause:** A legacy long-lived CI deploy token lacked IP allow-listing and identity binding, allowing unauthorized staging API calls after contractor offboarding.
- **Lessons Learned:** Forbid static cloud credentials in CI pipelines via organization SCP and enforce automated credential revocation checks in the HR offboarding runbook.

## Internal Audit Context & Readiness

- **Purpose:** Management request
- **Auditor Independence:** Post-incident review conducted by Internal Audit independently of the Release Engineering team.

## Audit Checklists

Overall checklist completion: **5/5 (100%)**

### Template: Event-Driven Security Review (`event-driven-review` v1) — 5/5 (100%)

#### Area 1: Incident and Breach Review (`EVI`) (5/5 · 100%)
*Objective:* Understand what happened, contain it, meet obligations and prevent a repeat.

- ✅ **EVI-01** Timeline of the incident established *(Pass)* — Verified against incident ticket INC-2026-0412.
- ✅ **EVI-02** Containment and eradication verified *(Pass)* — Verified against incident ticket INC-2026-0412.
- ✅ **EVI-03** Regulatory and contractual notifications made on time *(Pass)* — Verified against incident ticket INC-2026-0412.
- ❌ **EVI-04** Root cause identified *(Fail)* — Contractor CI deploy token survived HR offboarding due to missing webhook sync.
- ⚠️ **EVI-05** Lessons learned turned into actions *(Partial)* — OIDC migration complete for 14 of 16 repositories; 2 legacy repos scheduled this week.

#### Area 2: Change Review (`EVC`)
*Objective:* A major change, release, acquisition or new vendor did not weaken security.

_No applicable items_

#### Area 3: Regulatory or Customer Request (`EVR`)
*Objective:* Respond to a new obligation or an external request with evidence.

_No applicable items_

## Audit Summary

Total reportable findings: **1** (**1** open) — **Low:** 0 (0 open) · **Medium:** 0 (0 open) · **High:** 1 (1 open) · **Critical:** 0 (0 open)

### Most Critical Vulnerabilities

- **INC-F01 — Static CI deployment token remained active after contractor offboarding** (High, Score 12 [3×4], Status: In Remediation): A static staging deploy token created manually in 2025 was not bound to an individual SSO identity and remained valid 11 days after contractor offboarding.

### Key Recommendations

1. **INC-F01:** Eliminate static CI deploy tokens across all repositories in favor of short-lived GitHub OIDC workload federation.

### Risk Assessment Matrix (Open Findings, 5×5)

| Likelihood \\ Impact | 1 — Negligible | 2 — Minor | 3 — Moderate | 4 — Major | 5 — Critical |
| --- | ---: | ---: | ---: | ---: | ---: |
| **5 — Almost certain** | 0 | 0 | 0 | 0 | 0 |
| **4 — Likely** | 0 | 0 | 0 | 0 | 0 |
| **3 — Possible** | 0 | 0 | 0 | 1 | 0 |
| **2 — Unlikely** | 0 | 0 | 0 | 0 | 0 |
| **1 — Rare** | 0 | 0 | 0 | 0 | 0 |

### Findings Register

| Code | Title | Area | Risk (L×I) | CVSS 4.0 | Status | Linked Items |
| --- | --- | --- | --- | --- | --- | --- |
| `INC-F01` | Static CI deployment token remained active after contractor offboarding | `EVI` | **High** (12: 3×4) | — | In Remediation | EVI-04 |

## Next Steps

### Remediation Action Plan

| Action | Linked Findings | Responsible Party | Timeline (Due Date) | Required Resources | Status |
| --- | --- | --- | --- | --- | --- |
| Complete OIDC workload federation migration on remaining 2 repositories | INC-F01 | Elena Rostova (VP of Engineering) | 18 April 2026, 17:00 UTC | DevEx Squad (2 engineer-days) | In Progress |

### Follow-Up Audit Schedule

| Follow-Up Type | Proposed Date | Targets |
| --- | --- | --- |
| Remediation Re-Test | 25 April 2026, 17:00 UTC | Acme Identity & CI/CD Environment |

## Appendix

### Scope & Testing Window

- **In Scope:** GitHub organization secrets, AWS staging deploy roles, and HR offboarding logs
- **Out of Scope:** Customer-facing production database (confirmed untouched via CloudTrail)
- **Testing Window:** 2 April 2026, 19:00 UTC to 14 April 2026, 09:00 UTC

### Engagement Authorization

- **Authorized By:** Maya Lin (Chief Information Security Officer)
- **Authorization Date:** 3 April 2026
- **Signed Authorization Document:** On file (`ev-inc-charter`)

### Methodology, Tools & Templates

- **Methodology:** NIST SP 800-61r2 Post-Incident Review
- **Tools Used:** AWS CloudTrail Lake, GitHub Enterprise Audit Log
- **Templates Used:** Event-Driven Security Review (`event-driven-review` v1)

### Evidence Index

| Evidence ID | File Name | Content Type | Size | SHA-256 | Linked Item / Finding | Uploaded |
| --- | --- | --- | ---: | --- | --- | --- |
| `ev-inc-charter` | inc-2026-0412-review-charter.pdf | `application/pdf` | 96.1 KB | `1212121212121212121212121212121212121212121212121212121212121212` | — | 3 April 2026, 08:00 UTC |
| `ev-inc-cloudtrail` | cloudtrail-staging-assumerole-extract.json | `application/json` | 13.9 KB | `3434343434343434343434343434343434343434343434343434343434343434` | EVI-01 | 2 April 2026, 20:15 UTC |

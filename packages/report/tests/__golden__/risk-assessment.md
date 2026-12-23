🔒 **Security Risk Assessment for Acme Corp**

## Engagement Overview

- **Organization:** Acme Corp
- **Audit ID:** `audit-risk-005`
- **Audit Party:** Internal (First-Party)
- **Objectives:** Risk Assessment *(Primary)*
- **Auditee:** Acme Corp
- **Targets:** Acme Core Platform & Cloud Operations (Organization, production)
- **Report Audience:** Management of the audited organization
- **Lead Auditor:** Lucas Meyer
- **Audit Team:** Lucas Meyer
- **Publication Timestamp:** 13 April 2026, 14:00 UTC

## Internal Audit Context & Readiness

- **Purpose:** Management request
- **Auditor Independence:** Enterprise GRC facilitated the ISO 27005 assessment independently of engineering asset owners.

## Risk Register & Asset Inventory

- **Methodology:** ISO/IEC 27005
- **Risk Appetite Threshold:** 9 / 25

### Auditee Asset Inventory

| Asset | Type | Owner | C | I | A |
| --- | --- | --- | ---: | ---: | ---: |
| Customer PostgreSQL Cluster & DR Vault | Data Store | Thomas Weber | 5 | 5 | 5 |
| GitHub Enterprise & Deployment Pipeline | Platform | Elena Rostova | 4 | 5 | 3 |
| Anonymized Product Telemetry Warehouse | Analytics | Product Analytics Lead | 2 | 3 | 2 |

### Risk Register Entries

| Code | Risk Title | Assets | Threat | Vulnerability | Inherent | Residual | Above Appetite | Treatment | Owner | Due Date | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `R-001` | Ransomware or destructive admin compromise encrypted across primary and DR backups | Customer PostgreSQL Cluster & DR Vault | Compromised cloud administrator credentials used for destructive wipe | Shared AWS administrative boundary between primary cluster and backup vault | Critical (20) | **High (15)** | Yes | Mitigate | Thomas Weber | 13 May 2026 | Treating |
| `R-002` | Malicious third-party npm dependency compromises CI build runner | GitHub Enterprise & Deployment Pipeline | Supply-chain compromise of upstream open-source package | Build runners have outbound registry access during bundling | High (16) | **High (10)** | Yes | Mitigate | Elena Rostova | 15 June 2026 | Treating |
| `R-003` | Delayed analytics warehouse availability during regional cloud maintenance | Anonymized Product Telemetry Warehouse | Single-region analytics warehouse outage | No hot standby replica for internal telemetry warehouse | Medium (9) | **Medium (6)** | No | Accept | Product Analytics Lead | — | Closed |

## Inherent vs. Residual Risk Matrices

### Inherent Risk Matrix (5×5)

| Likelihood \\ Impact | 1 — Negligible | 2 — Minor | 3 — Moderate | 4 — Major | 5 — Critical |
| --- | ---: | ---: | ---: | ---: | ---: |
| **5 — Almost certain** | 0 | 0 | 0 | 0 | 0 |
| **4 — Likely** | 0 | 0 | 0 | 1 | 1 |
| **3 — Possible** | 0 | 0 | 1 | 0 | 0 |
| **2 — Unlikely** | 0 | 0 | 0 | 0 | 0 |
| **1 — Rare** | 0 | 0 | 0 | 0 | 0 |

### Residual Risk Matrix (5×5)

| Likelihood \\ Impact | 1 — Negligible | 2 — Minor | 3 — Moderate | 4 — Major | 5 — Critical |
| --- | ---: | ---: | ---: | ---: | ---: |
| **5 — Almost certain** | 0 | 0 | 0 | 0 | 0 |
| **4 — Likely** | 0 | 0 | 0 | 0 | 0 |
| **3 — Possible** | 0 | 0 | 0 | 0 | 1 |
| **2 — Unlikely** | 0 | 0 | 1 | 0 | 1 |
| **1 — Rare** | 0 | 0 | 0 | 0 | 0 |

## Risk Treatment Plan

Risk Appetite Threshold: **9 / 25**

| Code | Risk | Residual Risk | Above Appetite | Treatment | Plan / Acceptance | Owner | Due Date | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `R-001` | Ransomware or destructive admin compromise encrypted across primary and DR backups | High (15) | Yes | Mitigate | Segregate DR backups into standalone AWS Organization account with S3 Object Lock Compliance mode. | Thomas Weber | 13 May 2026 | Treating |
| `R-002` | Malicious third-party npm dependency compromises CI build runner | High (10) | Yes | Mitigate | Run build steps in network-isolated ephemeral sandboxes with pre-vetted internal registry mirror. | Elena Rostova | 15 June 2026 | Treating |
| `R-003` | Delayed analytics warehouse availability during regional cloud maintenance | Medium (6) | No | Accept | Residual score 6 is within appetite (<= 9); analytics warehouse carries no customer SLA. | Product Analytics Lead | — | Closed |

## Audit Checklists

Overall checklist completion: **9/9 (100%)**

### Template: Security Risk Assessment (`risk-assessment` v1) — 9/9 (100%)

#### Area 1: Context and Method (`RAC`) (2/2 · 100%)
*Objective:* The assessment has a clear scope, method and risk appetite.

- ✅ **RAC-01** Scope and context defined *(Pass)* — Completed during Q2 ISO 27005 workshop.
- ✅ **RAC-02** Risk criteria and appetite approved *(Pass)* — Completed during Q2 ISO 27005 workshop.

#### Area 2: Identification (`RAI`) (3/3 · 100%)
*Objective:* Assets, threats and vulnerabilities are identified.

- ✅ **RAI-01** Critical assets identified and valued *(Pass)* — Completed during Q2 ISO 27005 workshop.
- ✅ **RAI-02** Threats identified from a recognized catalog *(Pass)* — Completed during Q2 ISO 27005 workshop.
- ✅ **RAI-03** Vulnerabilities and existing controls considered *(Pass)* — Completed during Q2 ISO 27005 workshop.

#### Area 3: Analysis and Evaluation (`RAE`) (2/2 · 100%)
*Objective:* Risks are scored consistently and compared to appetite.

- ✅ **RAE-01** Inherent and residual risk scored *(Pass)* — Completed during Q2 ISO 27005 workshop.
- ✅ **RAE-02** Risks above appetite escalated *(Pass)* — Completed during Q2 ISO 27005 workshop.

#### Area 4: Treatment and Monitoring (`RAT`) (2/2 · 100%)
*Objective:* Each risk has an owner, a decision and a follow-up.

- ⚠️ **RAT-01** Treatment decisions recorded *(Partial)* — Mitigation roadmap funded for R-001 and R-002; KMS rotation workstream in progress.
- ✅ **RAT-02** Review cycle defined *(Pass)* — Completed during Q2 ISO 27005 workshop.

## Audit Summary

Total reportable findings: **1** (**1** open) — **Low:** 0 (0 open) · **Medium:** 0 (0 open) · **High:** 1 (1 open) · **Critical:** 0 (0 open)

### Most Critical Vulnerabilities

- **RF-001 — Cross-region backup bucket shares administrative IAM boundary with primary production account** (High, Score 15 [3×5], Status: Open): Compromise of primary AWS account root/admin role could delete or re-encrypt disaster-recovery snapshots.

### Key Recommendations

1. **RF-001:** Migrate DR backups to isolated AWS account with Object Lock Compliance mode and separate quorum approval.

### Risk Assessment Matrix (Open Findings, 5×5)

| Likelihood \\ Impact | 1 — Negligible | 2 — Minor | 3 — Moderate | 4 — Major | 5 — Critical |
| --- | ---: | ---: | ---: | ---: | ---: |
| **5 — Almost certain** | 0 | 0 | 0 | 0 | 0 |
| **4 — Likely** | 0 | 0 | 0 | 0 | 0 |
| **3 — Possible** | 0 | 0 | 0 | 0 | 1 |
| **2 — Unlikely** | 0 | 0 | 0 | 0 | 0 |
| **1 — Rare** | 0 | 0 | 0 | 0 | 0 |

### Findings Register

| Code | Title | Area | Risk (L×I) | CVSS 4.0 | Status | Linked Items |
| --- | --- | --- | --- | --- | --- | --- |
| `RF-001` | Cross-region backup bucket shares administrative IAM boundary with primary production account | `RAT` | **High** (15: 3×5) | — | Open | RAT-01 |

## Next Steps

### Remediation Action Plan

| Action | Linked Findings | Responsible Party | Timeline (Due Date) | Required Resources | Status |
| --- | --- | --- | --- | --- | --- |
| Isolate DR backup account with S3 Object Lock Compliance mode — Mitigation action generated from risk R-001. | RF-001 | Thomas Weber (Cloud Architecture Lead) | 13 May 2026, 14:00 UTC | Cloud Platform Squad + EUR 4,500/yr dedicated DR account budget | In Progress |

### Follow-Up Audit Schedule

| Follow-Up Type | Proposed Date | Targets |
| --- | --- | --- |
| Remediation Re-Test | 20 May 2026, 14:00 UTC | Acme Core Platform & Cloud Operations |
| Periodic Full Re-Audit | 13 April 2027, 14:00 UTC | Acme Core Platform & Cloud Operations |

## Appendix

### Scope & Testing Window

- **In Scope:** Production SaaS databases, backup vault, CI/CD control plane, and key SaaS vendors
- **Out of Scope:** Office Wi-Fi guest network
- **Testing Window:** 1 April 2026, 00:00 UTC to 12 April 2026, 00:00 UTC

### Engagement Authorization

- **Authorized By:** Maya Lin (Chief Information Security Officer)
- **Authorization Date:** 30 March 2026
- **Signed Authorization Document:** Not attached

### Methodology, Tools & Templates

- **Methodology:** ISO/IEC 27005
- **Tools Used:** None listed
- **Templates Used:** Security Risk Assessment (`risk-assessment` v1)

### Evidence Index

_No public evidence files indexed in this report._

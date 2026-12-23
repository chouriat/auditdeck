🔒 **Compliance Audit Report: SOC 2 Trust Services Criteria (2017, revised points of focus 2022) for PayFlow Processing Ltd**

## Engagement Overview

- **Organization:** Acme Corp
- **Audit ID:** `audit-vendor-003`
- **Audit Party:** Second-Party (Supplier / Partner)
- **Objectives:** Compliance *(Primary)*
- **Auditee:** PayFlow Processing Ltd
- **Targets:** PayFlow Hosted Checkout Operations (Organization, production)
- **Report Audience:** The requesting customer; a findings extract goes to the supplier
- **Lead Auditor:** Amira Haddad
- **Audit Team:** Amira Haddad
- **Contract / Program Reference:** MSA-2025-PF-019 / DPA Annex B
- **Publication Timestamp:** 12 April 2026, 12:00 UTC

## Contractual & Supplier Requirements

- **Contract / Program Reference:** MSA-2025-PF-019 / DPA Annex B
- **Data Categories Shared:** Customer billing contact details, Tokenized payment references, Webhook transaction metadata

| Contractual Requirement | Status | Notes |
| --- | --- | --- |
| 24-hour critical security incident notification | Met | Verified in incident runbook IR-02 and DPA §8.1. |
| Annual SOC 2 Type II report with clean bridge letter | Met | Unqualified SOC 2 Type II report covering Jan–Dec 2025 reviewed. |
| 14-day remediation SLA for Critical and High vulnerabilities | Not Met | Container rebuild cadence is currently 30–45 days (see VF-001). |

## Control Conformity Table

### SOC 2 Trust Services Criteria (2017, revised points of focus 2022) (`SOC2`)

| Control ID | Control Title | Derived Status | Override | Effective Status | Mapped Items | Justification |
| --- | --- | --- | --- | --- | --- | --- |
| `CC1.4` | Commitment to competence (hiring and training) | Not Covered by This Audit | — | **Not Covered by This Audit** | — | — |
| `CC2.2` | Internal communication of security responsibilities | Not Covered by This Audit | — | **Not Covered by This Audit** | — | — |
| `CC3.2` | Identification and analysis of risks | Not Covered by This Audit | — | **Not Covered by This Audit** | — | — |
| `CC3.4` | Assessment of changes that affect controls | Not Covered by This Audit | — | **Not Covered by This Audit** | — | — |
| `CC4.1` | Ongoing and separate evaluations of controls | Not Covered by This Audit | — | **Not Covered by This Audit** | — | — |
| `CC5.3` | Policies and procedures deployed | Not Covered by This Audit | — | **Not Covered by This Audit** | — | — |
| `CC6.1` | Logical access security | Met | — | **Met** | VSC-01 | — |
| `CC6.2` | User registration and authorization | Not Covered by This Audit | — | **Not Covered by This Audit** | — | — |
| `CC6.3` | Role-based access, review and removal | Not Covered by This Audit | — | **Not Covered by This Audit** | — | — |
| `CC6.7` | Protection of data in transmission | Met | — | **Met** | VSC-02 | — |
| `CC7.1` | Detection of configuration changes and vulnerabilities | Not Met | — | **Not Met** | VSC-03 | — |
| `CC7.2` | Monitoring for anomalies | Met | — | **Met** | VSC-04 | — |
| `CC7.3` | Evaluation of security events | Not Covered by This Audit | — | **Not Covered by This Audit** | — | — |
| `CC7.4` | Incident response | Not Covered by This Audit | — | **Not Covered by This Audit** | — | — |
| `CC7.5` | Recovery from incidents | Not Covered by This Audit | — | **Not Covered by This Audit** | — | — |
| `CC8.1` | Change management | Not Covered by This Audit | — | **Not Covered by This Audit** | — | — |
| `CC9.2` | Vendor and business partner risk management | Partially Met | — | **Partially Met** | VCT-03 | — |
| `A1.2` | Backup and recovery infrastructure | Met | — | **Met** | VIR-02 | — |
| `A1.3` | Recovery plan testing | Not Covered by This Audit | — | **Not Covered by This Audit** | — | — |

## Compliance Framework Coverage

| Framework | In Scope | Assessed | Met | Partially Met | Not Met | Not Assessed | Not Covered | Coverage |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SOC 2 Trust Services Criteria (2017, revised points of focus 2022) (`SOC2`) | 19 | 6 | 4 | 1 | 1 | 0 | 13 | **32.0%** |

## Audit Checklists

Overall checklist completion: **11/11 (100%)**

### Template: Vendor Security Assessment (`vendor-security-assessment` v1) — 11/11 (100%)

#### Area 1: Contract and Data Handling (`VCT`) (3/3 · 100%)
*Objective:* The supplier's obligations are clear and the data it holds is known.

- ✅ **VCT-01** Data processed by the supplier is documented *(Pass)* — Verified via supplier questionnaire and SOC 2 bridge letter.
- ✅ **VCT-02** Contract includes security, breach notification and audit rights *(Pass)* — Verified via supplier questionnaire and SOC 2 bridge letter.
- ⚠️ **VCT-03** Sub-processors disclosed and controlled *(Partial)* — Fourth-party sub-processor register missing region column for analytics provider.

#### Area 2: Certifications and Independent Assurance (`VCR`) (2/2 · 100%)
*Objective:* Rely on independent evidence where it exists and is in scope.

- ✅ **VCR-01** Current certifications or attestation reports reviewed *(Pass)* — Verified via supplier questionnaire and SOC 2 bridge letter.
- ✅ **VCR-02** Recent independent penetration test *(Pass)* — Verified via supplier questionnaire and SOC 2 bridge letter.

#### Area 3: Security Controls (`VSC`) (4/4 · 100%)
*Objective:* The supplier's baseline controls protect the customer's data.

- ✅ **VSC-01** Access to customer data is restricted and protected by MFA *(Pass)* — Verified via supplier questionnaire and SOC 2 bridge letter.
- ✅ **VSC-02** Encryption in transit and at rest *(Pass)* — Verified via supplier questionnaire and SOC 2 bridge letter.
- ❌ **VSC-03** Vulnerability and patch management *(Fail)* — Container base image rebuild SLA is 45 days instead of contractual 14 days.
- ✅ **VSC-04** Logging and monitoring of access to customer data *(Pass)* — Verified via supplier questionnaire and SOC 2 bridge letter.

#### Area 4: Incidents and Continuity (`VIR`) (2/2 · 100%)
*Objective:* The supplier tells you quickly about incidents and keeps the service running.

- ✅ **VIR-01** Breach notification within the contractual deadline *(Pass)* — Verified via supplier questionnaire and SOC 2 bridge letter.
- ✅ **VIR-02** Backup, recovery and exit plan *(Pass)* — Verified via supplier questionnaire and SOC 2 bridge letter.

## Supplier Corrective Action Plans (CAP)

CAP Submission Window: **30 days from report publication**

| Finding | Planned Action | Responsible Owner | Target Date | Decision | Review Comment |
| --- | --- | --- | --- | --- | --- |
| `VF-001` Supplier container patching cadence exceeds 14-day DPA requirement | Migrate webhook worker builds to automated weekly GitHub Actions image pipeline with Trivy gate. | Priya Nair | 10 May 2026 | **Accepted** | Accepted; re-test scheduled for 2026-05-17. |
| `VF-002` Incomplete data-residency column in sub-processor inventory | Add AWS/GCP region and SCC status columns to trust center table. | Daniel Okafor (PayFlow Privacy Counsel) | 28 April 2026 | **Pending Review** | — |

## Client Evidence Request Status

Summary: **2** total (**1** accepted, **0** provided, **1** pending, **0** rejected)

| Evidence Request | Mapped Controls | Requested From | Due Date | Status |
| --- | --- | --- | --- | --- |
| 2025 SOC 2 Type II report & Q1 2026 bridge letter | SOC2/CC6.1, SOC2/CC6.7 | Priya Nair | 3 April 2026 | Accepted |
| Updated sub-processor register with hosting regions | SOC2/CC9.2 | PayFlow Legal | 14 April 2026 | Requested |

## Audit Summary

Total reportable findings: **2** (**2** open) — **Low:** 1 (1 open) · **Medium:** 0 (0 open) · **High:** 1 (1 open) · **Critical:** 0 (0 open)

### Most Critical Vulnerabilities

- **VF-001 — Supplier container patching cadence exceeds 14-day DPA requirement** (High, Score 12 [3×4], Status: In Remediation): PayFlow rebuilds payment webhook worker images monthly rather than within 14 days for High CVEs as stipulated in DPA Annex B §4.3.
- **VF-002 — Incomplete data-residency column in sub-processor inventory** (Low, Score 4 [2×2], Status: Open): Sub-processor disclosure table lists all sub-processors but omits hosting region for telemetry vendor.

### Key Recommendations

1. **VF-001:** Enable automated weekly base-image rebuilds and emergency 7-day rebuild pipeline for Critical/High CVEs.
2. **VF-002:** Publish hosting region and transfer mechanism for all listed sub-processors and notify customer contacts.

### Risk Assessment Matrix (Open Findings, 5×5)

| Likelihood \\ Impact | 1 — Negligible | 2 — Minor | 3 — Moderate | 4 — Major | 5 — Critical |
| --- | ---: | ---: | ---: | ---: | ---: |
| **5 — Almost certain** | 0 | 0 | 0 | 0 | 0 |
| **4 — Likely** | 0 | 0 | 0 | 0 | 0 |
| **3 — Possible** | 0 | 0 | 0 | 1 | 0 |
| **2 — Unlikely** | 0 | 1 | 0 | 0 | 0 |
| **1 — Rare** | 0 | 0 | 0 | 0 | 0 |

### Findings Register

| Code | Title | Area | Risk (L×I) | CVSS 4.0 | Status | Linked Items |
| --- | --- | --- | --- | --- | --- | --- |
| `VF-001` | Supplier container patching cadence exceeds 14-day DPA requirement | `VSC` | **High** (12: 3×4) | — | In Remediation | VSC-03 |
| `VF-002` | Incomplete data-residency column in sub-processor inventory | `VCT` | **Low** (4: 2×2) | — | Open | VCT-03 |

## Next Steps

### Remediation Action Plan

| Action | Linked Findings | Responsible Party | Timeline (Due Date) | Required Resources | Status |
| --- | --- | --- | --- | --- | --- |
| Switch payment webhook workers to weekly automated image rebuilds — Created from accepted supplier Corrective Action Plan. | VF-001 | Priya Nair (VP Engineering, PayFlow) | 10 May 2026 | PayFlow DevSecOps Team | In Progress |

### Follow-Up Audit Schedule

| Follow-Up Type | Proposed Date | Targets |
| --- | --- | --- |
| Remediation Re-Test | 17 May 2026, 00:00 UTC | PayFlow Hosted Checkout Operations |
| Periodic Full Re-Audit | 12 April 2027, 12:00 UTC | PayFlow Hosted Checkout Operations |

## Appendix

### Scope & Testing Window

- **In Scope:** PayFlow hosted checkout service and webhook delivery pipeline
- **Out of Scope:** PayFlow POS hardware terminal division
- **Testing Window:** 1 April 2026, 00:00 UTC to 11 April 2026, 00:00 UTC

### Engagement Authorization

- **Authorized By:** Priya Nair (VP Engineering, PayFlow Processing Ltd)
- **Authorization Date:** 25 March 2026
- **Signed Authorization Document:** On file (`ev-ven-nda`)

### Methodology, Tools & Templates

- **Methodology:** Acme Third-Party Risk Management Standard v3.0
- **Tools Used:** AuditDeck Vendor Portal
- **Templates Used:** Vendor Security Assessment (`vendor-security-assessment` v1)

### Evidence Index

| Evidence ID | File Name | Content Type | Size | SHA-256 | Linked Item / Finding | Uploaded |
| --- | --- | --- | ---: | --- | --- | --- |
| `ev-ven-nda` | payflow-audit-consent-2026.pdf | `application/pdf` | 125.5 KB | `cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc` | — | 25 March 2026, 09:15 UTC |

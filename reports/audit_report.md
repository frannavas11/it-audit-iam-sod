# ITGC IAM & SoD Automated Audit Report

- **Generated (UTC):** `2026-12-23T02:01:42Z`
- **Database:** `data/audit_demo.db`
- **Controls Tested:** 4
- **Controls Failed:** 4 / 4
- **Total Findings:** 8

## Executive Summary

| Severity | Findings |
| --- | ---: |
| CRITICAL | 4 |
| HIGH | 2 |
| MEDIUM | 2 |
| **Total** | **8** |

### Control Results Overview

| Control ID | Control Name | Severity | Status | Findings | SQL Check |
| --- | --- | --- | --- | ---: | --- |
| `ITGC-IAM-01` | Terminated Employees with Active Accounts (Orphan Accounts) | **CRITICAL** | `FAIL` | 2 | `sql/checks/01_orphan_accounts.sql` |
| `ITGC-SOD-01` | Segregation of Duties (SoD) Conflicts | **CRITICAL** | `FAIL` | 2 | `sql/checks/02_sod_conflicts.sql` |
| `ITGC-IAM-03` | Self-Approved Access Requests | **HIGH** | `FAIL` | 2 | `sql/checks/04_self_approved_requests.sql` |
| `ITGC-IAM-02` | Dormant Active Accounts (>90 Days Inactive) | **MEDIUM** | `FAIL` | 2 | `sql/checks/03_inactive_accounts.sql` |

## Detailed Findings & Remediation

### ITGC-IAM-01 — Terminated Employees with Active Accounts (Orphan Accounts)

- **Severity:** **CRITICAL**
- **Status:** `FAIL` (2 finding(s))
- **Reference:** SOX ITGC / ISO 27001 A.9.2.6
- **Objective:** Detects active system accounts belonging to employees marked as TERMINATED in the authoritative HR directory.

| user_id | username | full_name | department | hr_status | termination_date | last_login_date | days_since_termination |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 110 | rsilva | Ricardo Silva | Finance | TERMINATED | 2026-11-25 | 2026-11-23 | 28 |
| 111 | nvega | Natalia Vega | Engineering | TERMINATED | 2026-12-08 | 2026-12-07 | 15 |

**Recommended Remediation:** Immediately disable the affected accounts, revoke active sessions/tokens, review post-termination access logs for unauthorized activity, and automate HR-to-IAM deprovisioning triggers (SLA <= 24h).

### ITGC-SOD-01 — Segregation of Duties (SoD) Conflicts

- **Severity:** **CRITICAL**
- **Status:** `FAIL` (2 finding(s))
- **Reference:** SOX ITGC / COBIT DSS05.04
- **Objective:** Detects active users assigned mutually incompatible roles across Procure-to-Pay and Change Management processes.

| user_id | username | full_name | department | conflict_rule | business_process | conflicting_roles |
| --- | --- | --- | --- | --- | --- | --- |
| 113 | fbenitez | Florencia Benitez | Engineering | CHG_CODE_DEPLOY | Change Management | DEPLOY_PROD + APPROVE_PR |
| 112 | gnavarro | Gabriel Navarro | Finance | P2P_VENDOR_PAYMENT | Procure-to-Pay | CREATE_VENDOR + APPROVE_PAYMENT |

**Recommended Remediation:** Remove one of the conflicting roles from each user to restore segregation of duties, enforce preventive SoD checks in the access request workflow, and perform a retroactive review of transactions executed during the conflict window.

### ITGC-IAM-03 — Self-Approved Access Requests

- **Severity:** **HIGH**
- **Status:** `FAIL` (2 finding(s))
- **Reference:** SOX ITGC / NIST AC-5
- **Objective:** Identifies access provisioning requests where the requester and approver are the same identity.

| request_id | target_username | target_full_name | department | role_name | requested_by | approved_by | approved_at |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 8 | fbenitez | Florencia Benitez | Engineering | DEPLOY_PROD | fbenitez | fbenitez | 2026-12-01 02:01:41 |
| 7 | gnavarro | Gabriel Navarro | Finance | APPROVE_PAYMENT | gnavarro | gnavarro | 2026-11-13 02:01:41 |

**Recommended Remediation:** Enforce technical workflow controls that block self-approval, require independent manager or system owner sign-off, and revalidate all entitlements granted through self-approved tickets.

### ITGC-IAM-02 — Dormant Active Accounts (>90 Days Inactive)

- **Severity:** **MEDIUM**
- **Status:** `FAIL` (2 finding(s))
- **Reference:** ISO 27001 A.9.2.5 / CIS Control 5.3
- **Objective:** Identifies active accounts with no recorded authentication for more than 90 days.

| user_id | username | full_name | department | last_login_date | created_at | days_inactive |
| --- | --- | --- | --- | --- | --- | --- |
| 115 | cduarte | Carolina Duarte | IT Operations | 2026-07-08 | 2025-10-29 | 168 |
| 114 | mortiz | Mariano Ortiz | Procurement | 2026-08-21 | 2026-01-07 | 124 |

**Recommended Remediation:** Suspend dormant accounts pending manager confirmation, disable accounts no longer required for job duties, and schedule automated 90-day inactivity lockouts.

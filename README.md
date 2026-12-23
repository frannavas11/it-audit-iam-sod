# it-audit-iam-sod

Automated **IT General Controls (ITGC)** audit tool focused on **Identity & Access Management (IAM)**, user lifecycle hygiene, and **Segregation of Duties (SoD)** — built with **Python 3 (stdlib only)**, **SQLite**, and standalone **pure SQL** control checks.

## Problem Solved

Manual access reviews and spreadsheet-based user reconciliations are error-prone and difficult to reproduce during SOX, ISO 27001, or internal IT audits. This tool automates continuous control testing by reconciling HR authoritative records, system accounts, assigned roles, and access approval logs using transparent, version-controlled SQL queries, and outputs both machine-readable (`JSON`) and executive-ready (`Markdown`) audit reports.

## Controls Covered

| Control ID | Control Name | Severity | Framework Reference | SQL Query |
| :--- | :--- | :--- | :--- | :--- |
| `ITGC-IAM-01` | Terminated Employees with Active Accounts (Orphan Accounts) | **CRITICAL** | SOX ITGC / ISO 27001 A.9.2.6 | [`sql/checks/01_orphan_accounts.sql`](sql/checks/01_orphan_accounts.sql) |
| `ITGC-SOD-01` | Segregation of Duties (SoD) Conflicts (`CREATE_VENDOR` + `APPROVE_PAYMENT`, `DEPLOY_PROD` + `APPROVE_PR`) | **CRITICAL** | SOX ITGC / COBIT DSS05.04 | [`sql/checks/02_sod_conflicts.sql`](sql/checks/02_sod_conflicts.sql) |
| `ITGC-IAM-03` | Self-Approved Access Requests (`requested_by = approved_by`) | **HIGH** | SOX ITGC / NIST AC-5 | [`sql/checks/04_self_approved_requests.sql`](sql/checks/04_self_approved_requests.sql) |
| `ITGC-IAM-02` | Dormant Active Accounts (>90 Days Inactive) | **MEDIUM** | ISO 27001 A.9.2.5 / CIS 5.3 | [`sql/checks/03_inactive_accounts.sql`](sql/checks/03_inactive_accounts.sql) |

## Project Structure

```text
it-audit-iam-sod/
├── sql/
│   ├── schema.sql                       # Relational schema (HR, users, roles, access requests)
│   ├── seed.sql                         # Realistic dataset (15 users) with intentional findings & clean controls
│   └── checks/
│       ├── 01_orphan_accounts.sql       # ITGC-IAM-01
│       ├── 02_sod_conflicts.sql         # ITGC-SOD-01
│       ├── 03_inactive_accounts.sql     # ITGC-IAM-02
│       └── 04_self_approved_requests.sql# ITGC-IAM-03
├── src/
│   └── audit_runner.py                  # Idempotent DB loader, SQL check executor, JSON & MD report generator
├── tests/
│   └── test_audit_checks.py             # Automated test suite (validates exact findings & zero false positives)
├── data/                                # Generated SQLite database (audit_demo.db)
└── reports/                             # Generated audit_report.json & audit_report.md
```

## Quickstart (Zero External Dependencies)

Requires **Python 3.10+** (no `pip install` or database server needed).

```bash
# 1. Initialize SQLite demo DB, run all 4 SQL audit checks, and generate reports/
python src/audit_runner.py

# 2. Run automated unit tests to verify control accuracy and zero false positives
python -m unittest discover -s tests -v
```

*(If `pytest` is installed in your environment, `pytest -v` also runs the full suite.)*

## Sample Output (`reports/audit_report.md`)

```markdown
### ITGC-SOD-01 — Segregation of Duties (SoD) Conflicts

- **Severity:** **CRITICAL**
- **Status:** `FAIL` (2 finding(s))
- **Reference:** SOX ITGC / COBIT DSS05.04

| user_id | username | full_name | department | conflict_rule | business_process | conflicting_roles |
| --- | --- | --- | --- | --- | --- | --- |
| 113 | fbenitez | Florencia Benitez | Engineering | CHG_CODE_DEPLOY | Change Management | DEPLOY_PROD + APPROVE_PR |
| 112 | gnavarro | Gabriel Navarro | Finance | P2P_VENDOR_PAYMENT | Procure-to-Pay | CREATE_VENDOR + APPROVE_PAYMENT |

**Recommended Remediation:** Remove one of the conflicting roles from each user to restore segregation of duties, enforce preventive SoD checks in the access request workflow, and perform a retroactive review of transactions executed during the conflict window.
```

## Design Highlights

- **Pure SQL Controls:** Every control check lives in its own `.sql` file with clear audit metadata so auditors and engineers can inspect, peer-review, and defend the exact logic without digging through ORM code.
- **Time-Resilient Seed Data:** `sql/seed.sql` uses relative SQLite date offsets (`date('now', '-N days')`), ensuring the >90-day inactivity check and tests remain deterministic regardless of when the repo is cloned.
- **False-Positive Protection:** Seed data includes properly offboarded employees (`is_active = 0`) holding historical conflicting roles and >90-day-old logins, explicitly tested to confirm disabled accounts do not trigger noise.

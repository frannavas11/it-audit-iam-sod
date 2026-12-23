#!/usr/bin/env python3
"""Automated ITGC IAM & Segregation of Duties (SoD) Audit Runner.

Initializes a local SQLite database from sql/schema.sql and sql/seed.sql,
executes standalone SQL audit checks in sql/checks/, classifies findings by
severity and ITGC control reference, and generates both JSON and Markdown
audit reports in reports/.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SQL_DIR = PROJECT_ROOT / "sql"
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "audit_demo.db"
DEFAULT_REPORTS_DIR = PROJECT_ROOT / "reports"


@dataclass(frozen=True)
class AuditCheck:
    control_id: str
    title: str
    severity: str
    sql_file: str
    framework_ref: str
    description: str
    remediation: str


AUDIT_CHECKS: tuple[AuditCheck, ...] = (
    AuditCheck(
        control_id="ITGC-IAM-01",
        title="Terminated Employees with Active Accounts (Orphan Accounts)",
        severity="CRITICAL",
        sql_file="01_orphan_accounts.sql",
        framework_ref="SOX ITGC / ISO 27001 A.9.2.6",
        description=(
            "Detects active system accounts belonging to employees marked as "
            "TERMINATED in the authoritative HR directory."
        ),
        remediation=(
            "Immediately disable the affected accounts, revoke active sessions/tokens, "
            "review post-termination access logs for unauthorized activity, and "
            "automate HR-to-IAM deprovisioning triggers (SLA <= 24h)."
        ),
    ),
    AuditCheck(
        control_id="ITGC-SOD-01",
        title="Segregation of Duties (SoD) Conflicts",
        severity="CRITICAL",
        sql_file="02_sod_conflicts.sql",
        framework_ref="SOX ITGC / COBIT DSS05.04",
        description=(
            "Detects active users assigned mutually incompatible roles across "
            "Procure-to-Pay and Change Management processes."
        ),
        remediation=(
            "Remove one of the conflicting roles from each user to restore "
            "segregation of duties, enforce preventive SoD checks in the access "
            "request workflow, and perform a retroactive review of transactions "
            "executed during the conflict window."
        ),
    ),
    AuditCheck(
        control_id="ITGC-IAM-03",
        title="Self-Approved Access Requests",
        severity="HIGH",
        sql_file="04_self_approved_requests.sql",
        framework_ref="SOX ITGC / NIST AC-5",
        description=(
            "Identifies access provisioning requests where the requester and "
            "approver are the same identity."
        ),
        remediation=(
            "Enforce technical workflow controls that block self-approval, "
            "require independent manager or system owner sign-off, and revalidate "
            "all entitlements granted through self-approved tickets."
        ),
    ),
    AuditCheck(
        control_id="ITGC-IAM-02",
        title="Dormant Active Accounts (>90 Days Inactive)",
        severity="MEDIUM",
        sql_file="03_inactive_accounts.sql",
        framework_ref="ISO 27001 A.9.2.5 / CIS Control 5.3",
        description=(
            "Identifies active accounts with no recorded authentication for "
            "more than 90 days."
        ),
        remediation=(
            "Suspend dormant accounts pending manager confirmation, disable "
            "accounts no longer required for job duties, and schedule automated "
            "90-day inactivity lockouts."
        ),
    ),
)

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM")


def init_database(db_path: Path, sql_dir: Path = DEFAULT_SQL_DIR) -> sqlite3.Connection:
    """Idempotently initialize and seed the SQLite database."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row

    schema_sql = (sql_dir / "schema.sql").read_text(encoding="utf-8")
    seed_sql = (sql_dir / "seed.sql").read_text(encoding="utf-8")

    conn.executescript(schema_sql)
    conn.executescript(seed_sql)
    conn.commit()
    return conn


def execute_check(
    conn: sqlite3.Connection,
    check: AuditCheck,
    checks_dir: Path,
) -> dict[str, Any]:
    """Execute a single SQL audit check and return structured results."""
    sql_path = checks_dir / check.sql_file
    query = sql_path.read_text(encoding="utf-8")

    cursor = conn.execute(query)
    rows = [dict(row) for row in cursor.fetchall()]

    return {
        "control_id": check.control_id,
        "title": check.title,
        "severity": check.severity,
        "framework_ref": check.framework_ref,
        "sql_file": f"sql/checks/{check.sql_file}",
        "description": check.description,
        "status": "FAIL" if rows else "PASS",
        "finding_count": len(rows),
        "remediation": check.remediation,
        "findings": rows,
    }


def _format_markdown_table(rows: list[dict[str, Any]]) -> str:
    """Render a list of homogeneous dicts as a GitHub-flavored Markdown table."""
    if not rows:
        return "_No exceptions detected._"

    headers = list(rows[0].keys())
    header_line = "| " + " | ".join(headers) + " |"
    separator_line = "| " + " | ".join("---" for _ in headers) + " |"
    body_lines = []
    for row in rows:
        values = [str(row[col]) if row[col] is not None else "NULL" for col in headers]
        body_lines.append("| " + " | ".join(values) + " |")
    return "\n".join([header_line, separator_line, *body_lines])


def generate_markdown_report(report: dict[str, Any]) -> str:
    """Build an executive-ready Markdown audit report from structured results."""
    meta = report["metadata"]
    summary = report["summary"]
    sev = summary["severity_counts"]

    lines: list[str] = [
        "# ITGC IAM & SoD Automated Audit Report",
        "",
        f"- **Generated (UTC):** `{meta['generated_at_utc']}`",
        f"- **Database:** `{meta['database']}`",
        f"- **Controls Tested:** {summary['total_controls_tested']}",
        f"- **Controls Failed:** {summary['controls_with_findings']} / {summary['total_controls_tested']}",
        f"- **Total Findings:** {summary['total_findings']}",
        "",
        "## Executive Summary",
        "",
        "| Severity | Findings |",
        "| --- | ---: |",
        f"| CRITICAL | {sev['CRITICAL']} |",
        f"| HIGH | {sev['HIGH']} |",
        f"| MEDIUM | {sev['MEDIUM']} |",
        f"| **Total** | **{summary['total_findings']}** |",
        "",
        "### Control Results Overview",
        "",
        "| Control ID | Control Name | Severity | Status | Findings | SQL Check |",
        "| --- | --- | --- | --- | ---: | --- |",
    ]

    for ctrl in report["controls"]:
        lines.append(
            f"| `{ctrl['control_id']}` | {ctrl['title']} | **{ctrl['severity']}** "
            f"| `{ctrl['status']}` | {ctrl['finding_count']} | `{ctrl['sql_file']}` |"
        )

    lines.extend(["", "## Detailed Findings & Remediation", ""])

    for ctrl in report["controls"]:
        lines.extend(
            [
                f"### {ctrl['control_id']} — {ctrl['title']}",
                "",
                f"- **Severity:** **{ctrl['severity']}**",
                f"- **Status:** `{ctrl['status']}` ({ctrl['finding_count']} finding(s))",
                f"- **Reference:** {ctrl['framework_ref']}",
                f"- **Objective:** {ctrl['description']}",
                "",
                _format_markdown_table(ctrl["findings"]),
                "",
                f"**Recommended Remediation:** {ctrl['remediation']}",
                "",
            ]
        )

    return "\n".join(lines)


def run_audit(
    db_path: Path = DEFAULT_DB_PATH,
    reports_dir: Path = DEFAULT_REPORTS_DIR,
    sql_dir: Path = DEFAULT_SQL_DIR,
) -> dict[str, Any]:
    """Run the full ITGC audit pipeline and write JSON and Markdown reports."""
    checks_dir = sql_dir / "checks"
    conn = init_database(db_path=db_path, sql_dir=sql_dir)
    try:
        control_results = [
            execute_check(conn=conn, check=check, checks_dir=checks_dir)
            for check in AUDIT_CHECKS
        ]
    finally:
        conn.close()

    severity_counts = {level: 0 for level in SEVERITY_ORDER}
    for ctrl in control_results:
        severity_counts[ctrl["severity"]] += ctrl["finding_count"]

    total_findings = sum(ctrl["finding_count"] for ctrl in control_results)
    controls_with_findings = sum(1 for ctrl in control_results if ctrl["finding_count"] > 0)

    try:
        db_display = str(db_path.relative_to(PROJECT_ROOT)).replace("\\", "/")
    except ValueError:
        db_display = str(db_path)

    report: dict[str, Any] = {
        "metadata": {
            "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "database": db_display,
            "engine": "SQLite (Python stdlib)",
        },
        "summary": {
            "total_controls_tested": len(control_results),
            "controls_with_findings": controls_with_findings,
            "total_findings": total_findings,
            "severity_counts": severity_counts,
        },
        "controls": control_results,
    }

    reports_dir.mkdir(parents=True, exist_ok=True)
    json_path = reports_dir / "audit_report.json"
    md_path = reports_dir / "audit_report.md"

    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(generate_markdown_report(report), encoding="utf-8")

    return report


def main() -> None:
    report = run_audit()
    summary = report["summary"]
    sev = summary["severity_counts"]
    print(
        f"Audit completed: {summary['total_findings']} findings across "
        f"{summary['controls_with_findings']}/{summary['total_controls_tested']} controls "
        f"(CRITICAL={sev['CRITICAL']}, HIGH={sev['HIGH']}, MEDIUM={sev['MEDIUM']})."
    )
    print(f"Reports written to: {DEFAULT_REPORTS_DIR}")


if __name__ == "__main__":
    main()

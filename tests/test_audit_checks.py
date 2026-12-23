"""Automated tests for ITGC IAM & SoD SQL checks and audit report generation."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.audit_runner import (  # noqa: E402
    AUDIT_CHECKS,
    DEFAULT_SQL_DIR,
    execute_check,
    init_database,
    run_audit,
)

CHECKS_BY_ID = {check.control_id: check for check in AUDIT_CHECKS}
CLEAN_ACTIVE_USERS = {
    "alopez",
    "mgarcia",
    "sfernandez",
    "dromero",
    "vtorres",
    "jcastro",
    "cmendez",
}
PROPERLY_OFFBOARDED_USERS = {"lherrera", "pmorales"}


class TestITGCAuditChecks(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmpdir.name)
        self.db_path = self.tmp_path / "test_audit.db"
        self.conn = init_database(self.db_path, DEFAULT_SQL_DIR)
        self.checks_dir = DEFAULT_SQL_DIR / "checks"

    def tearDown(self) -> None:
        self.conn.close()
        self._tmpdir.cleanup()

    def test_database_init_is_idempotent(self) -> None:
        """Re-initializing the same database file should reset cleanly with no duplicates."""
        self.conn.close()
        self.conn = init_database(self.db_path, DEFAULT_SQL_DIR)

        emp_count = self.conn.execute("SELECT COUNT(*) FROM hr_employees").fetchone()[0]
        user_count = self.conn.execute("SELECT COUNT(*) FROM sys_users").fetchone()[0]
        self.assertEqual(emp_count, 15)
        self.assertEqual(user_count, 15)

    def test_01_orphan_accounts(self) -> None:
        result = execute_check(self.conn, CHECKS_BY_ID["ITGC-IAM-01"], self.checks_dir)
        flagged = {row["username"] for row in result["findings"]}

        self.assertEqual(flagged, {"rsilva", "nvega"})
        self.assertTrue(flagged.isdisjoint(CLEAN_ACTIVE_USERS))
        self.assertTrue(flagged.isdisjoint(PROPERLY_OFFBOARDED_USERS))
        for row in result["findings"]:
            self.assertEqual(row["hr_status"], "TERMINATED")
            self.assertGreater(row["days_since_termination"], 0)

    def test_02_sod_conflicts(self) -> None:
        result = execute_check(self.conn, CHECKS_BY_ID["ITGC-SOD-01"], self.checks_dir)
        flagged = {
            (row["username"], row["conflict_rule"]) for row in result["findings"]
        }

        self.assertEqual(
            flagged,
            {
                ("gnavarro", "P2P_VENDOR_PAYMENT"),
                ("fbenitez", "CHG_CODE_DEPLOY"),
            },
        )
        flagged_users = {row["username"] for row in result["findings"]}
        # Disabled user lherrera holds historical conflicting roles and must NOT be flagged.
        self.assertNotIn("lherrera", flagged_users)
        self.assertTrue(flagged_users.isdisjoint(CLEAN_ACTIVE_USERS))

    def test_03_inactive_accounts(self) -> None:
        result = execute_check(self.conn, CHECKS_BY_ID["ITGC-IAM-02"], self.checks_dir)
        flagged = {row["username"] for row in result["findings"]}

        self.assertEqual(flagged, {"mortiz", "cduarte"})
        # Disabled user lherrera has an old last_login_date (-120d) and must NOT be flagged.
        self.assertNotIn("lherrera", flagged)
        self.assertTrue(flagged.isdisjoint(CLEAN_ACTIVE_USERS))
        for row in result["findings"]:
            self.assertGreater(row["days_inactive"], 90)

    def test_04_self_approved_requests(self) -> None:
        result = execute_check(self.conn, CHECKS_BY_ID["ITGC-IAM-03"], self.checks_dir)
        flagged_ids = {row["request_id"] for row in result["findings"]}
        flagged_users = {row["target_username"] for row in result["findings"]}

        self.assertEqual(flagged_ids, {7, 8})
        self.assertEqual(flagged_users, {"gnavarro", "fbenitez"})
        for row in result["findings"]:
            self.assertEqual(
                row["requested_by"].strip().lower(),
                row["approved_by"].strip().lower(),
            )

    def test_end_to_end_report_generation(self) -> None:
        reports_dir = self.tmp_path / "reports"
        report = run_audit(
            db_path=self.db_path,
            reports_dir=reports_dir,
            sql_dir=DEFAULT_SQL_DIR,
        )

        self.assertEqual(report["summary"]["total_controls_tested"], 4)
        self.assertEqual(report["summary"]["controls_with_findings"], 4)
        self.assertEqual(report["summary"]["total_findings"], 8)
        self.assertEqual(
            report["summary"]["severity_counts"],
            {"CRITICAL": 4, "HIGH": 2, "MEDIUM": 2},
        )

        json_path = reports_dir / "audit_report.json"
        md_path = reports_dir / "audit_report.md"
        self.assertTrue(json_path.exists())
        self.assertTrue(md_path.exists())

        parsed_json = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(parsed_json["summary"]["total_findings"], 8)

        md_text = md_path.read_text(encoding="utf-8")
        for control_id in ("ITGC-IAM-01", "ITGC-SOD-01", "ITGC-IAM-02", "ITGC-IAM-03"):
            self.assertIn(control_id, md_text)


if __name__ == "__main__":
    unittest.main()

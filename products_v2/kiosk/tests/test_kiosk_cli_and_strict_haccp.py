"""Unit tests for kiosk_cli.py strict fail-closed HACCP auditor & SARIF 2.1.0 CLI."""

from __future__ import annotations

import contextlib
from decimal import Decimal
import io
import json
import pathlib
import sys
import tempfile
import unittest

ROOT_DIR = pathlib.Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from kiosk_cli import (  # type: ignore
    audit_haccp_telemetry,
    build_sarif_report,
    main,
)
from kiosk_haccp_and_restock_optimizer import TempReading  # type: ignore


class TestKioskCliAndStrictHaccp(unittest.TestCase):
    def test_01_safe_continuous_telemetry_passes_with_zero_findings(self) -> None:
        readings = [
            TempReading(0, "chilled", Decimal("3.1")),
            TempReading(10, "chilled", Decimal("3.5")),
            TempReading(20, "chilled", Decimal("3.4")),
            TempReading(0, "frozen", Decimal("-15.0")),
            TempReading(15, "frozen", Decimal("-14.5")),
        ]
        inv = {"TT-WAFFLE-VANILLA-01": 10, "TT-SORBET-BERRY-03": 8}
        res = audit_haccp_telemetry(readings, inv, max_gap_min=15)
        self.assertFalse(res["dispensing_locked"])
        self.assertEqual(res["finding_count"], 0)
        self.assertEqual(res["spoilage_writeoff_usd"], "0.0000")
        self.assertTrue(res["strict_receipt_id"].startswith("KHACCP-STRICT-"))

    def test_02_non_monotonic_timestamp_triggers_haccp_001_lockout(self) -> None:
        readings = [
            TempReading(20, "chilled", Decimal("3.0")),
            TempReading(10, "chilled", Decimal("3.1")),
            TempReading(0, "frozen", Decimal("-15.0")),
        ]
        inv = {"TT-WAFFLE-VANILLA-01": 6, "TT-SORBET-BERRY-03": 4}
        res = audit_haccp_telemetry(readings, inv)
        self.assertTrue(res["dispensing_locked"])
        self.assertEqual(res["locked_zones"], ["chilled"])
        rule_ids = [f["rule_id"] for f in res["findings"]]
        self.assertIn("KIOSK-HACCP-001", rule_ids)
        # 6 * 1.35 = 8.1000 USD; frozen sorbet untouched
        self.assertEqual(res["spoilage_writeoff_usd"], "8.1000")

    def test_03_conflicting_duplicate_timestamp_triggers_haccp_002_lockout(self) -> None:
        readings = [
            TempReading(10, "chilled", Decimal("3.0")),
            TempReading(10, "chilled", Decimal("3.8")),
            TempReading(10, "frozen", Decimal("-14.0")),
        ]
        inv = {"TT-WAFFLE-VANILLA-01": 2}
        res = audit_haccp_telemetry(readings, inv)
        self.assertTrue(res["dispensing_locked"])
        rule_ids = [f["rule_id"] for f in res["findings"]]
        self.assertIn("KIOSK-HACCP-002", rule_ids)
        self.assertEqual(res["spoilage_writeoff_usd"], "2.7000")

    def test_04_missing_zone_telemetry_with_active_inventory_fails_closed_003(self) -> None:
        readings = [TempReading(0, "frozen", Decimal("-15.0"))]
        inv = {"TT-WAFFLE-VANILLA-01": 5, "TT-SORBET-BERRY-03": 5}
        res = audit_haccp_telemetry(readings, inv)
        self.assertTrue(res["dispensing_locked"])
        self.assertEqual(res["locked_zones"], ["chilled"])
        rule_ids = [f["rule_id"] for f in res["findings"]]
        self.assertIn("KIOSK-HACCP-003", rule_ids)
        self.assertEqual(res["spoilage_writeoff_units"], 5)
        self.assertEqual(res["spoilage_writeoff_usd"], "6.7500")

    def test_05_telemetry_blackout_gap_exceeding_limit_triggers_004(self) -> None:
        readings = [
            TempReading(0, "chilled", Decimal("3.0")),
            TempReading(25, "chilled", Decimal("3.2")),
            TempReading(0, "frozen", Decimal("-15.0")),
            TempReading(10, "frozen", Decimal("-15.0")),
        ]
        inv = {"TT-WAFFLE-VANILLA-01": 4}
        res = audit_haccp_telemetry(readings, inv, max_gap_min=15)
        self.assertTrue(res["dispensing_locked"])
        rule_ids = [f["rule_id"] for f in res["findings"]]
        self.assertIn("KIOSK-HACCP-004", rule_ids)
        self.assertEqual(res["zones"]["chilled"]["max_gap_observed_min"], 25)

    def test_06_health_timer_and_instant_breach_emit_005_and_006(self) -> None:
        readings = [
            TempReading(0, "chilled", Decimal("5.0")),
            TempReading(15, "chilled", Decimal("5.2")),
            TempReading(30, "chilled", Decimal("5.1")),
            TempReading(35, "chilled", Decimal("5.0")),
            TempReading(0, "frozen", Decimal("-5.5")),
        ]
        inv = {"TT-WAFFLE-VANILLA-01": 2, "TT-SORBET-BERRY-03": 3}
        res = audit_haccp_telemetry(readings, inv, max_gap_min=15)
        self.assertTrue(res["dispensing_locked"])
        self.assertEqual(sorted(res["locked_zones"]), ["chilled", "frozen"])
        rule_ids = {f["rule_id"] for f in res["findings"]}
        self.assertIn("KIOSK-HACCP-005", rule_ids)
        self.assertIn("KIOSK-HACCP-006", rule_ids)
        # 2*1.35 + 3*1.40 = 2.70 + 4.20 = 6.9000 USD
        self.assertEqual(res["spoilage_writeoff_usd"], "6.9000")

    def test_07_sarif_v210_structure_and_zero_ascii_36(self) -> None:
        readings = [TempReading(0, "chilled", Decimal("9.0"))]
        inv = {"TT-WAFFLE-VANILLA-01": 3}
        audit = audit_haccp_telemetry(readings, inv)
        sarif = build_sarif_report(audit, artifact_uri="sample_telemetry.json")
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "kiosk-haccp-sim")
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 6)
        self.assertEqual(len(run["results"]), 1)
        self.assertEqual(run["results"][0]["ruleId"], "KIOSK-HACCP-006")
        self.assertNotIn(chr(36), json.dumps(sarif))

    def test_08_cli_self_test_and_simulate_exit_zero(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["self-test"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["status"], "PASS")
        self.assertEqual(data["currency"], "USD")

        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc2 = main(["simulate", "--arch", "GANTRY-3AXIS-V1", "--arrivals", "65", "--seed", "20261204"])
        self.assertEqual(rc2, 0)
        sim_data = json.loads(buf2.getvalue())
        self.assertEqual(sim_data["arch_id"], "GANTRY-3AXIS-V1")

    def test_09_cli_haccp_json_and_sarif_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            safe_path = pathlib.Path(tmp) / "safe.json"
            safe_path.write_text(
                json.dumps(
                    {
                        "readings": [
                            {"ts_min": 0, "zone": "chilled", "temp_c": "3.0"},
                            {"ts_min": 10, "zone": "chilled", "temp_c": "3.2"},
                        ],
                        "inventory": {"TT-WAFFLE-VANILLA-01": 5},
                    }
                ),
                encoding="utf-8",
            )
            buf_ok = io.StringIO()
            with contextlib.redirect_stdout(buf_ok):
                rc_ok = main(["haccp", "--input", str(safe_path)])
            self.assertEqual(rc_ok, 0)
            self.assertFalse(json.loads(buf_ok.getvalue())["dispensing_locked"])

            bad_path = pathlib.Path(tmp) / "bad.json"
            bad_path.write_text(
                json.dumps(
                    {
                        "readings": [
                            {"ts_min": 0, "zone": "chilled", "temp_c": "3.0"},
                            {"ts_min": 40, "zone": "chilled", "temp_c": "3.1"},
                        ],
                        "inventory": {"TT-WAFFLE-VANILLA-01": 5},
                    }
                ),
                encoding="utf-8",
            )
            buf_bad = io.StringIO()
            with contextlib.redirect_stdout(buf_bad):
                rc_bad = main(["haccp", "--input", str(bad_path), "--sarif"])
            self.assertEqual(rc_bad, 2)
            sarif = json.loads(buf_bad.getvalue())
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "KIOSK-HACCP-004")

    def test_10_cli_optimize_and_package_files_zero_ascii_36(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["optimize", "--arch", "COBOT-6DOF-V1", "--buffers", "1.0,1.15,1.3"])
        self.assertEqual(rc, 0)
        opt = json.loads(buf.getvalue())
        self.assertEqual(len(opt["grid"]), 3)

        for rel in ("pyproject.toml", "README.md", "src/kiosk_cli.py", "tests/test_kiosk_cli_and_strict_haccp.py"):
            text = (ROOT_DIR / rel).read_text(encoding="utf-8")
            self.assertNotIn(chr(36), text, f"chr(36) found in {rel}")


if __name__ == "__main__":
    unittest.main(verbosity=2)

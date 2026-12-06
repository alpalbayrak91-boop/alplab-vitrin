"""Unit & adversarial tests for Kiosk v1.1.1 CIP Compliance Auditor & 3-Tier TOU Tariff Scheduler."""

from __future__ import annotations

from decimal import Decimal
import json
import pathlib
import sys
import tempfile
import unittest

SRC_DIR = pathlib.Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from kiosk_cip_energy_tariff_scheduler import (  # type: ignore
    CipCycleRecord,
    audit_cip_compliance,
    build_cip_sarif_report,
    optimize_cip_tou_schedule,
)
from kiosk_cli import CLI_VERSION, main as cli_main  # type: ignore


class TestKioskCipAndTouScheduler(unittest.TestCase):
    def test_compliant_cip_records_unlock_dispensing(self) -> None:
        records = [
            CipCycleRecord("FW-01", 0, "full_wash", Decimal("68.0"), 35, Decimal("3.5"), 75),
            CipCycleRecord("HT-01", 1400, "heat_treatment", Decimal("66.2"), 32, Decimal("4.1"), 90),
        ]
        res = audit_cip_compliance(records, current_time_min=2400, heat_treatment_certified=True)
        self.assertFalse(res["dispensing_locked"])
        self.assertEqual(res["violation_count"], 0)
        self.assertTrue(res["cip_receipt_id"].startswith("CIP-"))
        sarif = build_cip_sarif_report(res)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 0)

    def test_cip_001_non_monotonic_timestamp_locks_out(self) -> None:
        records = [
            CipCycleRecord("FW-01", 1000, "full_wash", Decimal("67.0"), 35, Decimal("3.5"), 70),
            CipCycleRecord("HT-BAD", 900, "heat_treatment", Decimal("67.0"), 35, Decimal("3.5"), 70),
        ]
        res = audit_cip_compliance(records, current_time_min=1500)
        self.assertTrue(res["dispensing_locked"])
        rule_ids = {v["rule_id"] for v in res["violations"]}
        self.assertIn("KIOSK-CIP-001", rule_ids)

    def test_cip_002_insufficient_pasteurization_temp_locks_out(self) -> None:
        records = [
            CipCycleRecord("FW-01", 0, "full_wash", Decimal("68.0"), 35, Decimal("3.5"), 70),
            CipCycleRecord("HT-COLD", 1400, "heat_treatment", Decimal("64.9"), 35, Decimal("4.0"), 80),
        ]
        res = audit_cip_compliance(records, current_time_min=2000)
        self.assertTrue(res["dispensing_locked"])
        rule_ids = {v["rule_id"] for v in res["violations"]}
        self.assertIn("KIOSK-CIP-002", rule_ids)
        self.assertIn("KIOSK-CIP-003", rule_ids)

    def test_cip_004_full_wash_overdue_336h_locks_out(self) -> None:
        # Full wash at t=0, heat treatment compliant at 20500, current=21000 (> 336*60=20160 min)
        records = [
            CipCycleRecord("FW-01", 0, "full_wash", Decimal("68.0"), 35, Decimal("3.5"), 70),
            CipCycleRecord("HT-OK", 20500, "heat_treatment", Decimal("66.0"), 30, Decimal("4.5"), 100),
        ]
        res = audit_cip_compliance(records, current_time_min=21000, heat_treatment_certified=True)
        self.assertTrue(res["dispensing_locked"])
        rule_ids = {v["rule_id"] for v in res["violations"]}
        self.assertIn("KIOSK-CIP-004", rule_ids)
        self.assertNotIn("KIOSK-CIP-003", rule_ids)

    def test_cip_005_slow_cooldown_over_120min_locks_out(self) -> None:
        records = [
            CipCycleRecord("FW-01", 0, "full_wash", Decimal("68.0"), 35, Decimal("3.5"), 70),
            CipCycleRecord("HT-SLOW", 1400, "heat_treatment", Decimal("67.0"), 35, Decimal("4.5"), 135),
        ]
        res = audit_cip_compliance(records, current_time_min=1600)
        self.assertTrue(res["dispensing_locked"])
        rule_ids = {v["rule_id"] for v in res["violations"]}
        self.assertIn("KIOSK-CIP-005", rule_ids)

    def test_tou_optimizer_selects_off_peak_and_saves_usd_vs_onpeak18(self) -> None:
        for arch in ("GANTRY-3AXIS-V1", "COBOT-6DOF-V1"):
            for tariff in ("STANDARD_3TIER_TOU", "HIGH_PEAK_MALL_TOU"):
                opt = optimize_cip_tou_schedule(arch_id=arch, tariff_id=tariff, mean_daily_arrivals=Decimal("65"))
                self.assertEqual(opt["hours_evaluated"], 24)
                self.assertEqual(opt["best_schedule"]["start_tariff_tier"], "OFF_PEAK")
                self.assertEqual(Decimal(opt["best_schedule"]["daily_lost_servings"]), Decimal("0.000"))
                self.assertGreater(Decimal(opt["annual_energy_and_demand_savings_vs_onpeak18_usd"]), Decimal("500.0000"))
                self.assertGreater(Decimal(opt["annual_total_savings_vs_onpeak18_usd"]), Decimal("5000.0000"))
                raw = json.dumps(opt, sort_keys=True)
                self.assertNotIn(chr(36), raw)

    def test_cli_cip_tariff_command_and_lockout_exit_code(self) -> None:
        self.assertEqual(CLI_VERSION, "1.1.1")
        rc_opt = cli_main(["cip-tariff", "--arch", "GANTRY-3AXIS-V1", "--tariff", "STANDARD_3TIER_TOU"])
        self.assertEqual(rc_opt, 0)

        with tempfile.TemporaryDirectory() as td:
            bad_log = pathlib.Path(td) / "bad_cip.json"
            bad_log.write_text(
                json.dumps({
                    "current_time_min": 2000,
                    "heat_treatment_certified": True,
                    "records": [
                        {
                            "cycle_id": "HT-FAIL",
                            "timestamp_min": 1500,
                            "cycle_type": "heat_treatment",
                            "peak_temp_c": "60.0",
                            "hold_minutes": 20,
                            "cooldown_end_temp_c": "7.0",
                            "cooldown_minutes": 140,
                        }
                    ],
                }),
                encoding="utf-8",
            )
            rc_lock = cli_main(["cip-tariff", "--audit-input", str(bad_log), "--sarif"])
            self.assertEqual(rc_lock, 2)


if __name__ == "__main__":
    unittest.main()

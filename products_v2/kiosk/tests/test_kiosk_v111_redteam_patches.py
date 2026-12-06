"""Adversarial regression tests for Kiosk v1.1.1 red-team patches (KK-RT-01..06)."""

from __future__ import annotations

import ast
from decimal import Decimal
import pathlib
import subprocess
import sys
import unittest

SRC_DIR = pathlib.Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import kiosk_cip_energy_tariff_scheduler as kk_cip  # type: ignore
import kiosk_haccp_and_restock_optimizer as kk_haccp  # type: ignore


class TestKioskRedTeamPatches(unittest.TestCase):
    def test_kk_rt_01_same_timestamp_duplicate_cip_and_impossible_temp_locked(self) -> None:
        recs = [
            kk_cip.CipCycleRecord("FW-1", 1000, "full_wash", Decimal("68.0"), 35, Decimal("3.5"), 70),
            kk_cip.CipCycleRecord("HT-1", 1000, "heat_treatment", Decimal("68.0"), 35, Decimal("3.5"), 70),
        ]
        res = kk_cip.audit_cip_compliance(recs, current_time_min=1500)
        self.assertTrue(res["dispensing_locked"])
        self.assertIn("KIOSK-CIP-001", {v["rule_id"] for v in res["violations"]})

        recs_phys = [
            kk_cip.CipCycleRecord("FW-1", 0, "full_wash", Decimal("68.0"), 35, Decimal("3.5"), 70),
            kk_cip.CipCycleRecord("HT-BAD", 1000, "heat_treatment", Decimal("2.0"), 35, Decimal("4.5"), 70),
        ]
        res_phys = kk_cip.audit_cip_compliance(recs_phys, current_time_min=1200)
        self.assertTrue(res_phys["dispensing_locked"])
        self.assertIn("KIOSK-CIP-005", {v["rule_id"] for v in res_phys["violations"]})

    def test_kk_rt_02_hot_full_wash_fails_cooldown_and_does_not_reset_clock(self) -> None:
        recs = [
            kk_cip.CipCycleRecord("FW-HOT", 1000, "full_wash", Decimal("20.0"), 0, Decimal("85.0"), 500),
        ]
        res = kk_cip.audit_cip_compliance(recs, current_time_min=1500)
        self.assertTrue(res["dispensing_locked"])
        rule_ids = {v["rule_id"] for v in res["violations"]}
        self.assertIn("KIOSK-CIP-005", rule_ids)
        self.assertIn("KIOSK-CIP-004", rule_ids)
        self.assertIsNone(res["last_valid_full_wash_ts"])
        self.assertIsNone(res["last_valid_heat_ts"])

    def test_kk_rt_03_same_timestamp_haccp_readings_cannot_reset_health_timer(self) -> None:
        readings = [
            kk_haccp.TempReading(0, "chilled", Decimal("7.0")),
            kk_haccp.TempReading(0, "chilled", Decimal("3.0")),
            kk_haccp.TempReading(60, "chilled", Decimal("7.0")),
            kk_haccp.TempReading(0, "frozen", Decimal("-15.0")),
        ]
        inv = {"TT-WAFFLE-VANILLA-01": 10, "TT-SORBET-BERRY-03": 5}
        res = kk_haccp.evaluate_haccp_cold_chain(readings, inv)
        self.assertTrue(res["dispensing_locked"])
        self.assertEqual(res["locked_zones"], ["chilled"])
        self.assertEqual(res["zones"]["chilled"]["cumulative_excursion_min"], 60)
        self.assertIn("HEALTH_TIMER_EXCEEDED", res["zones"]["chilled"]["lockout_reason"])

    def test_kk_rt_04_missing_telemetry_on_stocked_zone_locks_fail_closed(self) -> None:
        readings = [kk_haccp.TempReading(0, "chilled", Decimal("3.0"))]
        inv = {"TT-WAFFLE-VANILLA-01": 10, "TT-SORBET-BERRY-03": 10}
        res = kk_haccp.evaluate_haccp_cold_chain(readings, inv)
        self.assertTrue(res["dispensing_locked"])
        self.assertEqual(res["locked_zones"], ["frozen"])
        self.assertIn("MISSING_ZONE_TELEMETRY_LOCKOUT", res["zones"]["frozen"]["lockout_reason"])
        self.assertEqual(res["spoilage_writeoff_units"], 10)

    def test_kk_rt_05_haccp_module_has_no_ast_assert_and_runs_under_python_O(self) -> None:
        src_text = (SRC_DIR / "kiosk_haccp_and_restock_optimizer.py").read_text(encoding="utf-8")
        tree = ast.parse(src_text)
        assert_nodes = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        self.assertEqual(assert_nodes, [])
        proc = subprocess.run(
            [
                sys.executable,
                "-O",
                "-c",
                (
                    f"import sys; sys.path.insert(0, {str(SRC_DIR)!r}); "
                    "from decimal import Decimal; "
                    "import kiosk_haccp_and_restock_optimizer as m; "
                    "r = m.evaluate_haccp_cold_chain([m.TempReading(0,'chilled',Decimal('3.0'))], {'TT-WAFFLE-VANILLA-01': 2}); "
                    "print(r['haccp_receipt_id'])"
                ),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertTrue(proc.stdout.strip().startswith("KHACCP-"))

    def test_kk_rt_06_blank_or_chr36_profile_and_tariff_id_rejected(self) -> None:
        bad_profile = kk_cip.KioskPowerProfile(
            arch_id="BAD" + chr(36) + "ARCH",
            base_refrigeration_kw=Decimal("0.85"),
            active_actuation_kw=Decimal("0.45"),
            cip_heater_kw=Decimal("2.80"),
            cip_duration_hours=Decimal("1.5"),
            avg_contribution_margin_per_serving_usd=Decimal("3.25"),
        )
        good_tariff = kk_cip.build_default_tariffs()["STANDARD_3TIER_TOU"]
        with self.assertRaises(ValueError):
            kk_cip.evaluate_cip_start_hour(bad_profile, good_tariff, 2)

        good_profile = kk_cip.build_default_power_profiles()["GANTRY-3AXIS-V1"]
        bad_tariff = kk_cip.TouTariffSchedule(
            tariff_id="   ",
            off_peak_usd_per_kwh=Decimal("0.10"),
            mid_peak_usd_per_kwh=Decimal("0.15"),
            on_peak_usd_per_kwh=Decimal("0.25"),
            on_peak_demand_charge_usd_per_kw_month=Decimal("14.0"),
        )
        with self.assertRaises(ValueError):
            kk_cip.evaluate_cip_start_hour(good_profile, bad_tariff, 2)


if __name__ == "__main__":
    unittest.main()

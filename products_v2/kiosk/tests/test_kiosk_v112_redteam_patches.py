"""Adversarial regression tests for Kiosk v1.1.2 red-team patches (KK-RT-07, KK-RT-08, KK-RT-11, KK-RT-12)."""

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
import kiosk_cli  # type: ignore
import kiosk_haccp_and_restock_optimizer as kk_haccp  # type: ignore
import kiosk_queue_spoilage_sim as kk_sim  # type: ignore


class TestKioskV112RedTeamPatches(unittest.TestCase):
    def test_kk_rt_07_duplicate_ts_cannot_mask_excursion_in_strict_haccp(self) -> None:
        readings = [
            kk_haccp.TempReading(0, "chilled", Decimal("6.0")),
            kk_haccp.TempReading(0, "chilled", Decimal("2.0")),
            kk_haccp.TempReading(15, "chilled", Decimal("6.0")),
            kk_haccp.TempReading(15, "chilled", Decimal("2.0")),
            kk_haccp.TempReading(30, "chilled", Decimal("6.0")),
            kk_haccp.TempReading(30, "chilled", Decimal("2.0")),
            kk_haccp.TempReading(45, "chilled", Decimal("2.0")),
            kk_haccp.TempReading(0, "frozen", Decimal("-15.0")),
        ]
        inv = {"TT-WAFFLE-VANILLA-01": 10, "TT-SORBET-BERRY-03": 5}
        res = kiosk_cli.audit_haccp_telemetry(readings, inv, max_gap_min=15)
        self.assertTrue(res["dispensing_locked"])
        self.assertEqual(res["zones"]["chilled"]["cumulative_excursion_min"], 45)
        rule_ids = {f["rule_id"] for f in res["findings"]}
        self.assertIn("KIOSK-HACCP-002", rule_ids)
        self.assertIn("KIOSK-HACCP-005", rule_ids)

    def test_kk_rt_08_zero_ast_assert_across_all_kiosk_src_and_python_O_cli(self) -> None:
        for py_file in sorted(SRC_DIR.glob("*.py")):
            src_text = py_file.read_text(encoding="utf-8")
            self.assertNotIn(chr(36), src_text, f"chr(36) found in {py_file.name}")
            tree = ast.parse(src_text)
            assert_nodes = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
            self.assertEqual(assert_nodes, [], f"ast.Assert found in {py_file.name}")

        proc = subprocess.run(
            [
                sys.executable,
                "-O",
                str(SRC_DIR / "kiosk_cli.py"),
                "self-test",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn('"status": "PASS"', proc.stdout)
        self.assertNotIn(chr(36), proc.stdout)

    def test_kk_rt_11_multi_year_horizon_preserves_year1_and_monthly_averaging(self) -> None:
        arch = kk_sim.build_default_architectures()["GANTRY-3AXIS-V1"]
        menu = kk_sim.build_default_menu()
        sc365 = kk_sim.ScenarioConfig(scenario_id="H365", mean_daily_arrivals=65.0, horizon_days=365, seed=20261204)
        sc730 = kk_sim.ScenarioConfig(scenario_id="H730", mean_daily_arrivals=65.0, horizon_days=730, seed=20261204)

        r365 = kk_sim.simulate_single_year(arch, menu, sc365)
        r730 = kk_sim.simulate_single_year(arch, menu, sc730)

        # Year-1 monthly net profit vector must remain invariant regardless of horizon_days > 365
        self.assertEqual(r730["year1_monthly_net_profit_usd"], r365["year1_monthly_net_profit_usd"])
        dec_730 = Decimal(r730["year1_monthly_net_profit_usd"][11])
        jan_730 = Decimal(r730["year1_monthly_net_profit_usd"][0])
        self.assertLess(abs(dec_730 - jan_730), Decimal("4000.0000"))

        # Average monthly net profit over 730 days must stay within 15% of 365-day monthly average (not 2x inflated)
        avg_365 = Decimal(r365["annual_cashflow_usd"]["avg_monthly_net_profit_usd"])
        avg_730 = Decimal(r730["annual_cashflow_usd"]["avg_monthly_net_profit_usd"])
        ratio = avg_730 / avg_365
        self.assertGreater(ratio, Decimal("0.85"))
        self.assertLess(ratio, Decimal("1.15"))

    def test_kk_rt_12a_unfinished_cip_cycle_locked_fail_closed(self) -> None:
        recs = [
            kk_cip.CipCycleRecord("FW-1", 0, "full_wash", Decimal("68.0"), 35, Decimal("3.5"), 75),
            kk_cip.CipCycleRecord("HT-UNFIN", 1350, "heat_treatment", Decimal("68.0"), 35, Decimal("3.5"), 75),
        ]
        res = kk_cip.audit_cip_compliance(recs, current_time_min=1400, heat_treatment_certified=True)
        self.assertTrue(res["dispensing_locked"])
        self.assertEqual(res["last_valid_heat_ts"], 0)
        msgs = " | ".join(v["message"] for v in res["violations"])
        self.assertIn("Unfinished CIP cycle", msgs)
        self.assertIn("KIOSK-CIP-001", {v["rule_id"] for v in res["violations"]})

    def test_kk_rt_12b_overlapping_cip_cycles_locked_fail_closed(self) -> None:
        recs = [
            kk_cip.CipCycleRecord("FW-1", 0, "full_wash", Decimal("68.0"), 35, Decimal("3.5"), 75),
            kk_cip.CipCycleRecord("HT-OVLP", 50, "heat_treatment", Decimal("68.0"), 35, Decimal("3.5"), 75),
        ]
        res = kk_cip.audit_cip_compliance(recs, current_time_min=500, heat_treatment_certified=True)
        self.assertTrue(res["dispensing_locked"])
        self.assertEqual(res["last_valid_heat_ts"], 0)
        msgs = " | ".join(v["message"] for v in res["violations"])
        self.assertIn("Physically overlapping CIP cycle", msgs)
        self.assertIn("KIOSK-CIP-001", {v["rule_id"] for v in res["violations"]})


if __name__ == "__main__":
    unittest.main()

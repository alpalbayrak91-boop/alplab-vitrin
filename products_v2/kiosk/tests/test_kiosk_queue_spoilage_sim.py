"""Unit tests for KONU-9 Robotic Dessert Kiosk M/G/1 Queue & Spoilage Stress Simulator.

Zero ASCII-36 characters. Minimum 10 deterministic tests.
"""

from __future__ import annotations

from decimal import Decimal
import json
from pathlib import Path
import sys
import unittest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import kiosk_queue_spoilage_sim as sim


class TestKioskQueueSpoilageSim(unittest.TestCase):
    def setUp(self) -> None:
        self.archs = sim.build_default_architectures()
        self.gantry = self.archs["GANTRY-3AXIS-V1"]
        self.cobot = self.archs["COBOT-6DOF-V1"]
        self.menu = sim.build_default_menu()
        self.scenarios = {s.scenario_id: s for s in sim.build_default_scenarios(seed=20261204)}

    def test_01_determinism_same_seed_identical_output(self) -> None:
        r1 = sim.simulate_single_year(self.gantry, self.menu, self.scenarios["BASE_DEMAND"], seed=20261204)
        r2 = sim.simulate_single_year(self.gantry, self.menu, self.scenarios["BASE_DEMAND"], seed=20261204)
        self.assertEqual(r1, r2)

    def test_02_zero_ascii_36_in_code_and_serialized_output(self) -> None:
        src_path = SRC_DIR / "kiosk_queue_spoilage_sim.py"
        test_path = Path(__file__).resolve()
        self.assertNotIn(chr(36), src_path.read_text(encoding="utf-8"))
        self.assertNotIn(chr(36), test_path.read_text(encoding="utf-8"))
        suite = sim.run_full_stress_suite(arch_id="GANTRY-3AXIS-V1", mc_years=5, seed=20261204)
        serialized = json.dumps(suite, sort_keys=True)
        self.assertNotIn(chr(36), serialized)

    def test_03_mg1_pollaczek_khinchine_theory_bounds(self) -> None:
        theory_base = sim.theoretical_mg1_peak_wait_sec(self.gantry, self.scenarios["BASE_DEMAND"])
        self.assertFalse(theory_base["saturated"])
        self.assertGreater(theory_base["peak_utilization_rho"], 0.0)
        self.assertLess(theory_base["peak_utilization_rho"], 1.0)
        self.assertGreater(theory_base["theoretical_wq_sec"], 0.0)

        # Extreme arrival rate should trigger saturation
        extreme = sim.ScenarioConfig(scenario_id="EXTREME", mean_daily_arrivals=400.0)
        theory_ext = sim.theoretical_mg1_peak_wait_sec(self.gantry, extreme)
        self.assertTrue(theory_ext["saturated"])
        self.assertIsNone(theory_ext["theoretical_wq_sec"])

    def test_04_peak_balking_increases_under_heavy_congestion(self) -> None:
        low_sc = sim.ScenarioConfig(scenario_id="LIGHT", mean_daily_arrivals=30.0, seed=77)
        heavy_sc = sim.ScenarioConfig(
            scenario_id="HEAVY",
            mean_daily_arrivals=260.0,
            max_queue_wait_sec=120.0,
            max_queue_length=3,
            seed=77,
        )
        r_low = sim.simulate_single_year(self.gantry, self.menu, low_sc, seed=77)
        r_heavy = sim.simulate_single_year(self.gantry, self.menu, heavy_sc, seed=77)
        low_blk = Decimal(r_low["queue_metrics"]["peak_balking_rate"])
        heavy_blk = Decimal(r_heavy["queue_metrics"]["peak_balking_rate"])
        self.assertGreater(heavy_blk, low_blk)
        self.assertGreater(r_heavy["queue_metrics"]["total_balked_customers"], 0)

    def test_05_cold_chain_spoilage_increases_with_high_buffer_and_excursions(self) -> None:
        tight = sim.ScenarioConfig(
            scenario_id="TIGHT",
            mean_daily_arrivals=50.0,
            restock_buffer_factor=1.05,
            daily_cold_chain_excursion_prob=0.0,
            seed=99,
        )
        excess = sim.ScenarioConfig(
            scenario_id="EXCESS",
            mean_daily_arrivals=50.0,
            restock_buffer_factor=1.80,
            daily_cold_chain_excursion_prob=0.05,
            seed=99,
        )
        r_tight = sim.simulate_single_year(self.gantry, self.menu, tight, seed=99)
        r_excess = sim.simulate_single_year(self.gantry, self.menu, excess, seed=99)
        self.assertGreater(
            Decimal(r_excess["spoilage_metrics"]["total_spoilage_cost_usd"]),
            Decimal(r_tight["spoilage_metrics"]["total_spoilage_cost_usd"]),
        )
        self.assertGreater(r_excess["spoilage_metrics"]["cold_chain_excursion_events"], 0)
        self.assertGreater(r_excess["spoilage_metrics"]["cold_chain_dump_units"], 0)

    def test_06_three_scenario_monotonic_revenue_and_profit(self) -> None:
        r_low = sim.simulate_single_year(self.gantry, self.menu, self.scenarios["LOW_DEMAND"], seed=20261204)
        r_base = sim.simulate_single_year(self.gantry, self.menu, self.scenarios["BASE_DEMAND"], seed=20261204)
        r_high = sim.simulate_single_year(self.gantry, self.menu, self.scenarios["HIGH_DEMAND"], seed=20261204)

        rev_low = Decimal(r_low["annual_cashflow_usd"]["revenue_usd"])
        rev_base = Decimal(r_base["annual_cashflow_usd"]["revenue_usd"])
        rev_high = Decimal(r_high["annual_cashflow_usd"]["revenue_usd"])
        self.assertLess(rev_low, rev_base)
        self.assertLess(rev_base, rev_high)

        prof_low = Decimal(r_low["annual_cashflow_usd"]["annual_net_profit_usd"])
        prof_base = Decimal(r_base["annual_cashflow_usd"]["annual_net_profit_usd"])
        prof_high = Decimal(r_high["annual_cashflow_usd"]["annual_net_profit_usd"])
        self.assertLess(prof_low, prof_base)
        self.assertLess(prof_base, prof_high)

    def test_07_payback_and_breakeven_consistency(self) -> None:
        r_high = sim.simulate_single_year(self.gantry, self.menu, self.scenarios["HIGH_DEMAND"], seed=20261204)
        be = r_high["unit_economics_and_breakeven"]
        self.assertIsNotNone(be["breakeven_monthly_units"])
        self.assertIsNotNone(be["breakeven_daily_units"])
        self.assertGreater(be["breakeven_monthly_units"], 0)
        self.assertIsNotNone(be["payback_months"])
        self.assertTrue(be["payback_reached_within_year1"])
        self.assertLess(Decimal(be["payback_months"]), Decimal("12.0000"))

    def test_08_monte_carlo_percentile_ordering_p5_p50_p95(self) -> None:
        mc = sim.run_monte_carlo_monthly_distribution(
            self.gantry, self.menu, self.scenarios["BASE_DEMAND"], mc_years=10, base_seed=20261204
        )
        self.assertEqual(mc["total_months_sampled"], 120)
        p5 = Decimal(mc["monthly_net_profit_p5_usd"])
        p50 = Decimal(mc["monthly_net_profit_p50_usd"])
        p95 = Decimal(mc["monthly_net_profit_p95_usd"])
        self.assertLessEqual(p5, p50)
        self.assertLessEqual(p50, p95)

    def test_09_decimal_accounting_identity_exact(self) -> None:
        res = sim.simulate_single_year(self.cobot, self.menu, self.scenarios["BASE_DEMAND"], seed=20261204)
        cf = res["annual_cashflow_usd"]
        recomputed = sim.q_usd(
            Decimal(cf["revenue_usd"])
            - Decimal(cf["ingredient_cogs_usd"])
            - Decimal(cf["packaging_usd"])
            - Decimal(cf["payment_fees_usd"])
            - Decimal(cf["spoilage_cost_usd"])
            - Decimal(cf["electricity_usd"])
            - Decimal(cf["fixed_non_elec_opex_usd"])
        )
        self.assertEqual(recomputed, Decimal(cf["annual_net_profit_usd"]))
        self.assertEqual(
            sim.q_usd(Decimal(cf["annual_net_profit_usd"]) - self.cobot.capex_usd),
            Decimal(cf["ending_cumulative_cash_usd"]),
        )

    def test_10_invalid_menu_weights_raise_value_error(self) -> None:
        bad_menu = (self.menu[0],)
        with self.assertRaises(ValueError):
            sim.validate_inputs(self.gantry, bad_menu, self.scenarios["BASE_DEMAND"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

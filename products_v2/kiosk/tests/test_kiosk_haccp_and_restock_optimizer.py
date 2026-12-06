"""Unit tests for kiosk_haccp_and_restock_optimizer.py."""

from __future__ import annotations

from decimal import Decimal
import json
import pathlib
import sys
import unittest

SRC_DIR = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from kiosk_haccp_and_restock_optimizer import (
    TempReading,
    evaluate_haccp_cold_chain,
    optimize_restock_buffer,
)


class TestKioskHaccpAndRestockOptimizer(unittest.TestCase):
    def test_safe_cold_chain_keeps_dispensing_open(self) -> None:
        readings = [
            TempReading(0, "chilled", Decimal("3.2")),
            TempReading(15, "chilled", Decimal("3.8")),
            TempReading(30, "chilled", Decimal("3.5")),
            TempReading(0, "frozen", Decimal("-15.0")),
            TempReading(30, "frozen", Decimal("-14.2")),
        ]
        inv = {
            "TT-WAFFLE-VANILLA-01": 20,
            "TT-SUNDAE-PISTACHIO-02": 15,
            "TT-SORBET-BERRY-03": 10,
            "TT-MOUSSE-HAZELNUT-04": 8,
        }
        res = evaluate_haccp_cold_chain(readings, inv)
        self.assertFalse(res["dispensing_locked"])
        self.assertEqual(res["spoilage_writeoff_units"], 0)
        self.assertEqual(res["spoilage_writeoff_usd"], "0.0000")
        self.assertEqual(json.dumps(res).count(chr(36)), 0)

    def test_chilled_health_timer_over_30_min_locks_and_writes_off_only_chilled(self) -> None:
        readings = [
            TempReading(0, "chilled", Decimal("4.5")),
            TempReading(20, "chilled", Decimal("5.2")),
            TempReading(35, "chilled", Decimal("5.0")),
            TempReading(0, "frozen", Decimal("-14.0")),
            TempReading(35, "frozen", Decimal("-13.5")),
        ]
        inv = {
            "TT-WAFFLE-VANILLA-01": 10,
            "TT-SUNDAE-PISTACHIO-02": 10,
            "TT-SORBET-BERRY-03": 10,
            "TT-MOUSSE-HAZELNUT-04": 10,
        }
        res = evaluate_haccp_cold_chain(readings, inv)
        self.assertTrue(res["dispensing_locked"])
        self.assertEqual(res["locked_zones"], ["chilled"])
        self.assertEqual(res["spoilage_writeoff_units"], 30)
        # 10*(1.35 + 1.65 + 1.78) = 47.8000 USD; frozen sorbet untouched
        self.assertEqual(res["spoilage_writeoff_usd"], "47.8000")

    def test_instant_critical_8c_triggers_immediate_lockout(self) -> None:
        readings = [TempReading(5, "chilled", Decimal("8.1"))]
        inv = {"TT-WAFFLE-VANILLA-01": 4}
        res = evaluate_haccp_cold_chain(readings, inv)
        self.assertTrue(res["dispensing_locked"])
        self.assertIn("CRITICAL_INSTANT_TEMP_BREACH", res["zones"]["chilled"]["lockout_reason"])
        self.assertEqual(res["spoilage_writeoff_usd"], "5.4000")

    def test_restock_buffer_optimizer_gantry_and_cobot(self) -> None:
        g_res = optimize_restock_buffer(arch_id="GANTRY-3AXIS-V1", mean_daily_arrivals=65.0)
        c_res = optimize_restock_buffer(arch_id="COBOT-6DOF-V1", mean_daily_arrivals=65.0)
        self.assertEqual(len(g_res["grid"]), 5)
        self.assertEqual(len(c_res["grid"]), 5)
        self.assertTrue(g_res["optimizer_receipt_id"].startswith("KOPT-"))
        self.assertEqual(json.dumps(g_res).count(chr(36)), 0)
        # Monotone trade-off: higher buffer reduces or keeps stockouts <= lowest buffer
        self.assertGreaterEqual(
            g_res["grid"][0]["total_stockout_events"],
            g_res["grid"][-1]["total_stockout_events"],
        )


if __name__ == "__main__":
    unittest.main()

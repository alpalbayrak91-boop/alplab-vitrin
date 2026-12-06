"""Verifier-First adversarial regression tests for Kiosk hardening (KK-RT-16..19).

Targets:
- KK-RT-16: Zero raw chr(36) leakage in ValueError messages across all 4 kiosk modules.
- KK-RT-17: Physical thermal inversion (cooldown_end_temp_c > peak_temp_c) on full_wash
  must fail closed with KIOSK-CIP-005 and dispensing_locked=True.
- KK-RT-18: Non-sequence / bare-string records or readings and non-mapping inventory must
  fail closed with ValueError (never AttributeError/TypeError).
- KK-RT-19: Version parity across CLI & CIP modules and zero ast.Assert / zero chr(36).
"""

from __future__ import annotations

import ast
from decimal import Decimal
import pathlib
import sys
import unittest

SRC_DIR = pathlib.Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import kiosk_cip_energy_tariff_scheduler as kcip  # type: ignore
import kiosk_cli  # type: ignore
import kiosk_haccp_and_restock_optimizer as khaccp  # type: ignore
import kiosk_queue_spoilage_sim as ksim  # type: ignore


class TestKioskRt16Rt19Hardening(unittest.TestCase):
    def test_01_kk_rt_16_zero_chr36_in_value_errors(self) -> None:
        bad = "BAD" + chr(36) + "TOKEN"
        cases = [
            lambda: kcip.optimize_cip_tou_schedule(arch_id=bad),
            lambda: kcip.optimize_cip_tou_schedule(tariff_id=bad),
            lambda: khaccp.evaluate_haccp_cold_chain(
                [khaccp.TempReading(0, "chilled", Decimal("2.0"))],
                {bad: 1},
            ),
            lambda: khaccp.evaluate_haccp_cold_chain(
                [khaccp.TempReading(0, bad, Decimal("2.0"))],
                {},
            ),
            lambda: khaccp.optimize_restock_buffer(arch_id=bad),
            lambda: ksim.run_full_stress_suite(arch_id=bad, mc_years=1),
            lambda: ksim._require_finite_decimal("10" + chr(36), "test_f"),
            lambda: kiosk_cli.audit_haccp_telemetry(
                [khaccp.TempReading(0, "chilled", Decimal("2.0"))],
                {bad: 1},
            ),
            lambda: kiosk_cli.audit_haccp_telemetry(
                [khaccp.TempReading(0, bad, Decimal("2.0"))],
                {},
            ),
        ]
        for idx, fn in enumerate(cases):
            with self.subTest(case=idx):
                with self.assertRaises(ValueError) as ctx:
                    fn()
                self.assertNotIn(chr(36), str(ctx.exception))

    def test_02_kk_rt_17_full_wash_thermal_inversion_rejected(self) -> None:
        rec_inv = kcip.CipCycleRecord(
            cycle_id="FW-INV-01",
            timestamp_min=100,
            cycle_type="full_wash",
            peak_temp_c=Decimal("2.0"),
            hold_minutes=10,
            cooldown_end_temp_c=Decimal("4.5"),
            cooldown_minutes=15,
        )
        res = kcip.audit_cip_compliance([rec_inv], current_time_min=200, heat_treatment_certified=True)
        self.assertTrue(res["dispensing_locked"])
        rule_ids = [v["rule_id"] for v in res["violations"]]
        self.assertIn("KIOSK-CIP-005", rule_ids)
        self.assertIsNone(res["last_valid_full_wash_ts"])
        self.assertIsNone(res["last_valid_heat_ts"])

    def test_03_kk_rt_18_non_sequence_and_non_mapping_fail_closed(self) -> None:
        with self.assertRaises(ValueError):
            kcip.audit_cip_compliance("abc", 100)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            kcip.audit_cip_compliance(["not-a-record"], 100)  # type: ignore[list-item]
        with self.assertRaises(ValueError):
            khaccp.evaluate_haccp_cold_chain("abc", {})  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            khaccp.evaluate_haccp_cold_chain(
                [khaccp.TempReading(0, "chilled", Decimal("2.0"))],
                [],  # type: ignore[arg-type]
            )
        with self.assertRaises(ValueError):
            kiosk_cli.audit_haccp_telemetry("abc", {})  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            kiosk_cli.audit_haccp_telemetry(
                [khaccp.TempReading(0, "chilled", Decimal("2.0"))],
                [],  # type: ignore[arg-type]
            )

    def test_04_kk_rt_19_version_parity_zero_assert_zero_chr36(self) -> None:
        self.assertEqual(kcip.CIP_MODULE_VERSION, kiosk_cli.CLI_VERSION)
        for py_file in sorted(SRC_DIR.glob("*.py")):
            raw = py_file.read_text(encoding="utf-8")
            self.assertNotIn(chr(36), raw, f"chr(36) found in {py_file.name}")
            tree = ast.parse(raw)
            asserts = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
            self.assertEqual(asserts, [], f"ast.Assert found in {py_file.name}")


if __name__ == "__main__":
    unittest.main(verbosity=2)

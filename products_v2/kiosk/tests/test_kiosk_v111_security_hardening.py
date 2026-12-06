"""Red-team security & compliance hardening tests for Kiosk v1.1.1 (KK-SEC-01..08)."""

from __future__ import annotations

from dataclasses import replace
from decimal import Decimal
import json
import os
import pathlib
import sys
import tempfile
import unittest

ROOT_DIR = pathlib.Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from kiosk_cip_energy_tariff_scheduler import (  # type: ignore
    CIP_MODULE_VERSION,
    CipCycleRecord,
    KioskPowerProfile,
    TouTariffSchedule,
    audit_cip_compliance,
    build_cip_sarif_report,
    build_default_power_profiles,
    build_default_tariffs,
    evaluate_cip_start_hour,
    optimize_cip_tou_schedule,
    sanitize_sarif_uri,
)
from kiosk_cli import (  # type: ignore
    CLI_VERSION,
    MAX_JSON_INPUT_BYTES,
    _load_telemetry_file,
    _read_bounded_json_file,
    audit_haccp_telemetry,
    build_sarif_report,
    main as cli_main,
)
from kiosk_haccp_and_restock_optimizer import (  # type: ignore
    TempReading,
    evaluate_haccp_cold_chain,
    optimize_restock_buffer,
)
from kiosk_queue_spoilage_sim import (  # type: ignore
    ScenarioConfig,
    build_default_architectures,
    build_default_menu,
    percentile_decimal,
    run_monte_carlo_monthly_distribution,
    validate_inputs,
)


class TestKioskV111SecurityHardening(unittest.TestCase):
    def test_01_kk_sec_01_nan_inf_exponent_dos_rejected_in_haccp_and_cip(self) -> None:
        inv = {"TT-WAFFLE-VANILLA-01": 5}
        for bad_temp in (Decimal("NaN"), Decimal("Infinity"), Decimal("-Infinity"), Decimal("1e1000000")):
            with self.assertRaises(ValueError):
                audit_haccp_telemetry([TempReading(0, "chilled", bad_temp)], inv)
            with self.assertRaises(ValueError):
                evaluate_haccp_cold_chain([TempReading(0, "chilled", bad_temp)], inv)

        for bad_cip_temp in (Decimal("NaN"), Decimal("Infinity"), Decimal("-Infinity")):
            rec = CipCycleRecord("HT-01", 100, "heat_treatment", bad_cip_temp, 35, Decimal("4.0"), 60)
            with self.assertRaises(ValueError):
                audit_cip_compliance([rec], current_time_min=200)

        with self.assertRaises(ValueError):
            optimize_cip_tou_schedule(mean_daily_arrivals=Decimal("NaN"))
        with self.assertRaises(ValueError):
            optimize_cip_tou_schedule(mean_daily_arrivals=Decimal("-5"))

    def test_02_kk_sec_02_bool_as_int_and_negative_cooldown_rejected(self) -> None:
        inv = {"TT-WAFFLE-VANILLA-01": 2}
        with self.assertRaises(ValueError):
            audit_haccp_telemetry([TempReading(True, "chilled", Decimal("3.0"))], inv)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            audit_haccp_telemetry([TempReading(0, "chilled", Decimal("3.0"))], inv, max_gap_min=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            audit_haccp_telemetry([TempReading(0, "chilled", Decimal("3.0"))], {"TT-WAFFLE-VANILLA-01": True})  # type: ignore[dict-item]
        with self.assertRaises(ValueError):
            evaluate_haccp_cold_chain([TempReading(False, "chilled", Decimal("3.0"))], inv)  # type: ignore[arg-type]

        # Negative cooldown_minutes previously bypassed <= 120 check
        neg_cool = CipCycleRecord("HT-NEG", 100, "heat_treatment", Decimal("68.0"), 35, Decimal("3.0"), -50)
        with self.assertRaises(ValueError):
            audit_cip_compliance([neg_cool], current_time_min=200)
        bool_hold = CipCycleRecord("HT-BOOL", 100, "heat_treatment", Decimal("68.0"), True, Decimal("3.0"), 60)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            audit_cip_compliance([bool_hold], current_time_min=200)
        with self.assertRaises(ValueError):
            audit_cip_compliance([], current_time_min=True)  # type: ignore[arg-type]

    def test_03_kk_sec_03_cip_full_wash_validation_and_duplicate_cycle_id_lockout(self) -> None:
        # Corrupted full_wash with NaN peak_temp_c must be rejected
        bad_fw = CipCycleRecord("FW-NAN", 0, "full_wash", Decimal("NaN"), 35, Decimal("3.5"), 70)
        with self.assertRaises(ValueError):
            audit_cip_compliance([bad_fw], current_time_min=100)

        # Malformed cycle_id (empty, control char, ASCII-36) rejected
        for bad_cid in ("", "   ", "FW\n01", f"FW{chr(36)}01"):
            with self.assertRaises(ValueError):
                audit_cip_compliance(
                    [CipCycleRecord(bad_cid, 0, "full_wash", Decimal("68.0"), 35, Decimal("3.5"), 70)],
                    current_time_min=100,
                )

        # Duplicate cycle_id triggers fail-closed KIOSK-CIP-001 lockout
        dup_recs = [
            CipCycleRecord("FW-01", 0, "full_wash", Decimal("68.0"), 35, Decimal("3.5"), 70),
            CipCycleRecord("FW-01", 100, "heat_treatment", Decimal("68.0"), 35, Decimal("3.5"), 70),
        ]
        res = audit_cip_compliance(dup_recs, current_time_min=200)
        self.assertTrue(res["dispensing_locked"])
        self.assertIn("KIOSK-CIP-001", {v["rule_id"] for v in res["violations"]})

    def test_04_kk_sec_04_bounded_json_fifo_oversize_and_rfc8259_nan_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            # RFC 8259 NaN constant rejected
            nan_file = td_path / "nan.json"
            nan_file.write_text('{"readings": [{"ts_min": 0, "zone": "chilled", "temp_c": NaN}]}', encoding="utf-8")
            with self.assertRaises(ValueError):
                _load_telemetry_file(nan_file)

            # Oversize file rejected
            big_file = td_path / "big.json"
            big_file.write_bytes(b" " * (MAX_JSON_INPUT_BYTES + 16))
            with self.assertRaises(ValueError):
                _read_bounded_json_file(big_file)

            # Directory rejected as non-regular file
            with self.assertRaises(ValueError):
                _read_bounded_json_file(td_path)

            # POSIX FIFO rejected immediately without hanging
            if hasattr(os, "mkfifo"):
                fifo_path = td_path / "trap.fifo"
                os.mkfifo(fifo_path)
                with self.assertRaises(ValueError):
                    _read_bounded_json_file(fifo_path)

    def test_05_kk_sec_05_sarif_uri_traversal_scheme_and_chr36_sanitized(self) -> None:
        dirty_uri = f"file:///../../etc/passwd\x00{chr(36)}evil"
        cleaned = sanitize_sarif_uri(dirty_uri)
        self.assertNotIn("..", cleaned)
        self.assertNotIn("file://", cleaned)
        self.assertNotIn(chr(36), cleaned)
        self.assertEqual(cleaned, "etc/passwdevil")

        audit = audit_haccp_telemetry([TempReading(0, "chilled", Decimal("9.0"))], {"TT-WAFFLE-VANILLA-01": 1})
        sarif = build_sarif_report(audit, artifact_uri=dirty_uri)
        uri_out = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertNotIn("..", uri_out)
        self.assertNotIn(chr(36), json.dumps(sarif, allow_nan=False))

        cip_audit = audit_cip_compliance([], current_time_min=100)
        cip_sarif = build_cip_sarif_report(cip_audit, artifact_uri=dirty_uri)
        cip_uri_out = cip_sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertNotIn("..", cip_uri_out)
        self.assertEqual(cip_sarif["runs"][0]["tool"]["driver"]["version"], "1.1.1")
        self.assertNotIn(chr(36), json.dumps(cip_sarif, allow_nan=False))

    def test_06_kk_sec_06_unknown_sku_in_haccp_inventory_rejected(self) -> None:
        readings = [TempReading(0, "chilled", Decimal("3.0"))]
        with self.assertRaises(ValueError):
            audit_haccp_telemetry(readings, {"UNKNOWN-SKU-999": 5})
        with self.assertRaises(ValueError):
            evaluate_haccp_cold_chain(readings, {"UNKNOWN-SKU-999": 5})

    def test_07_kk_sec_07_tou_duration_gt24_overlapping_hours_and_neg_weights_rejected(self) -> None:
        base_profile = build_default_power_profiles()["GANTRY-3AXIS-V1"]
        base_tariff = build_default_tariffs()["STANDARD_3TIER_TOU"]

        # cip_duration_hours > 24 previously overwrote hour slots modulo 24
        bad_profile = KioskPowerProfile(
            arch_id="BAD",
            base_refrigeration_kw=base_profile.base_refrigeration_kw,
            active_actuation_kw=base_profile.active_actuation_kw,
            cip_heater_kw=base_profile.cip_heater_kw,
            cip_duration_hours=Decimal("25.0"),
            avg_contribution_margin_per_serving_usd=base_profile.avg_contribution_margin_per_serving_usd,
        )
        with self.assertRaises(ValueError):
            evaluate_cip_start_hour(bad_profile, base_tariff, cip_start_hour=0)

        # Overlapping off_peak and on_peak hours rejected
        overlap_tariff = TouTariffSchedule(
            tariff_id="OVERLAP",
            off_peak_usd_per_kwh=Decimal("0.10"),
            mid_peak_usd_per_kwh=Decimal("0.15"),
            on_peak_usd_per_kwh=Decimal("0.30"),
            on_peak_demand_charge_usd_per_kw_month=Decimal("14.0"),
            off_peak_hours=(0, 1, 17),
            on_peak_hours=(17, 18),
        )
        with self.assertRaises(ValueError):
            evaluate_cip_start_hour(base_profile, overlap_tariff, cip_start_hour=0)

        # Negative hourly_weights summing to 1.0000 rejected
        neg_weights = [Decimal("-0.5000"), Decimal("1.5000")] + [Decimal("0.0000")] * 22
        with self.assertRaises(ValueError):
            evaluate_cip_start_hour(base_profile, base_tariff, cip_start_hour=0, hourly_weights=neg_weights)

    def test_08_kk_sec_08_sim_and_optimizer_nan_bounds_and_dos_guards(self) -> None:
        arch = build_default_architectures()["GANTRY-3AXIS-V1"]
        menu = build_default_menu()
        base_sc = ScenarioConfig(scenario_id="BASE", mean_daily_arrivals=65.0)

        for bad_sc in (
            replace(base_sc, mean_daily_arrivals=float("nan")),
            replace(base_sc, weekend_demand_multiplier=4.0),
            replace(base_sc, seasonality_amplitude=1.0),
            replace(base_sc, daily_cold_chain_excursion_prob=1.5),
            replace(base_sc, horizon_days=5000),
            replace(base_sc, horizon_days=True),  # type: ignore[arg-type]
        ):
            with self.assertRaises(ValueError):
                validate_inputs(arch, menu, bad_sc)

        with self.assertRaises(ValueError):
            run_monte_carlo_monthly_distribution(arch, menu, base_sc, mc_years=2000)
        with self.assertRaises(ValueError):
            percentile_decimal([Decimal("1.0000")], float("nan"))
        with self.assertRaises(ValueError):
            optimize_restock_buffer(candidate_buffers=(1.0, float("nan")))
        with self.assertRaises(ValueError):
            optimize_restock_buffer(candidate_buffers=(1.0, float("inf")))

    def test_09_cli_cip_rejects_underscore_decimal_and_bool_fields(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_cip = pathlib.Path(td) / "underscore_cip.json"
            bad_cip.write_text(
                json.dumps({
                    "current_time_min": 2000,
                    "heat_treatment_certified": True,
                    "records": [
                        {
                            "cycle_id": "HT-1",
                            "timestamp_min": 1500,
                            "cycle_type": "heat_treatment",
                            "peak_temp_c": "68.0____",
                            "hold_minutes": 35,
                            "cooldown_end_temp_c": "3.5",
                            "cooldown_minutes": 60,
                        }
                    ],
                }),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                cli_main(["cip-tariff", "--audit-input", str(bad_cip)])

    def test_10_version_parity_and_zero_ascii_36_across_entire_kiosk_package(self) -> None:
        self.assertEqual(CLI_VERSION, "1.1.1")
        self.assertEqual(CIP_MODULE_VERSION, "1.1.1")
        for rel_dir in ("src", "tests"):
            for py_file in (ROOT_DIR / rel_dir).glob("*.py"):
                self.assertNotIn(bytes([36]), py_file.read_bytes(), f"chr(36) in {py_file.name}")
        for top in ("pyproject.toml", "README.md"):
            self.assertNotIn(bytes([36]), (ROOT_DIR / top).read_bytes(), f"chr(36) in {top}")


if __name__ == "__main__":
    unittest.main(verbosity=2)

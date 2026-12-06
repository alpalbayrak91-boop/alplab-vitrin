#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""MASA-4 Wave-2 COI=0 Remediation Verification Suite (9/9 Counterexamples).

Campaign : KONU-9-MIKRO-URUN-KREDI
Package  : KOMUTAN-DALGA-20261206-06-dorg5525
Referee  : faruki985310@gmail.com (COI=0)
Date     : 2026-12-06

Verifies full closure of all 9 Wave-1 counterexamples:
  - CE-ROI-1 : Strict positive net_savings_usd > 0 required for VERIFY_ACTUAL (1-to-1 portfolio parity)
  - CE-ROI-2 : Verified 0.0001t ROUND_CEILING breakeven_tonnes with positive quantized net_savings_usd
  - CE-ROI-3 : Omnibus Regulation (EU) 2025/2083 <= 50.0000t cliff incorporated into breakeven_tonnes
  - CE-ROI-4 : Fast exact B&B with multi-strategy warm-start & Dantzig LP bound on n >= 20 (EL-00..EL-19)
  - CE-ROI-5 : Zero sub-quantum verification_fee_usd accounting drift (10 x 100.00004 USD)
  - CE-PAY-1 : Lone UTF-16 surrogate code points (0xD800..0xDFFF) rejected fail-closed with ValueError
  - CE-PAY-2 : Fixed-point format(d, 'f') on quantum_usd & weights (no scientific E notation)
  - CE-PAY-3 : Strict bool rejection on reporting_year and full-string control-char rejection on EORI/headers
  - CE-ZIP-1 : Decoded JSON u0024 escape chr(36) fail-closed rejection (0 stdout chr(36)) + --self-test CLI flag

Policy: USD-only (0 chr(36)), 0 ast.Assert (python3 -O -W error safe).
"""

from __future__ import annotations

import ast
from decimal import Decimal
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ALTECH_ROOT = Path(__file__).resolve().parents[1]
PROJECTS_ROOT = ALTECH_ROOT.parents[1]
SRC_DIR = ALTECH_ROOT / "src"
KONU9_ROI = PROJECTS_ROOT / "konu9" / "tools" / "konu9_altech_cbam_2026_verification_roi_engine.py"
FORBIDDEN_BYTE = bytes([36])

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import altech_cbam_2026_settlement_engine as set_eng  # noqa: E402
import altech_cbam_2026_verification_roi_engine as roi  # noqa: E402
import altech_cbam_payout_allocator as pay  # noqa: E402
import altech_cbam_xml_exporter as xml_exp  # noqa: E402


def _sample_settlement() -> dict:
    return set_eng.compute_2026_cbam_settlement(
        importer_eori="DE123456789012345",
        declarant_name="Ozyurt Celik Sanayi GmbH",
        reporting_year=2026,
        quarterly_certificate_prices_eur={"Q1": "80.00"},
        eur_to_usd_rate="1.0800",
        quarterly_batches={
            "Q1": [
                {
                    "consignment_id": "C-REM-01",
                    "cn_code": "72081000",
                    "origin_country": "TR",
                    "quantity_units": "100",
                    "direct_embedded_tco2e_per_unit": "1.85",
                    "indirect_embedded_tco2e_per_unit": "0.25",
                }
            ]
        },
        purchased_certificates_total=80,
    )


class TestAltechCoi0Remediation20261206(unittest.TestCase):
    """End-to-end verification of all 9 MASA-4 Wave-2 remediations."""

    def test_01_ce_roi_1_strict_positive_savings_and_portfolio_parity(self) -> None:
        self.assertEqual(roi.TOOL_VERSION, "1.2.1")

        c_pos_zero = roi.InstallationCase(
            installation_id="CE-ROI1-POS-ZERO",
            sector="electricity",
            annual_tonnes=Decimal("100.0000"),
            base_default_tco2e_per_t=Decimal("1.0000"),
            actual_tco2e_per_t=Decimal("0.9000"),
            cbam_benchmark_tco2e_per_t=Decimal("0.0000"),
            verification_fee_usd=Decimal("1000.0000"),
        )
        ev_pos = roi.evaluate_installation(
            c_pos_zero, year=2026, ets_price_eur=Decimal("100.00"), eur_to_usd=Decimal("1.0000")
        )
        pf_pos = roi.optimize_verification_portfolio(
            [c_pos_zero],
            year=2026,
            ets_price_eur=Decimal("100.00"),
            eur_to_usd=Decimal("1.0000"),
            verification_budget_usd=Decimal("50000.0000"),
        )
        self.assertEqual(ev_pos["net_savings_usd"], "0.0000")
        self.assertEqual(ev_pos["recommendation"], "USE_DEFAULT")
        self.assertEqual(pf_pos["selected_ids"], [])
        self.assertEqual(pf_pos["evaluations"][0]["recommendation"], "USE_DEFAULT")

        c_zero_zero = roi.InstallationCase(
            installation_id="CE-ROI1-ZERO-ZERO",
            sector="electricity",
            annual_tonnes=Decimal("100.0000"),
            base_default_tco2e_per_t=Decimal("1.0000"),
            actual_tco2e_per_t=Decimal("1.0000"),
            cbam_benchmark_tco2e_per_t=Decimal("0.0000"),
            verification_fee_usd=Decimal("0.0000"),
        )
        ev_z = roi.evaluate_installation(
            c_zero_zero, year=2026, ets_price_eur=Decimal("100.00"), eur_to_usd=Decimal("1.0000")
        )
        pf_z = roi.optimize_verification_portfolio(
            [c_zero_zero],
            year=2026,
            ets_price_eur=Decimal("100.00"),
            eur_to_usd=Decimal("1.0000"),
            verification_budget_usd=Decimal("50000.0000"),
        )
        self.assertEqual(ev_z["net_savings_usd"], "0.0000")
        self.assertEqual(ev_z["recommendation"], "USE_DEFAULT")
        self.assertEqual(pf_z["selected_ids"], [])

        c_pos_sav = roi.InstallationCase(
            installation_id="CE-ROI1-STRICT-POS",
            sector="electricity",
            annual_tonnes=Decimal("100.0010"),
            base_default_tco2e_per_t=Decimal("1.0000"),
            actual_tco2e_per_t=Decimal("0.9000"),
            cbam_benchmark_tco2e_per_t=Decimal("0.0000"),
            verification_fee_usd=Decimal("1000.0000"),
        )
        ev_ok = roi.evaluate_installation(
            c_pos_sav, year=2026, ets_price_eur=Decimal("100.00"), eur_to_usd=Decimal("1.0000")
        )
        pf_ok = roi.optimize_verification_portfolio(
            [c_pos_sav],
            year=2026,
            ets_price_eur=Decimal("100.00"),
            eur_to_usd=Decimal("1.0000"),
            verification_budget_usd=Decimal("50000.0000"),
        )
        self.assertGreater(Decimal(ev_ok["net_savings_usd"]), Decimal("0.0000"))
        self.assertEqual(ev_ok["recommendation"], "VERIFY_ACTUAL")
        self.assertEqual(pf_ok["selected_ids"], ["CE-ROI1-STRICT-POS"])

    def test_02_ce_roi_2_breakeven_tonnes_quantization_verified_strictly_positive(self) -> None:
        wit = roi.InstallationCase(
            installation_id="CE-ROI2-WITNESS",
            sector="cement",
            annual_tonnes=Decimal("1000.0000"),
            base_default_tco2e_per_t=Decimal("1.4400"),
            actual_tco2e_per_t=Decimal("0.703"),
            cbam_benchmark_tco2e_per_t=Decimal("0.6660"),
            verification_fee_usd=Decimal("6500.0000"),
        )
        ev_wit = roi.evaluate_installation(
            wit, year=2026, ets_price_eur=Decimal("80.00"), eur_to_usd=Decimal("1.0800")
        )
        self.assertEqual(ev_wit["breakeven_tonnes"], "85.3934")
        ev_wit_prev = roi.evaluate_installation(
            roi.InstallationCase(**{**wit.__dict__, "annual_tonnes": Decimal("85.3933")}),
            year=2026,
            ets_price_eur=Decimal("80.00"),
            eur_to_usd=Decimal("1.0800"),
        )
        self.assertEqual(ev_wit_prev["recommendation"], "USE_DEFAULT")

        for act_milli in range(500, 1400, 7):
            act_val = Decimal(act_milli) / Decimal(1000)
            c_ref = roi.InstallationCase(
                installation_id="SCAN-CEM",
                sector="cement",
                annual_tonnes=Decimal("1000.0000"),
                base_default_tco2e_per_t=Decimal("1.4400"),
                actual_tco2e_per_t=act_val,
                cbam_benchmark_tco2e_per_t=Decimal("0.6660"),
                verification_fee_usd=Decimal("6500.0000"),
            )
            ev_ref = roi.evaluate_installation(
                c_ref, year=2026, ets_price_eur=Decimal("80.00"), eur_to_usd=Decimal("1.0800")
            )
            be_str = ev_ref["breakeven_tonnes"]
            if be_str is not None:
                be_dec = Decimal(be_str)
                ev_at = roi.evaluate_installation(
                    roi.InstallationCase(
                        installation_id="SCAN-AT-BE",
                        sector="cement",
                        annual_tonnes=be_dec,
                        base_default_tco2e_per_t=Decimal("1.4400"),
                        actual_tco2e_per_t=act_val,
                        cbam_benchmark_tco2e_per_t=Decimal("0.6660"),
                        verification_fee_usd=Decimal("6500.0000"),
                    ),
                    year=2026,
                    ets_price_eur=Decimal("80.00"),
                    eur_to_usd=Decimal("1.0800"),
                )
                self.assertGreater(
                    Decimal(ev_at["net_savings_usd"]),
                    Decimal("0.0000"),
                    msg=f"Non-positive savings at breakeven {be_str} for act={act_val}",
                )
                self.assertEqual(ev_at["recommendation"], "VERIFY_ACTUAL")

    def test_03_ce_roi_3_omnibus_50t_cliff_enforced_in_breakeven_tonnes(self) -> None:
        c_omni = roi.InstallationCase(
            installation_id="CE-ROI3-OMNIBUS",
            sector="cement",
            annual_tonnes=Decimal("100.0000"),
            base_default_tco2e_per_t=Decimal("1.4400"),
            actual_tco2e_per_t=Decimal("0.7800"),
            cbam_benchmark_tco2e_per_t=Decimal("0.6660"),
            verification_fee_usd=Decimal("1000.0000"),
        )
        ev_100 = roi.evaluate_installation(
            c_omni, year=2026, ets_price_eur=Decimal("80.00"), eur_to_usd=Decimal("1.0800")
        )
        self.assertEqual(ev_100["breakeven_tonnes"], "50.0001")

        ev_50 = roi.evaluate_installation(
            roi.InstallationCase(**{**c_omni.__dict__, "annual_tonnes": Decimal("50.0000")}),
            year=2026,
            ets_price_eur=Decimal("80.00"),
            eur_to_usd=Decimal("1.0800"),
        )
        self.assertTrue(ev_50["omnibus_50t_exempt"])
        self.assertEqual(ev_50["recommendation"], "EXEMPT_UNDER_50T_OMNIBUS")

        ev_500001 = roi.evaluate_installation(
            roi.InstallationCase(**{**c_omni.__dict__, "annual_tonnes": Decimal("50.0001")}),
            year=2026,
            ets_price_eur=Decimal("80.00"),
            eur_to_usd=Decimal("1.0800"),
        )
        self.assertFalse(ev_500001["omnibus_50t_exempt"])
        self.assertGreater(Decimal(ev_500001["net_savings_usd"]), Decimal("0.0000"))
        self.assertEqual(ev_500001["recommendation"], "VERIFY_ACTUAL")

        c_worse = roi.InstallationCase(
            installation_id="CE-ROI3-WORSE",
            sector="cement",
            annual_tonnes=Decimal("200.0000"),
            base_default_tco2e_per_t=Decimal("1.0000"),
            actual_tco2e_per_t=Decimal("1.2000"),
            cbam_benchmark_tco2e_per_t=Decimal("0.6660"),
            verification_fee_usd=Decimal("1000.0000"),
        )
        ev_worse = roi.evaluate_installation(
            c_worse, year=2026, ets_price_eur=Decimal("80.00"), eur_to_usd=Decimal("1.0800")
        )
        self.assertIsNone(ev_worse["breakeven_tonnes"])
        self.assertEqual(ev_worse["recommendation"], "USE_DEFAULT")

    def test_04_ce_roi_4_n20_electricity_binary_dust_exact_optimum_fast(self) -> None:
        cases_n20 = [
            roi.InstallationCase(
                "EL-00",
                "electricity",
                Decimal("1801.0000"),
                Decimal("1.0000"),
                Decimal("0"),
                Decimal("0"),
                Decimal("600.0000"),
            )
        ]
        for idx in range(1, 18):
            fee_i = Decimal(1 << (idx - 1)) * Decimal("0.0001")
            cases_n20.append(
                roi.InstallationCase(
                    f"EL-{idx:02d}",
                    "electricity",
                    Decimal(3) * fee_i,
                    Decimal("1.0000"),
                    Decimal("0"),
                    Decimal("0"),
                    fee_i,
                )
            )
        cases_n20.append(
            roi.InstallationCase(
                "EL-18",
                "electricity",
                Decimal("1499.0000"),
                Decimal("1.0000"),
                Decimal("0"),
                Decimal("0"),
                Decimal("500.0000"),
            )
        )
        cases_n20.append(
            roi.InstallationCase(
                "EL-19",
                "electricity",
                Decimal("1499.0000"),
                Decimal("1.0000"),
                Decimal("0"),
                Decimal("0"),
                Decimal("500.0000"),
            )
        )
        t0 = time.perf_counter()
        pf = roi.optimize_verification_portfolio(
            cases_n20,
            year=2026,
            ets_price_eur=Decimal("1.0000"),
            eur_to_usd=Decimal("1.0000"),
            verification_budget_usd=Decimal("1000.0000"),
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertEqual(pf["selected_ids"], ["EL-18", "EL-19"])
        self.assertEqual(pf["total_net_savings_usd"], "1998.0000")
        self.assertEqual(pf["solver_mode"], "EXACT_BRANCH_AND_BOUND")
        self.assertLess(elapsed_ms, 250.0)

    def test_05_ce_roi_5_subquantum_fee_portfolio_accounting_identity(self) -> None:
        cases_subfee = [
            roi.InstallationCase(
                installation_id=f"EL-SUBFEE-{i:02d}",
                sector="electricity",
                annual_tonnes=Decimal("100.0000"),
                base_default_tco2e_per_t=Decimal("1.0000"),
                actual_tco2e_per_t=Decimal("0.5000"),
                cbam_benchmark_tco2e_per_t=Decimal("0.0000"),
                verification_fee_usd=Decimal("100.00004"),
            )
            for i in range(10)
        ]
        pf = roi.optimize_verification_portfolio(
            cases_subfee,
            year=2026,
            ets_price_eur=Decimal("100.00"),
            eur_to_usd=Decimal("1.0000"),
            verification_budget_usd=Decimal("2000.0000"),
        )
        tot_def = Decimal(pf["total_default_cost_usd"])
        tot_opt = Decimal(pf["total_optimized_cost_usd"])
        tot_sav = Decimal(pf["total_net_savings_usd"])
        spent = Decimal(pf["spent_verification_budget_usd"])
        selected_set = set(pf["selected_ids"])
        unsel_def = sum(
            (Decimal(ev["default_cost_usd"]) for ev in pf["evaluations"] if ev["installation_id"] not in selected_set),
            Decimal("0.0000"),
        )
        sel_cert = sum(
            (Decimal(ev["actual_certificate_cost_usd"]) for ev in pf["evaluations"] if ev["installation_id"] in selected_set),
            Decimal("0.0000"),
        )
        self.assertEqual(tot_def - tot_opt, tot_sav)
        self.assertEqual((unsel_def + sel_cert + spent) - tot_opt, Decimal("0.0000"))

    def test_06_ce_pay_1_lone_utf16_surrogates_rejected_fail_closed(self) -> None:
        self.assertEqual(pay.TOOL_VERSION, "1.2.3")
        s = _sample_settlement()
        for bad_key in ("CC-\ud800", "CC-\udfff", "\ud83d"):
            with self.assertRaises(ValueError) as ctx:
                pay.allocate_cbam_settlement_liability_usd(s, {bad_key: Decimal("1")})
            self.assertNotIn(chr(36), str(ctx.exception))

        s_sur = dict(s)
        s_sur["declarant_name"] = "Bad\ud800Name"
        with self.assertRaises(ValueError):
            pay.allocate_cbam_settlement_liability_usd(s_sur, {"CC-A": Decimal("1")})

    def test_07_ce_pay_2_fixed_point_formatting_on_quantum_and_weights(self) -> None:
        s = _sample_settlement()
        out = pay.allocate_cbam_settlement_liability_usd(
            s,
            {"CC-1": Decimal("1E+2"), "CC-2": Decimal("3E+2")},
            quantum=Decimal("1E-18"),
        )
        self.assertEqual(out["quantum_usd"], "0.000000000000000001 USD")
        self.assertEqual(out["cost_center_weights"], {"CC-1": "100", "CC-2": "300"})
        self.assertNotIn("E", out["quantum_usd"])
        self.assertNotIn("e", out["quantum_usd"])
        self.assertNotIn("E", out["total_usd"])
        for v in out["allocations_usd"].values():
            self.assertNotIn("E", v)
            self.assertNotIn("e", v)

    def test_08_ce_pay_3_bool_year_and_control_char_eori_rejected(self) -> None:
        bad_vectors = [
            {"importer_eori": "DE123456789", "reporting_year": True},
            {"importer_eori": "DE123456789", "reporting_year": False},
            {"importer_eori": "DE123456789\n", "reporting_year": 2026},
            {"importer_eori": "DE123\r\n456", "reporting_year": 2026},
            {"importer_eori": "DE123\t456", "reporting_year": 2026},
            {"schema": "FORGED-NON-SETTLEMENT", "importer_eori": "DE123456789", "reporting_year": 2026},
        ]
        for hdr in bad_vectors:
            body = {
                **hdr,
                "pricing_reconciliation": {"art21_quarterly_weighted_liability_usd": "100.00 USD"},
            }
            canon = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            sha = hashlib.sha256(canon.encode("utf-8")).hexdigest()
            body["settlement_sha256"] = sha
            body["settlement_receipt_id"] = f"ALTECHS-{sha[:12].upper()}"
            with self.assertRaises(ValueError, msg=f"Failed to reject forged header: {hdr!r}"):
                pay.allocate_cbam_settlement_liability_usd(body, {"CC-A": Decimal("1")})

    def test_09_ce_zip_1_decoded_u0024_chr36_rejected_and_cli_dash_self_test(self) -> None:
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONDONTWRITEBYTECODE": "1"}
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            leak_req = root / "ce_zip1_u0024.json"
            leak_ascii = '{"settlement_result": {}, "cost_center_weights": {"CC_\\u0024_LEAK": -5}}'
            leak_req.write_text(leak_ascii, encoding="utf-8")
            self.assertEqual(leak_req.read_bytes().count(FORBIDDEN_BYTE), 0)

            for subcmd in ("allocate-2026", "verif-roi", "settle-2026", "quarterly-rollup"):
                buf = io.StringIO()
                with mock.patch("sys.stdout", buf):
                    rc = xml_exp.main([subcmd, "--input", str(leak_req), "--anchor", str(root)])
                self.assertEqual(rc, 1)
                out_str = buf.getvalue()
                self.assertEqual(out_str.encode("utf-8").count(FORBIDDEN_BYTE), 0)
                parsed_err = json.loads(out_str)
                self.assertFalse(parsed_err["ok"])
                self.assertIn("FORBIDDEN_CHR36", parsed_err["error"])

            proc_leak = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-W",
                    "error",
                    str(SRC_DIR / "altech_cbam_xml_exporter.py"),
                    "allocate-2026",
                    "--input",
                    str(leak_req),
                    "--anchor",
                    str(root),
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc_leak.returncode, 1)
            self.assertEqual(proc_leak.stdout.encode("utf-8").count(FORBIDDEN_BYTE), 0)
            self.assertEqual(proc_leak.stderr.encode("utf-8").count(FORBIDDEN_BYTE), 0)

        for flag_args in (["self-test"], ["--self-test"]):
            proc_st = subprocess.run(
                [sys.executable, "-O", "-W", "error", str(SRC_DIR / "altech_cbam_xml_exporter.py"), *flag_args],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc_st.returncode, 0, proc_st.stderr)
            self.assertEqual(proc_st.stdout.encode("utf-8").count(FORBIDDEN_BYTE), 0)
            st_obj = json.loads(proc_st.stdout)
            self.assertTrue(st_obj["ok"])

    def test_10_hygiene_zero_chr36_and_zero_ast_assert(self) -> None:
        targets = (
            SRC_DIR / "altech_cbam_2026_verification_roi_engine.py",
            *( [KONU9_ROI] if KONU9_ROI.is_file() else [] ),
            SRC_DIR / "altech_cbam_payout_allocator.py",
            SRC_DIR / "altech_cbam_xml_exporter.py",
            Path(__file__).resolve(),
        )
        for path in targets:
            raw = path.read_bytes()
            self.assertEqual(raw.count(FORBIDDEN_BYTE), 0, f"chr(36) found in {path}")
            tree = ast.parse(raw.decode("utf-8"), filename=str(path))
            assert_nodes = sum(1 for n in ast.walk(tree) if isinstance(n, ast.Assert))
            self.assertEqual(assert_nodes, 0, f"ast.Assert found in {path}")


if __name__ == "__main__":
    unittest.main(verbosity=2)

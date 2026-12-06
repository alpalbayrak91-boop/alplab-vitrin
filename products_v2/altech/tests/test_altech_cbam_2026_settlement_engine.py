"""Unit and CLI tests for AlTech EU CBAM 2026 Settlement Engine (v1.3.1).

Covers Regulation (EU) 2025/2083:
- Art. 21(1a) quarterly-average pricing & retroactive Q1..Q4 price attribution when crossing
  the 50-tonne annual mass de minimis threshold in a later quarter (e.g., Q3),
- Art. 23 repurchase cap (50% obligation cap vs. 100% sub-50t de minimis refund),
- Art. 24(2)-(3) 1 November zero-compensation cancellation & dispute suspension,
- Art. 26 non-surrender penalty exposure,
- altech-cbam-cli settle-2026 CLI subcommand with anchor jail and symlink rejection.
"""

from __future__ import annotations

from decimal import Decimal
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

SRC_DIR = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from altech_cbam_2026_settlement_engine import (  # type: ignore
    SETTLEMENT_SCHEMA_VERSION,
    compute_2026_cbam_settlement,
)
import altech_cbam_xml_exporter as exporter  # type: ignore
from altech_cbam_xml_exporter import CbamExportValidationError  # type: ignore


def _steel_item(cid: str, tonnes: str, see_direct: str = "1.8500") -> dict:
    return {
        "consignment_id": cid,
        "cn_code": "72081000",
        "origin_country": "TR",
        "quantity_units": Decimal(tonnes),
        "direct_embedded_tco2e_per_unit": Decimal(see_direct),
    }


class TestAltechCbam2026SettlementEngine(unittest.TestCase):
    def test_art21_quarterly_weighted_pricing_and_drift(self) -> None:
        # Q1 already > 50t (60t at 75.36 EUR), Q4 heavier (120t at 100 EUR) -> positive drift vs flat mean
        batches = {
            "Q1": [_steel_item("C-Q1", "60")],
            "Q2": [_steel_item("C-Q2", "25")],
            "Q3": [_steel_item("C-Q3", "20")],
            "Q4": [_steel_item("C-Q4", "120")],
        }
        prices = {"Q1": "75.36", "Q2": "80.00", "Q3": "85.00", "Q4": "100.00"}
        res = compute_2026_cbam_settlement(
            importer_eori="DE123456789012345",
            declarant_name="AlTech GmbH",
            reporting_year=2026,
            quarterly_certificate_prices_eur=prices,
            eur_to_usd_rate="1.0800",
            quarterly_batches=batches,
            purchased_certificates_total=20,
        )
        self.assertEqual(res["schema"], SETTLEMENT_SCHEMA_VERSION)
        self.assertEqual(res["compliance_calendar"]["certificate_sales_open_date"], "2027-02-01")
        self.assertEqual(res["compliance_calendar"]["annual_declaration_and_surrender_deadline"], "2027-09-30")
        self.assertEqual(res["compliance_calendar"]["repurchase_request_deadline"], "2027-10-31")
        self.assertEqual(res["compliance_calendar"]["zero_compensation_cancellation_date"], "2027-11-01")
        self.assertFalse(res["de_minimis_exempt_full_year"])
        self.assertFalse(res["retroactive_threshold_reallocation_applied"])
        drift = Decimal(res["pricing_reconciliation"]["quarterly_vs_flat_pricing_drift_usd"].split()[0])
        self.assertGreater(drift, Decimal("0"))
        self.assertNotIn(chr(36), json.dumps(res))

    def test_art21_retroactive_50t_crossing_in_q3_allocates_q1_q2_to_import_quarters(self) -> None:
        # 20t per quarter -> Q1 (20t) and Q2 (40t) exempt at quarter close; Q3 (60t) crosses 50t.
        # Art. 21(1a) requires Q1 and Q2 imports to be priced at Q1 (70 EUR) and Q2 (75 EUR),
        # NOT dumped into Q3 (95 EUR).
        batches = {
            "Q1": [_steel_item("RETRO-Q1", "20")],
            "Q2": [_steel_item("RETRO-Q2", "20")],
            "Q3": [_steel_item("RETRO-Q3", "20")],
            "Q4": [_steel_item("RETRO-Q4", "20")],
        }
        prices = {"Q1": "70.00", "Q2": "75.00", "Q3": "95.00", "Q4": "100.00"}
        res = compute_2026_cbam_settlement(
            importer_eori="DE123456789012345",
            declarant_name="RetroActive Steel GmbH",
            reporting_year=2026,
            quarterly_certificate_prices_eur=prices,
            eur_to_usd_rate="1.1000",
            quarterly_batches=batches,
            purchased_certificates_total=42,
        )
        self.assertFalse(res["de_minimis_exempt_full_year"])
        self.assertEqual(res["threshold_crossed_quarter"], "Q3")
        self.assertTrue(res["retroactive_threshold_reallocation_applied"])

        by_q = {row["quarter"]: row for row in res["quarterly_pricing_breakdown"]}
        # Each 20t steel batch: 20*(1.85 - 0.975*1.37) = 10.2850 certificates
        for q in ("Q1", "Q2", "Q3", "Q4"):
            self.assertEqual(by_q[q]["incremental_certificates_exact"], "10.2850")
        self.assertTrue(by_q["Q1"]["retroactive_from_earlier_exempt_quarter"])
        self.assertTrue(by_q["Q2"]["retroactive_from_earlier_exempt_quarter"])
        self.assertFalse(by_q["Q3"]["retroactive_from_earlier_exempt_quarter"])
        self.assertFalse(by_q["Q4"]["retroactive_from_earlier_exempt_quarter"])

        # Exact weighted average ETS price = (70 + 75 + 95 + 100) / 4 = 85.0000 EUR
        pr = res["pricing_reconciliation"]
        self.assertEqual(pr["pricing_attribution_mode"], "QUARTER_OF_IMPORTATION_ART21_1A")
        self.assertEqual(pr["annual_required_certificates_exact"], "41.1400")
        self.assertEqual(pr["weighted_average_ets_price_eur"], "85.0000")
        self.assertEqual(pr["art21_quarterly_weighted_liability_usd"], "3846.59 USD")
        self.assertEqual(pr["flat_mean_price_liability_usd"], "3846.59 USD")
        self.assertEqual(pr["quarterly_vs_flat_pricing_drift_usd"], "0.00 USD")
        # Naive v1.3.0 crossing-quarter attribution would have charged 4355.70 USD (+509.11 USD overcharge)
        self.assertEqual(pr["naive_crossing_quarter_liability_usd"], "4355.70 USD")
        self.assertEqual(pr["retroactive_reallocation_delta_usd"], "-509.11 USD")
        self.assertNotIn(chr(36), json.dumps(res))

    def test_art23_de_minimis_100pct_refund_when_under_50t(self) -> None:
        batches = {
            "Q1": [_steel_item("DM-Q1", "20")],
            "Q2": [_steel_item("DM-Q2", "20")],
        }
        prices = {"Q1": "75.36", "Q2": "78.00"}
        res = compute_2026_cbam_settlement(
            importer_eori="NL998877665544332",
            declarant_name="Small Steel BV",
            reporting_year=2026,
            quarterly_certificate_prices_eur=prices,
            eur_to_usd_rate="1.0800",
            quarterly_batches=batches,
            purchased_certificates_total=15,
        )
        self.assertTrue(res["de_minimis_exempt_full_year"])
        rep = res["art23_repurchase_and_art24_cancellation"]
        self.assertEqual(rep["repurchase_rule"], "ART23_DE_MINIMIS_100PCT_REFUND")
        self.assertEqual(rep["repurchasable_certificates_by_oct31"], 15)
        self.assertEqual(rep["cancelled_without_compensation_nov1_certificates"], 0)
        self.assertEqual(rep["forfeiture_loss_usd"], "0.00 USD")

    def test_art24_nov1_forfeiture_and_dispute_suspension(self) -> None:
        batches = {
            "Q1": [_steel_item("OV-Q1", "60")],
            "Q2": [_steel_item("OV-Q2", "40")],
        }
        prices = {"Q1": "75.36", "Q2": "80.00"}
        res = compute_2026_cbam_settlement(
            importer_eori="FR112233445566778",
            declarant_name="OverBuy SAS",
            reporting_year=2026,
            quarterly_certificate_prices_eur=prices,
            eur_to_usd_rate="1.1000",
            quarterly_batches=batches,
            purchased_certificates_total=100,
            contested_dispute_certificates=10,
        )
        rep = res["art23_repurchase_and_art24_cancellation"]
        self.assertEqual(rep["repurchase_rule"], "ART23_ART22_2_50PCT_OBLIGATION_CAP")
        self.assertEqual(rep["contested_dispute_suspended_certificates"], 10)
        self.assertGreater(rep["cancelled_without_compensation_nov1_certificates"], 0)
        loss_usd = Decimal(rep["forfeiture_loss_usd"].split()[0])
        self.assertGreater(loss_usd, Decimal("0"))

    def test_art26_non_surrender_penalty_and_catchup_obligation(self) -> None:
        batches = {"Q1": [_steel_item("SF-Q1", "100")]}
        prices = {"Q1": "80.00"}
        res = compute_2026_cbam_settlement(
            importer_eori="DE123456789012345",
            declarant_name="Shortfall AG",
            reporting_year=2026,
            quarterly_certificate_prices_eur=prices,
            eur_to_usd_rate="1.1000",
            quarterly_batches=batches,
            purchased_certificates_total=2,
            surrendered_certificates_by_sep30=1,
            hicp_penalty_index_factor="1.3000",
        )
        risk = res["art26_non_surrender_risk"]
        self.assertFalse(risk["compliant_on_surrender"])
        self.assertGreater(risk["shortfall_certificates"], 0)
        self.assertEqual(risk["unit_penalty_usd"], "143.00 USD")
        pen = Decimal(risk["art26_penalty_usd"].split()[0])
        catchup = Decimal(risk["mandatory_catchup_surrender_usd"].split()[0])
        total = Decimal(risk["total_shortfall_exposure_usd"].split()[0])
        self.assertEqual(total, pen + catchup)

    def test_fail_closed_validation_guards(self) -> None:
        batches = {"Q1": [_steel_item("FC-Q1", "60")]}
        with self.assertRaises(CbamExportValidationError):
            compute_2026_cbam_settlement(
                importer_eori="DE123456789012345",
                declarant_name="FailClosed GmbH",
                reporting_year=2026,
                quarterly_certificate_prices_eur={"Q2": "80.00"},
                eur_to_usd_rate="1.0800",
                quarterly_batches=batches,
                purchased_certificates_total=10,
            )
        with self.assertRaises(CbamExportValidationError):
            compute_2026_cbam_settlement(
                importer_eori="DE123456789012345",
                declarant_name="FailClosed GmbH",
                reporting_year=2026,
                quarterly_certificate_prices_eur={"Q1": "80.00"},
                eur_to_usd_rate="1.0800",
                quarterly_batches=batches,
                purchased_certificates_total=5,
                surrendered_certificates_by_sep30=6,
            )
        with self.assertRaises(CbamExportValidationError):
            compute_2026_cbam_settlement(
                importer_eori="DE123456789012345",
                declarant_name="FailClosed GmbH",
                reporting_year=2026,
                quarterly_certificate_prices_eur={"Q1": "80.00"},
                eur_to_usd_rate="1.0800",
                quarterly_batches=batches,
                purchased_certificates_total=True,  # type: ignore
            )
        with self.assertRaises(CbamExportValidationError):
            compute_2026_cbam_settlement(
                importer_eori="DE123456789012345",
                declarant_name="FailClosed GmbH",
                reporting_year=2026,
                quarterly_certificate_prices_eur={"Q1": "80.00"},
                eur_to_usd_rate="1.0800",
                quarterly_batches=batches,
                purchased_certificates_total=10,
                hicp_penalty_index_factor="0.9500",
            )

    def test_cli_settle_2026_end_to_end_and_anchor_jail(self) -> None:
        payload = {
            "importer_eori": "DE123456789012345",
            "declarant_name": "CLI Retroactive GmbH",
            "reporting_year": 2026,
            "quarterly_certificate_prices_eur": {
                "Q1": "70.00",
                "Q2": "75.00",
                "Q3": "95.00",
                "Q4": "100.00",
            },
            "eur_to_usd_rate": "1.1000",
            "quarterly_batches": {
                "Q1": [{"consignment_id": "CLI-Q1", "cn_code": "72081000", "origin_country": "TR", "quantity_units": "20", "direct_embedded_tco2e_per_unit": "1.8500"}],
                "Q2": [{"consignment_id": "CLI-Q2", "cn_code": "72081000", "origin_country": "TR", "quantity_units": "20", "direct_embedded_tco2e_per_unit": "1.8500"}],
                "Q3": [{"consignment_id": "CLI-Q3", "cn_code": "72081000", "origin_country": "TR", "quantity_units": "20", "direct_embedded_tco2e_per_unit": "1.8500"}],
                "Q4": [{"consignment_id": "CLI-Q4", "cn_code": "72081000", "origin_country": "TR", "quantity_units": "20", "direct_embedded_tco2e_per_unit": "1.8500"}],
            },
            "purchased_certificates_total": 42,
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            jail = root / "jail"
            jail.mkdir()
            in_path = jail / "settle_req.json"
            out_path = jail / "settle_out.json"
            in_path.write_text(json.dumps(payload), encoding="utf-8")

            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = exporter.main([
                    "settle-2026",
                    "--input", str(in_path),
                    "--out-json", str(out_path),
                    "--anchor", str(jail),
                ])
            self.assertEqual(rc, 0)
            self.assertTrue(out_path.is_file())
            out_obj = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(out_obj["schema"], SETTLEMENT_SCHEMA_VERSION)
            self.assertTrue(out_obj["retroactive_threshold_reallocation_applied"])
            self.assertEqual(
                out_obj["pricing_reconciliation"]["art21_quarterly_weighted_liability_usd"],
                "3846.59 USD",
            )
            self.assertEqual(
                out_obj["pricing_reconciliation"]["retroactive_reallocation_delta_usd"],
                "-509.11 USD",
            )
            self.assertNotIn(chr(36), out_path.read_text(encoding="utf-8"))

            # Anchor escape and symlink must be rejected fail-closed
            outside = root / "outside.json"
            outside.write_text(json.dumps(payload), encoding="utf-8")
            sym = jail / "sym.json"
            os.symlink(outside, sym)

            buf_esc = io.StringIO()
            with mock.patch("sys.stdout", buf_esc):
                rc_esc = exporter.main(["settle-2026", "--input", str(outside), "--anchor", str(jail)])
            self.assertEqual(rc_esc, 1)
            self.assertIn("PATH_ESCAPES_ANCHOR", buf_esc.getvalue())

            buf_sym = io.StringIO()
            with mock.patch("sys.stdout", buf_sym):
                rc_sym = exporter.main(["settle-2026", "--input", str(sym), "--anchor", str(jail)])
            self.assertEqual(rc_sym, 1)
            self.assertIn("SYMLINK_REJECTED", buf_sym.getvalue())


if __name__ == "__main__":
    unittest.main()

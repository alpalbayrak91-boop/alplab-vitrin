"""Unit tests for altech_cbam_quarterly_rollup.py."""

from __future__ import annotations

from decimal import Decimal
import json
import pathlib
import sys
import unittest

SRC_DIR = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from altech_cbam_quarterly_rollup import compute_annual_quarterly_rollup
from altech_cbam_xml_exporter import CbamExportValidationError


class TestAltechCbamQuarterlyRollup(unittest.TestCase):
    def test_50_tonne_threshold_crossing_in_q3_triggers_50pct_holding(self) -> None:
        batches = {
            "Q1": [
                {
                    "consignment_id": "TR-STEEL-Q1-01",
                    "cn_code": "72081000",
                    "origin_country": "TR",
                    "quantity_units": Decimal("20"),
                    "direct_embedded_tco2e_per_unit": Decimal("1.90"),
                }
            ],
            "Q2": [
                {
                    "consignment_id": "TR-STEEL-Q2-01",
                    "cn_code": "72081000",
                    "origin_country": "TR",
                    "quantity_units": Decimal("25"),
                    "direct_embedded_tco2e_per_unit": Decimal("1.90"),
                }
            ],
            "Q3": [
                {
                    "consignment_id": "TR-STEEL-Q3-01",
                    "cn_code": "72081000",
                    "origin_country": "TR",
                    "quantity_units": Decimal("15"),
                    "direct_embedded_tco2e_per_unit": Decimal("1.90"),
                    "origin_carbon_price_paid_usd_per_tco2e": Decimal("5.00"),
                }
            ],
            "Q4": [
                {
                    "consignment_id": "TR-ALUM-Q4-01",
                    "cn_code": "76011000",
                    "origin_country": "TR",
                    "quantity_units": Decimal("10"),
                    "direct_embedded_tco2e_per_unit": Decimal("2.50"),
                }
            ],
        }
        res = compute_annual_quarterly_rollup(
            importer_eori="DE123456789012345",
            declarant_name="AlTech Demo Importer GmbH",
            reporting_year=2026,
            cbam_certificate_price_eur=Decimal("80.00"),
            eur_to_usd_rate=Decimal("1.1000"),
            quarterly_batches=batches,
        )
        self.assertTrue(res["threshold_crossed"])
        self.assertEqual(res["threshold_crossed_quarter"], "Q3")
        self.assertEqual(res["threshold_crossed_consignment_id"], "TR-STEEL-Q3-01")
        self.assertEqual(res["threshold_crossed_cumulative_kg"], "60000.0000")

        q1, q2, q3, q4 = res["quarters"]
        self.assertTrue(q1["mass_de_minimis_exempt"])
        self.assertEqual(q1["required_50pct_holding_certificates_ceil"], 0)
        self.assertTrue(q2["mass_de_minimis_exempt"])
        self.assertEqual(q2["required_50pct_holding_certificates_ceil"], 0)
        self.assertFalse(q3["mass_de_minimis_exempt"])
        self.assertGreater(q3["required_50pct_holding_certificates_ceil"], 0)
        self.assertGreaterEqual(
            q4["required_50pct_holding_certificates_ceil"],
            q3["required_50pct_holding_certificates_ceil"],
        )
        self.assertEqual(
            res["year_end_reconciliation"]["certificates_held_by_q4"]
            + res["year_end_reconciliation"]["annual_surrender_true_up_certificates"],
            res["year_end_reconciliation"]["annual_certificates_to_surrender_ceil"],
        )
        self.assertEqual(json.dumps(res).count(chr(36)), 0)

    def test_electricity_taxable_even_below_50_tonnes(self) -> None:
        batches = {
            "Q1": [
                {
                    "consignment_id": "TR-ELEC-Q1-01",
                    "cn_code": "27160000",
                    "origin_country": "TR",
                    "quantity_units": Decimal("100"),
                    "direct_embedded_tco2e_per_unit": Decimal("0.45"),
                }
            ]
        }
        res = compute_annual_quarterly_rollup(
            importer_eori="DE123456789012345",
            declarant_name="AlTech Grid Importer GmbH",
            reporting_year=2026,
            cbam_certificate_price_eur=Decimal("80.00"),
            eur_to_usd_rate=Decimal("1.1000"),
            quarterly_batches=batches,
        )
        self.assertFalse(res["threshold_crossed"])
        q1 = res["quarters"][0]
        self.assertEqual(q1["cumulative_certificates_to_surrender"], "45.0000")
        self.assertEqual(q1["required_50pct_holding_certificates_exact"], "22.5000")
        self.assertEqual(q1["required_50pct_holding_certificates_ceil"], 23)

    def test_rejects_duplicate_consignment_id_across_quarters(self) -> None:
        dup_item = {
            "consignment_id": "DUP-01",
            "cn_code": "72081000",
            "origin_country": "TR",
            "quantity_units": Decimal("10"),
            "direct_embedded_tco2e_per_unit": Decimal("1.90"),
        }
        with self.assertRaises(CbamExportValidationError):
            compute_annual_quarterly_rollup(
                importer_eori="DE123456789012345",
                declarant_name="AlTech Demo",
                reporting_year=2026,
                cbam_certificate_price_eur=Decimal("80.00"),
                eur_to_usd_rate=Decimal("1.1000"),
                quarterly_batches={"Q1": [dup_item], "Q2": [dup_item]},
            )

    def test_rejects_invalid_quarter_key(self) -> None:
        with self.assertRaises(CbamExportValidationError):
            compute_annual_quarterly_rollup(
                importer_eori="DE123456789012345",
                declarant_name="AlTech Demo",
                reporting_year=2026,
                cbam_certificate_price_eur=Decimal("80.00"),
                eur_to_usd_rate=Decimal("1.1000"),
                quarterly_batches={"Q5": []},
            )


if __name__ == "__main__":
    unittest.main()

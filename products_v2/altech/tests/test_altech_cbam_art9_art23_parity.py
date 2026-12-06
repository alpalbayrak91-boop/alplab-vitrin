"""Regression tests for AlTech CBAM 2026 Art. 9 + Art. 21(1a) vs Art. 23(2) Repurchase Cap & Naive Baseline Parity."""

from __future__ import annotations

from decimal import Decimal
import json
import pathlib
import sys
import unittest

SRC_DIR = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from altech_cbam_2026_settlement_engine import compute_2026_cbam_settlement  # type: ignore


def _steel_art9_item(cid: str, tonnes: str, paid_eur: str, see_direct: str = "2.0000") -> dict:
    return {
        "consignment_id": cid,
        "cn_code": "72081000",
        "origin_country": "TR",
        "quantity_units": Decimal(tonnes),
        "direct_embedded_tco2e_per_unit": Decimal(see_direct),
        "origin_carbon_price_paid_eur_per_tco2e": Decimal(paid_eur),
    }


class TestAltechCbamArt9Art23Parity(unittest.TestCase):
    def test_01_art9_varying_quarterly_ets_preserves_art23_50pct_repurchase_cap(self) -> None:
        # Q1=30t @ 50 EUR, Q4=30t @ 150 EUR (mean=100 EUR), Art. 9 paid=40 EUR/tCO2e.
        # Flat mean-price rollup previously collapsed art22_obligation_certs to 0.
        res = compute_2026_cbam_settlement(
            importer_eori="DE123456789012345",
            declarant_name="AlTech GmbH",
            reporting_year=2026,
            quarterly_certificate_prices_eur={"Q1": "50.00", "Q4": "150.00"},
            eur_to_usd_rate="1.0800",
            quarterly_batches={
                "Q1": [_steel_art9_item("C-Q1", "30", "40.00")],
                "Q4": [_steel_art9_item("C-Q4", "30", "40.00")],
            },
            purchased_certificates_total=20,
        )
        self.assertEqual(res["pricing_reconciliation"]["annual_required_certificates_exact"], "3.9275")
        self.assertEqual(res["pricing_reconciliation"]["annual_required_certificates_ceil"], 4)
        rep = res["art23_repurchase_and_art24_cancellation"]
        self.assertEqual(rep["repurchase_rule"], "ART23_ART22_2_50PCT_OBLIGATION_CAP")
        # ceil(0.50 * 3.9275) = ceil(1.9638) = 2 (was 0 before fix)
        self.assertEqual(rep["repurchase_cap_certificates"], 2)
        self.assertEqual(rep["repurchasable_certificates_by_oct31"], 2)
        self.assertEqual(rep["cancelled_without_compensation_nov1_certificates"], 14)
        self.assertNotIn(chr(36), json.dumps(res))

    def test_02_art9_q3_50t_crossing_fixes_both_repurchase_cap_and_naive_baseline(self) -> None:
        # Q1..Q4=20t each; Q1=Q2=40 EUR (0 certs due under 30 EUR Art. 9 credit), Q3=Q4=120 EUR.
        res = compute_2026_cbam_settlement(
            importer_eori="DE123456789012345",
            declarant_name="AlTech GmbH",
            reporting_year=2026,
            quarterly_certificate_prices_eur={"Q1": "40.00", "Q2": "40.00", "Q3": "120.00", "Q4": "120.00"},
            eur_to_usd_rate="1.0800",
            quarterly_batches={
                "Q1": [_steel_art9_item("C1", "20", "30.00")],
                "Q2": [_steel_art9_item("C2", "20", "30.00")],
                "Q3": [_steel_art9_item("C3", "20", "30.00")],
                "Q4": [_steel_art9_item("C4", "20", "30.00")],
            },
            purchased_certificates_total=20,
        )
        pr = res["pricing_reconciliation"]
        self.assertEqual(pr["annual_required_certificates_exact"], "6.5700")
        self.assertEqual(pr["annual_required_certificates_ceil"], 7)
        self.assertEqual(pr["art21_quarterly_weighted_liability_usd"], "851.48 USD")
        # Q1 and Q2 had 0 certs due under 40 EUR ETS: 6.5700 * 120 * 1.08 = 851.472 -> 851.47 USD
        # (was 0.00 USD / +851.48 USD bogus delta before fix)
        self.assertEqual(pr["naive_crossing_quarter_liability_usd"], "851.47 USD")
        self.assertEqual(pr["retroactive_reallocation_delta_usd"], "0.01 USD")
        rep = res["art23_repurchase_and_art24_cancellation"]
        # ceil(0.50 * 6.5700) = 4 (was 0 before fix -> prevented 518.40 USD artificial forfeiture)
        self.assertEqual(rep["repurchase_cap_certificates"], 4)
        self.assertEqual(rep["repurchasable_certificates_by_oct31"], 4)
        self.assertEqual(rep["repurchase_recovery_usd"], "518.40 USD")

    def test_03_art9_retroactive_q1_q2_positive_certs_shows_negative_reallocation_delta(self) -> None:
        # Q1=20t @ 70 EUR, Q2=20t @ 75 EUR, Q3=20t @ 120 EUR, Art. 9 paid=10 EUR/tCO2e.
        # Q1 and Q2 have positive certs due; Art. 21(1a) prices them at Q1/Q2 instead of Q3 (120 EUR).
        res = compute_2026_cbam_settlement(
            importer_eori="DE123456789012345",
            declarant_name="AlTech GmbH",
            reporting_year=2026,
            quarterly_certificate_prices_eur={"Q1": "70.00", "Q2": "75.00", "Q3": "120.00"},
            eur_to_usd_rate="1.0800",
            quarterly_batches={
                "Q1": [_steel_art9_item("R1", "20", "10.00")],
                "Q2": [_steel_art9_item("R2", "20", "10.00")],
                "Q3": [_steel_art9_item("R3", "20", "10.00")],
            },
            purchased_certificates_total=50,
        )
        self.assertTrue(res["retroactive_threshold_reallocation_applied"])
        pr = res["pricing_reconciliation"]
        weighted = Decimal(pr["art21_quarterly_weighted_liability_usd"].split()[0])
        naive = Decimal(pr["naive_crossing_quarter_liability_usd"].split()[0])
        delta = Decimal(pr["retroactive_reallocation_delta_usd"].split()[0])
        self.assertLess(weighted, naive)
        self.assertEqual(delta, weighted - naive)
        self.assertLess(delta, Decimal("0"))
        rep = res["art23_repurchase_and_art24_cancellation"]
        self.assertGreater(rep["repurchase_cap_certificates"], 0)

    def test_04_wave08_no_art9_receipt_id_is_byte_invariant(self) -> None:
        item = lambda cid, mass: {
            "consignment_id": cid,
            "cn_code": "72081000",
            "origin_country": "TR",
            "quantity_units": Decimal(mass),
            "direct_embedded_tco2e_per_unit": Decimal("1.8500"),
        }
        res = compute_2026_cbam_settlement(
            importer_eori="DE123456789012345",
            declarant_name="AlTech GmbH",
            reporting_year=2026,
            quarterly_certificate_prices_eur={"Q1": "70.00", "Q2": "75.00", "Q3": "95.00", "Q4": "100.00"},
            eur_to_usd_rate="1.0800",
            quarterly_batches={
                "Q1": [item("C-Q1", "20")],
                "Q2": [item("C-Q2", "20")],
                "Q3": [item("C-Q3", "20")],
                "Q4": [item("C-Q4", "20")],
            },
            purchased_certificates_total=160,
        )
        self.assertEqual(res["settlement_receipt_id"], "ALTECHS-81C80307C1BF")


if __name__ == "__main__":
    unittest.main(verbosity=2)

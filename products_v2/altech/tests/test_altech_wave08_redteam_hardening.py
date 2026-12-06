"""Wave-08 Red-Team Hardening Regression Tests for AlTech EU CBAM 2026 Suite.

Covers all 7 red-team findings with both negative and positive assertions:
1. Art. 9 origin carbon price credit priced at import quarter ETS average (invariant to empty quarters).
2. Post-decode chr(36) rejection for JSON \u0024 and XML &#36; / &#x24; escapes.
3. parse_and_validate_xml header/numeric parity (EORI, year, date, price, FX, CSCF).
4. Zero quarterly-vs-annual USD rounding/conservation drift.
5. Zero-import full-year de minimis exemption and ART23_DE_MINIMIS_100PCT_REFUND.
6. XML 1.0 illegal control characters rejected with CbamExportValidationError.
7. Negative zero (-0.0) normalized to 0.0000.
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

import altech_cbam_2026_settlement_engine as settlement_mod  # noqa: E402
import altech_cbam_quarterly_rollup as rollup_mod  # noqa: E402
import altech_cbam_xml_exporter as exporter_mod  # noqa: E402


def _base_consignments() -> list[dict[str, str]]:
    return [
        {
            "consignment_id": "W8-STEEL-1",
            "cn_code": "72081000",
            "origin_country": "TR",
            "quantity_units": "100",
            "direct_embedded_tco2e_per_unit": "1.8500",
        }
    ]


def _valid_declaration() -> dict:
    return exporter_mod.build_cbam_declaration(
        declaration_id="ALTECH-W8-2026-01",
        importer_eori="DE123456789012345",
        declarant_name="AlTech Wave08 GmbH",
        reporting_year=2026,
        reporting_date="2026-12-05",
        cbam_certificate_price_eur="80.00",
        eur_to_usd_rate="1.1000",
        consignments=_base_consignments(),
    )


class TestAlTechWave08RedTeamHardening(unittest.TestCase):
    # 1. Art. 9 origin carbon price credit uses import quarter ETS price (empty quarter invariant)
    def test_01_art9_credit_uses_quarter_ets_price_and_ignores_empty_quarters(self) -> None:
        item = {
            "consignment_id": "Q1-ART9",
            "cn_code": "72081000",
            "origin_country": "TR",
            "quantity_units": "100",
            "direct_embedded_tco2e_per_unit": "2.0000",
            "origin_carbon_price_paid_eur_per_tco2e": "20.00",
        }
        res_q1_only = settlement_mod.compute_2026_cbam_settlement(
            importer_eori="DE123456789012345",
            declarant_name="Acme Steel GmbH",
            reporting_year=2026,
            quarterly_certificate_prices_eur={"Q1": "50.00"},
            eur_to_usd_rate="1.1000",
            quarterly_batches={"Q1": [item]},
            purchased_certificates_total=100,
        )
        res_with_empty_q2 = settlement_mod.compute_2026_cbam_settlement(
            importer_eori="DE123456789012345",
            declarant_name="Acme Steel GmbH",
            reporting_year=2026,
            quarterly_certificate_prices_eur={"Q1": "50.00", "Q2": "150.00"},
            eur_to_usd_rate="1.1000",
            quarterly_batches={"Q1": [item], "Q2": []},
            purchased_certificates_total=100,
        )
        self.assertEqual(
            res_q1_only["pricing_reconciliation"]["annual_required_certificates_exact"],
            "0.0000",
        )
        self.assertEqual(
            res_with_empty_q2["pricing_reconciliation"]["annual_required_certificates_exact"],
            "0.0000",
        )
        self.assertEqual(
            res_q1_only["pricing_reconciliation"]["art21_quarterly_weighted_liability_usd"],
            "0.00 USD",
        )
        self.assertEqual(
            res_with_empty_q2["pricing_reconciliation"]["art21_quarterly_weighted_liability_usd"],
            "0.00 USD",
        )

    def test_01_art9_credit_partial_reduction_uses_own_quarter_ets_price(self) -> None:
        item = {
            "consignment_id": "Q1-ART9-PARTIAL",
            "cn_code": "72081000",
            "origin_country": "TR",
            "quantity_units": "100",
            "direct_embedded_tco2e_per_unit": "2.0000",
            "origin_carbon_price_paid_eur_per_tco2e": "10.00",
        }
        res = settlement_mod.compute_2026_cbam_settlement(
            importer_eori="DE123456789012345",
            declarant_name="Acme Steel GmbH",
            reporting_year=2026,
            quarterly_certificate_prices_eur={"Q1": "50.00", "Q2": "150.00"},
            eur_to_usd_rate="1.1000",
            quarterly_batches={"Q1": [item], "Q2": []},
            purchased_certificates_total=50,
        )
        # Gross = 200 tCO2e, Free alloc = 100 * 0.975 * 1.37 = 133.5750, Net before Art.9 = 66.4250
        # Art.9 credit at Q1 ETS 50 EUR = (200 * 10) / 50 = 40.0000 -> 26.4250 certs due
        self.assertEqual(
            res["pricing_reconciliation"]["annual_required_certificates_exact"],
            "26.4250",
        )
        self.assertEqual(
            res["pricing_reconciliation"]["art21_quarterly_weighted_liability_usd"],
            "1453.38 USD",
        )

    # 2. Post-decode chr(36) rejection for JSON \u0024 and XML &#36; / &#x24;
    def test_02_chr36_escape_bypass_rejected_in_json_and_xml(self) -> None:
        d = _valid_declaration()
        d_evil = json.loads(json.dumps(d))
        d_evil["header"]["declarant_name"] = "AlTech " + chr(36) + " GmbH"
        d_evil["receipt_sha256"] = exporter_mod.compute_canonical_sha256(d_evil)

        raw_json_escaped = json.dumps(d_evil, sort_keys=True).replace(chr(36), "\\u0024")
        ver_json = exporter_mod.verify_declaration_json(raw_json_escaped)
        self.assertFalse(ver_json["verified"])
        self.assertIn("FORBIDDEN_CHR36_IN_PARSED_JSON", ver_json["reasons"])

        xml_ok = exporter_mod.export_declaration_xml(d)
        xml_dec = xml_ok.replace("AlTech Wave08 GmbH", "AlTech &#36; GmbH").replace(
            d["receipt_sha256"], d_evil["receipt_sha256"]
        )
        ver_xml_dec = exporter_mod.parse_and_validate_xml(xml_dec)
        self.assertFalse(ver_xml_dec["verified"])
        self.assertIn("FORBIDDEN_CHR36_IN_PARSED_XML", ver_xml_dec["reasons"])

        xml_hex = xml_ok.replace("AlTech Wave08 GmbH", "AlTech &#x24; GmbH").replace(
            d["receipt_sha256"], d_evil["receipt_sha256"]
        )
        ver_xml_hex = exporter_mod.parse_and_validate_xml(xml_hex)
        self.assertFalse(ver_xml_hex["verified"])
        self.assertIn("FORBIDDEN_CHR36_IN_PARSED_XML", ver_xml_hex["reasons"])

        # Positive control: clean JSON and XML still verify
        self.assertTrue(exporter_mod.verify_declaration_json(exporter_mod.export_declaration_json(d))["verified"])
        self.assertTrue(exporter_mod.parse_and_validate_xml(xml_ok)["verified"])

    # 3. parse_and_validate_xml validates EORI, year, date, price, FX, and CSCF
    def test_03_parse_and_validate_xml_rejects_invalid_header_and_numeric_fields(self) -> None:
        d = _valid_declaration()
        d_bad = json.loads(json.dumps(d))
        d_bad["header"]["importer_eori"] = "INVALID!!"
        d_bad["header"]["reporting_year"] = 1999
        d_bad["header"]["reporting_date"] = "not-a-date"
        d_bad["header"]["cbam_certificate_price_eur"] = "-999 EUR"
        d_bad["header"]["eur_to_usd_rate"] = "NaN"
        d_bad["header"]["cross_sectoral_correction_factor"] = "1.5000"
        d_bad["receipt_sha256"] = exporter_mod.compute_canonical_sha256(d_bad)

        ver = exporter_mod.parse_and_validate_xml(exporter_mod.export_declaration_xml(d_bad))
        self.assertFalse(ver["verified"])
        self.assertIn("INVALID_IMPORTER_EORI_IN_XML", ver["reasons"])
        self.assertIn("INVALID_REPORTING_YEAR_IN_XML", ver["reasons"])
        self.assertIn("INVALID_REPORTING_DATE_IN_XML", ver["reasons"])
        self.assertIn("NEGATIVE_VALUE_IN_XML", ver["reasons"])
        self.assertIn("NON_FINITE_DECIMAL_IN_XML:INVALID_EUR_TO_USD_RATE_IN_XML", ver["reasons"])
        self.assertIn("INVALID_CSCF_RANGE_IN_XML", ver["reasons"])

        # Positive control: valid XML passes
        self.assertTrue(exporter_mod.parse_and_validate_xml(exporter_mod.export_declaration_xml(d))["verified"])

    # 4. Zero quarterly-vs-annual USD rounding conservation drift
    def test_04_quarterly_usd_sum_equals_annual_weighted_liability_exact(self) -> None:
        res = settlement_mod.compute_2026_cbam_settlement(
            importer_eori="DE123456789012345",
            declarant_name="Acme Steel GmbH",
            reporting_year=2026,
            quarterly_certificate_prices_eur={
                "Q1": "70.01", "Q2": "70.01", "Q3": "70.01", "Q4": "70.01"
            },
            eur_to_usd_rate="1.0731",
            quarterly_batches={
                f"Q{i}": [
                    {
                        "consignment_id": f"Q{i}-1",
                        "cn_code": "72081000",
                        "origin_country": "TR",
                        "quantity_units": "15",
                        "direct_embedded_tco2e_per_unit": "1.8531",
                    }
                ]
                for i in range(1, 5)
            },
            purchased_certificates_total=50,
        )
        q_sum = sum(
            Decimal(row["quarterly_weighted_liability_usd"].split()[0])
            for row in res["quarterly_pricing_breakdown"]
        )
        ann = Decimal(
            res["pricing_reconciliation"]["art21_quarterly_weighted_liability_usd"].split()[0]
        )
        self.assertEqual(ann - q_sum, Decimal("0.00"))
        self.assertNotIn(chr(36), json.dumps(res))

    # 5. Zero-import full-year de minimis exemption & 100% Art. 23 refund
    def test_05_zero_import_full_year_de_minimis_refund(self) -> None:
        rollup = rollup_mod.compute_annual_quarterly_rollup(
            importer_eori="DE123456789012345",
            declarant_name="Zero Import GmbH",
            reporting_year=2026,
            cbam_certificate_price_eur="80.00",
            eur_to_usd_rate="1.1000",
            quarterly_batches={"Q1": [], "Q2": [], "Q3": [], "Q4": []},
        )
        self.assertTrue(rollup["quarters"][-1]["mass_de_minimis_exempt"])

        res = settlement_mod.compute_2026_cbam_settlement(
            importer_eori="DE123456789012345",
            declarant_name="Zero Import GmbH",
            reporting_year=2026,
            quarterly_certificate_prices_eur={"Q1": "80", "Q2": "80", "Q3": "80", "Q4": "80"},
            eur_to_usd_rate="1.1000",
            quarterly_batches={"Q1": [], "Q2": [], "Q3": [], "Q4": []},
            purchased_certificates_total=10,
        )
        self.assertTrue(res["de_minimis_exempt_full_year"])
        rep = res["art23_repurchase_and_art24_cancellation"]
        self.assertEqual(rep["repurchase_rule"], "ART23_DE_MINIMIS_100PCT_REFUND")
        self.assertEqual(rep["repurchasable_certificates_by_oct31"], 10)
        self.assertEqual(rep["cancelled_without_compensation_nov1_certificates"], 0)
        self.assertEqual(rep["forfeiture_loss_usd"], "0.00 USD")

    # 6. XML 1.0 illegal control characters rejected with CbamExportValidationError
    def test_06_xml_control_characters_rejected_fail_closed(self) -> None:
        for bad_name in ("Acme\x0bCorp", "Acme\x00Corp", "Acme\x1fCorp"):
            with self.assertRaises(exporter_mod.CbamExportValidationError) as ctx:
                exporter_mod.export_cbam_bundle(
                    declaration_id="D-CTRL",
                    importer_eori="DE123456789012345",
                    declarant_name=bad_name,
                    reporting_year=2026,
                    reporting_date="2026-12-05",
                    cbam_certificate_price_eur="80",
                    eur_to_usd_rate="1.10",
                    consignments=_base_consignments(),
                )
            self.assertIn("INVALID_XML_CONTROL_CHAR", str(ctx.exception))

        # Positive control: standard tab/newline-free printable text succeeds
        bundle = exporter_mod.export_cbam_bundle(
            declaration_id="D-CLEAN",
            importer_eori="DE123456789012345",
            declarant_name="Acme Clean GmbH",
            reporting_year=2026,
            reporting_date="2026-12-05",
            cbam_certificate_price_eur="80",
            eur_to_usd_rate="1.10",
            consignments=_base_consignments(),
        )
        self.assertTrue(exporter_mod.parse_and_validate_xml(bundle["xml_text"])["verified"])

    # 7. Negative zero (-0.0) normalized to 0.0000
    def test_07_negative_zero_normalized_to_positive_zero(self) -> None:
        for neg_zero in ("-0.0", float("-0.0"), Decimal("-0.0000")):
            decl = exporter_mod.build_cbam_declaration(
                declaration_id="D-NZ",
                importer_eori="DE123456789012345",
                declarant_name="Acme GmbH",
                reporting_year=2026,
                reporting_date="2026-12-05",
                cbam_certificate_price_eur="80.00",
                eur_to_usd_rate="1.1000",
                consignments=[
                    {
                        "consignment_id": "C-NZ",
                        "cn_code": "72081000",
                        "origin_country": "TR",
                        "quantity_units": "100",
                        "direct_embedded_tco2e_per_unit": neg_zero,
                        "indirect_embedded_tco2e_per_unit": neg_zero,
                    }
                ],
            )
            line = decl["consignments"][0]
            self.assertEqual(line["direct_embedded_tco2e_per_unit"], "0.0000")
            self.assertEqual(line["gross_direct_tco2e"], "0.0000")
            self.assertEqual(line["gross_indirect_tco2e"], "0.0000")
            self.assertEqual(decl["totals"]["gross_direct_tco2e"], "0.0000")


if __name__ == "__main__":
    unittest.main()

"""Unit tests for AlTech EU CBAM 2026 Definitive Period XML/JSON Exporter."""

from __future__ import annotations

from decimal import Decimal
import json
from pathlib import Path
import sys
import unittest
import xml.etree.ElementTree as ET

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import altech_cbam_xml_exporter as exporter


class TestAlTechCbamXmlExporter(unittest.TestCase):
    def test_01_positive_six_sector_and_usd_carbon_price_deduction(self) -> None:
        bundle = exporter.export_cbam_bundle(
            declaration_id="ALTECH-2026-0001",
            importer_eori="DE123456789012345",
            declarant_name="AlTech Industrial Imports GmbH",
            reporting_year=2026,
            reporting_date="2026-12-04",
            cbam_certificate_price_eur=Decimal("80.00"),
            eur_to_usd_rate=Decimal("1.1000"),
            consignments=[
                {
                    "consignment_id": "STEEL-01",
                    "cn_code": "7208 10 00",
                    "origin_country": "TR",
                    "quantity_units": Decimal("100"),
                    "direct_embedded_tco2e_per_unit": Decimal("1.8500"),
                    "indirect_embedded_tco2e_per_unit": Decimal("0.2500"),
                    "origin_carbon_price_paid_usd_per_tco2e": Decimal("11.00"),
                    "origin_carbon_rebate_usd_per_tco2e": Decimal("2.20"),
                },
                {
                    "consignment_id": "ALU-01",
                    "cn_code": "76011000",
                    "origin_country": "TR",
                    "quantity_units": Decimal("20"),
                    "direct_embedded_tco2e_per_unit": Decimal("1.6000"),
                    "indirect_embedded_tco2e_per_unit": Decimal("0.4000"),
                },
                {
                    "consignment_id": "CEM-01",
                    "cn_code": "25232900",
                    "origin_country": "TR",
                    "quantity_units": Decimal("15"),
                    "direct_embedded_tco2e_per_unit": Decimal("0.7500"),
                    "indirect_embedded_tco2e_per_unit": Decimal("0.0500"),
                },
                {
                    "consignment_id": "FERT-01",
                    "cn_code": "31021010",
                    "origin_country": "EG",
                    "quantity_units": Decimal("10"),
                    "direct_embedded_tco2e_per_unit": Decimal("1.8000"),
                    "indirect_embedded_tco2e_per_unit": Decimal("0.2000"),
                },
                {
                    "consignment_id": "H2-01",
                    "cn_code": "28041000",
                    "origin_country": "TR",
                    "quantity_units": Decimal("2"),
                    "direct_embedded_tco2e_per_unit": Decimal("8.0000"),
                    "indirect_embedded_tco2e_per_unit": Decimal("0.5000"),
                },
                {
                    "consignment_id": "ELEC-01",
                    "cn_code": "27160000",
                    "origin_country": "TR",
                    "quantity_units": Decimal("50"),
                    "direct_embedded_tco2e_per_unit": Decimal("0.4200"),
                    "indirect_embedded_tco2e_per_unit": Decimal("0.0000"),
                },
            ],
        )
        decl = bundle["declaration"]
        self.assertFalse(decl["header"]["mass_de_minimis_exempt"])
        sectors = {c["sector"] for c in decl["consignments"]}
        self.assertEqual(sectors, exporter.ALL_CBAM_SECTORS)

        # Verify STEEL-01 exact Decimal arithmetic:
        # gross = 100 * (1.85 + 0.25) = 210.0000 tCO2e
        # free_alloc = 100 * 0.975 * 1.0 * 1.37 = 133.5750 tCO2e
        # net_before_art9 = 210 - 133.575 = 76.4250 tCO2e
        # net_origin_usd = 11.00 - 2.20 = 8.80 USD/tCO2e -> 8.80 / 1.10 = 8.00 EUR/tCO2e
        # origin_total_eur = 210 * 8.00 = 1680 EUR -> 1680 / 80 = 21.0000 certs credit
        # certs_due = 76.4250 - 21.0000 = 55.4250
        steel = decl["consignments"][0]
        self.assertEqual(steel["gross_direct_tco2e"], "185.0000")
        self.assertEqual(steel["gross_indirect_tco2e"], "25.0000")
        self.assertEqual(steel["gross_total_tco2e"], "210.0000")
        self.assertEqual(steel["art9_origin_credit_tco2e"], "21.0000")
        self.assertEqual(steel["certificates_to_surrender"], "55.4250")
        self.assertEqual(steel["liability_eur"], "4434.00 EUR")
        self.assertEqual(steel["liability_usd"], "4877.40 USD")

    def test_02_de_minimis_50_tonne_exemption_and_non_threshold_still_taxable(self) -> None:
        bundle = exporter.export_cbam_bundle(
            declaration_id="ALTECH-2026-0002",
            importer_eori="DE999999999999999",
            declarant_name="Small Batch Importer GmbH",
            reporting_year=2026,
            reporting_date="2026-12-04",
            cbam_certificate_price_eur=Decimal("80.00"),
            eur_to_usd_rate=Decimal("1.1000"),
            consignments=[
                {
                    "consignment_id": "STEEL-48T",
                    "cn_code": "72081000",
                    "origin_country": "TR",
                    "quantity_units": Decimal("48"),
                    "direct_embedded_tco2e_per_unit": Decimal("2.0000"),
                },
                {
                    "consignment_id": "ELEC-10MWH",
                    "cn_code": "27160000",
                    "origin_country": "TR",
                    "quantity_units": Decimal("10"),
                    "direct_embedded_tco2e_per_unit": Decimal("0.5000"),
                },
            ],
        )
        decl = bundle["declaration"]
        self.assertTrue(decl["header"]["mass_de_minimis_exempt"])
        self.assertIn(
            "ART_27_2_B_NEAR_50T_THRESHOLD_REVIEW",
            decl["header"]["anti_circumvention_flags"],
        )
        self.assertIn(
            "NON_THRESHOLD_SECTOR_STILL_TAXABLE_ELECTRICITY_OR_HYDROGEN",
            decl["header"]["anti_circumvention_flags"],
        )
        steel_line = decl["consignments"][0]
        elec_line = decl["consignments"][1]
        self.assertEqual(steel_line["exemption_status"], "ART_2A_OMNIBUS_50T_DE_MINIMIS_EXEMPT")
        self.assertEqual(steel_line["certificates_to_surrender"], "0.0000")
        self.assertEqual(elec_line["exemption_status"], "TAXABLE")
        self.assertEqual(elec_line["certificates_to_surrender"], "5.0000")

    def test_03_invalid_cn_code_and_tckn_collision_rejected(self) -> None:
        with self.assertRaises(exporter.CbamExportValidationError) as ctx_unknown:
            exporter.classify_cn_code("99999999")
        self.assertIn("CN_CODE_NOT_IN_ANNEX_I_CATALOG", str(ctx_unknown.exception))

        with self.assertRaises(exporter.CbamExportValidationError) as ctx_tckn:
            exporter.classify_cn_code("12345678901")
        self.assertIn("11DIGIT_TCKN_COLLISION", str(ctx_tckn.exception))

        with self.assertRaises(exporter.CbamExportValidationError) as ctx_alpha:
            exporter.classify_cn_code("7208ABCD")
        self.assertIn("NON_NUMERIC", str(ctx_alpha.exception))

    def test_04_negative_direct_and_indirect_emissions_rejected(self) -> None:
        with self.assertRaises(exporter.CbamExportValidationError) as ctx_dir:
            exporter.build_cbam_declaration(
                declaration_id="ALTECH-2026-NEG1",
                importer_eori="DE123456789012345",
                declarant_name="Test Co",
                reporting_year=2026,
                reporting_date="2026-12-04",
                cbam_certificate_price_eur=Decimal("80.00"),
                eur_to_usd_rate=Decimal("1.1000"),
                consignments=[
                    {
                        "consignment_id": "NEG-DIR",
                        "cn_code": "72081000",
                        "origin_country": "TR",
                        "quantity_units": Decimal("60"),
                        "direct_embedded_tco2e_per_unit": Decimal("-0.1000"),
                    }
                ],
            )
        self.assertIn("NEGATIVE_DECIMAL", str(ctx_dir.exception))

        with self.assertRaises(exporter.CbamExportValidationError) as ctx_ind:
            exporter.build_cbam_declaration(
                declaration_id="ALTECH-2026-NEG2",
                importer_eori="DE123456789012345",
                declarant_name="Test Co",
                reporting_year=2026,
                reporting_date="2026-12-04",
                cbam_certificate_price_eur=Decimal("80.00"),
                eur_to_usd_rate=Decimal("1.1000"),
                consignments=[
                    {
                        "consignment_id": "NEG-IND",
                        "cn_code": "72081000",
                        "origin_country": "TR",
                        "quantity_units": Decimal("60"),
                        "direct_embedded_tco2e_per_unit": Decimal("1.5000"),
                        "indirect_embedded_tco2e_per_unit": Decimal("-0.0100"),
                    }
                ],
            )
        self.assertIn("NEGATIVE_DECIMAL", str(ctx_ind.exception))

    def test_05_xml_round_trip_and_tamper_detection(self) -> None:
        bundle = exporter.export_cbam_bundle(
            declaration_id="ALTECH-2026-XML1",
            importer_eori="DE111222333444555",
            declarant_name="RoundTrip GmbH",
            reporting_year=2026,
            reporting_date="2026-12-04",
            cbam_certificate_price_eur=Decimal("85.00"),
            eur_to_usd_rate=Decimal("1.0850"),
            consignments=[
                {
                    "consignment_id": "CEM-100",
                    "cn_code": "25231000",
                    "origin_country": "TR",
                    "quantity_units": Decimal("100"),
                    "direct_embedded_tco2e_per_unit": Decimal("0.8200"),
                    "indirect_embedded_tco2e_per_unit": Decimal("0.0800"),
                }
            ],
        )
        root = ET.fromstring(bundle["xml_text"])
        self.assertTrue(root.tag.endswith("CBAMDefinitiveDeclaration"))

        parsed = exporter.parse_and_validate_xml(bundle["xml_text"])
        self.assertTrue(parsed["verified"])
        self.assertEqual(parsed["declaration_id"], "ALTECH-2026-XML1")
        self.assertEqual(parsed["receipt_sha256"], bundle["receipt_sha256"])
        self.assertEqual(parsed["consignment_count"], 1)

        # Tamper with totals in XML -> must fail validation.
        tampered_xml = bundle["xml_text"].replace(
            "<GrossTotalTCO2e>90.0000</GrossTotalTCO2e>",
            "<GrossTotalTCO2e>91.0000</GrossTotalTCO2e>",
            1,
        )
        # Replace in Totals section by changing second occurrence or directly checking
        if tampered_xml == bundle["xml_text"]:
            tampered_xml = bundle["xml_text"].replace("90.0000", "91.0000", 1)
        tampered_check = exporter.parse_and_validate_xml(tampered_xml)
        self.assertFalse(tampered_check["verified"])

    def test_06_deterministic_sha256_and_json_verification(self) -> None:
        kwargs = dict(
            declaration_id="ALTECH-2026-DET1",
            importer_eori="DE555666777888999",
            declarant_name="Deterministic Metals AG",
            reporting_year=2027,
            reporting_date="2026-12-04",
            cbam_certificate_price_eur=Decimal("90.00"),
            eur_to_usd_rate=Decimal("1.0957"),
            consignments=[
                {
                    "consignment_id": "ALU-80",
                    "cn_code": "76042100",
                    "origin_country": "TR",
                    "quantity_units": Decimal("80"),
                    "direct_embedded_tco2e_per_unit": Decimal("2.1000"),
                    "indirect_embedded_tco2e_per_unit": Decimal("0.3500"),
                    "origin_carbon_price_paid_usd_per_tco2e": Decimal("5.50"),
                }
            ],
        )
        b1 = exporter.export_cbam_bundle(**kwargs)
        b2 = exporter.export_cbam_bundle(**kwargs)
        self.assertEqual(b1["receipt_sha256"], b2["receipt_sha256"])
        self.assertEqual(b1["xml_sha256"], b2["xml_sha256"])
        self.assertEqual(b1["xml_text"], b2["xml_text"])
        self.assertEqual(b1["json_text"], b2["json_text"])

        ver_ok = exporter.verify_declaration_json(b1["json_text"])
        self.assertTrue(ver_ok["verified"])

        tampered_obj = json.loads(b1["json_text"])
        tampered_obj["header"]["declarant_name"] = "Altered Corp"
        ver_bad = exporter.verify_declaration_json(tampered_obj)
        self.assertFalse(ver_bad["verified"])
        self.assertIn("RECEIPT_SHA256_MISMATCH", ver_bad["reasons"])

    def test_07_chr36_zero_in_source_test_and_outputs(self) -> None:
        src_path = Path(exporter.__file__).resolve()
        test_path = Path(__file__).resolve()
        self.assertNotIn(chr(36), src_path.read_text(encoding="utf-8"))
        self.assertNotIn(chr(36), test_path.read_text(encoding="utf-8"))

        with self.assertRaises(exporter.CbamExportValidationError) as ctx:
            exporter.build_cbam_declaration(
                declaration_id=f"ALTECH-{chr(36)}BAD",
                importer_eori="DE123456789012345",
                declarant_name="Bad Currency Co",
                reporting_year=2026,
                reporting_date="2026-12-04",
                cbam_certificate_price_eur=Decimal("80.00"),
                eur_to_usd_rate=Decimal("1.1000"),
                consignments=[
                    {
                        "consignment_id": "C1",
                        "cn_code": "72081000",
                        "origin_country": "TR",
                        "quantity_units": Decimal("60"),
                        "direct_embedded_tco2e_per_unit": Decimal("1.5000"),
                    }
                ],
            )
        self.assertIn("FORBIDDEN_CHR36", str(ctx.exception))

    def test_08_annex_iii_exempt_origin_and_rebate_overflow_rejected(self) -> None:
        bundle = exporter.export_cbam_bundle(
            declaration_id="ALTECH-2026-CH1",
            importer_eori="DE777888999000111",
            declarant_name="Alpine Steel GmbH",
            reporting_year=2026,
            reporting_date="2026-12-04",
            cbam_certificate_price_eur=Decimal("80.00"),
            eur_to_usd_rate=Decimal("1.1000"),
            consignments=[
                {
                    "consignment_id": "CH-STEEL-200",
                    "cn_code": "72142000",
                    "origin_country": "CH",
                    "quantity_units": Decimal("200"),
                    "direct_embedded_tco2e_per_unit": Decimal("1.9000"),
                }
            ],
        )
        line = bundle["declaration"]["consignments"][0]
        self.assertEqual(line["exemption_status"], "ANNEX_III_EU_ETS_LINKED_ORIGIN")
        self.assertEqual(line["certificates_to_surrender"], "0.0000")
        self.assertEqual(bundle["declaration"]["totals"]["total_liability_usd"], "0.00 USD")

        with self.assertRaises(exporter.CbamExportValidationError) as ctx:
            exporter.build_cbam_declaration(
                declaration_id="ALTECH-2026-REB1",
                importer_eori="DE777888999000111",
                declarant_name="Rebate Overflow Co",
                reporting_year=2026,
                reporting_date="2026-12-04",
                cbam_certificate_price_eur=Decimal("80.00"),
                eur_to_usd_rate=Decimal("1.1000"),
                consignments=[
                    {
                        "consignment_id": "REB-1",
                        "cn_code": "72081000",
                        "origin_country": "TR",
                        "quantity_units": Decimal("60"),
                        "direct_embedded_tco2e_per_unit": Decimal("2.0000"),
                        "origin_carbon_price_paid_usd_per_tco2e": Decimal("5.00"),
                        "origin_carbon_rebate_usd_per_tco2e": Decimal("6.00"),
                    }
                ],
            )
        self.assertIn("ORIGIN_USD_REBATE_EXCEEDS_PAID", str(ctx.exception))


if __name__ == "__main__":
    unittest.main(verbosity=2)

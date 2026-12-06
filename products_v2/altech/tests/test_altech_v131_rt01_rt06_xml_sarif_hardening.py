"""Red-team regression suite for AlTech CBAM XML exporter (ALTECH-RT-01..06).

Covers:
- ALTECH-RT-01: Arbitrary XML Processing Instructions (<?evil ...?>, duplicate <?xml ...?>)
- ALTECH-RT-02: XML Comment (<!-- ... -->) and CDATA (<![CDATA[...]]>) smuggling
- ALTECH-RT-03: Smuggled child elements inside leaf nodes (<CNCode>, <ReceiptSha256>, <Regulation>)
- ALTECH-RT-04: Non-whitespace container text and element tail text smuggling
- ALTECH-RT-05: SARIF 2.1.0 chr(36) leakage sanitization
- ALTECH-RT-06: Zero-width / invisible Unicode character rejection in _require_nonempty_str
- AST 0-assert check and python3 -O safety
"""

from __future__ import annotations

import ast
import json
import pathlib
import sys
import unittest

SRC_DIR = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import altech_cbam_xml_exporter as exp  # noqa: E402


def _valid_sample() -> dict:
    return {
        "declaration_id": "ALTECH-2026-RT-01",
        "importer_eori": "DE123456789012345",
        "declarant_name": "AlTech RedTeam GmbH",
        "reporting_year": 2026,
        "reporting_date": "2026-12-05",
        "cbam_certificate_price_eur": "80.00",
        "eur_to_usd_rate": "1.1000",
        "consignments": [
            {
                "consignment_id": "STEEL-RT-100",
                "cn_code": "72081000",
                "origin_country": "TR",
                "quantity_units": "100",
                "direct_embedded_tco2e_per_unit": "1.8500",
                "indirect_embedded_tco2e_per_unit": "0.2500",
                "origin_carbon_price_paid_usd_per_tco2e": "11.00",
                "origin_carbon_rebate_usd_per_tco2e": "2.20",
            }
        ],
    }


class TestAltechRT01ToRT06Hardening(unittest.TestCase):
    def setUp(self) -> None:
        self.bundle = exp.export_cbam_bundle(**_valid_sample())
        self.xml_ok = self.bundle["xml_text"]

    def test_baseline_valid_xml_still_passes(self) -> None:
        res = exp.parse_and_validate_xml(self.xml_ok)
        self.assertTrue(res["verified"], msg=str(res))
        self.assertEqual(res["reasons"], [])

    def test_rt01_rejects_arbitrary_xml_processing_instruction(self) -> None:
        xml_pi = self.xml_ok.replace("<Header>", '<?evil payload="steal"?><Header>')
        res = exp.parse_and_validate_xml(xml_pi)
        self.assertFalse(res["verified"])
        self.assertIn("FORBIDDEN_XML_PROCESSING_INSTRUCTION", res["reasons"])

    def test_rt01_rejects_duplicate_xml_declaration(self) -> None:
        xml_dup = self.xml_ok.replace("<Header>", '<?xml version="1.0"?><Header>')
        res = exp.parse_and_validate_xml(xml_dup)
        self.assertFalse(res["verified"])
        self.assertIn("FORBIDDEN_XML_PROCESSING_INSTRUCTION", res["reasons"])

    def test_rt02_rejects_xml_comment_smuggling(self) -> None:
        xml_cmt = self.xml_ok.replace("<Header>", "<!-- smuggled --><Header>")
        res = exp.parse_and_validate_xml(xml_cmt)
        self.assertFalse(res["verified"])
        self.assertIn("FORBIDDEN_XML_COMMENT", res["reasons"])

    def test_rt02_rejects_cdata_smuggling(self) -> None:
        xml_cd = self.xml_ok.replace(
            "<CNCode>72081000</CNCode>",
            "<CNCode><![CDATA[72081000]]></CNCode>",
        )
        res = exp.parse_and_validate_xml(xml_cd)
        self.assertFalse(res["verified"])
        self.assertIn("FORBIDDEN_XML_CDATA", res["reasons"])

    def test_rt03_rejects_smuggled_child_in_leaf_cncode(self) -> None:
        xml_smug = self.xml_ok.replace(
            "<CNCode>72081000</CNCode>",
            "<CNCode>72081000<Smuggled>evil</Smuggled></CNCode>",
        )
        res = exp.parse_and_validate_xml(xml_smug)
        self.assertFalse(res["verified"])
        self.assertIn("UNEXPECTED_LEAF_CHILD_ELEMENT:CNCode", res["reasons"])

    def test_rt03_rejects_smuggled_child_in_receipt_and_regulation(self) -> None:
        xml_rec = self.xml_ok.replace("</ReceiptSha256>", "<Smuggled>x</Smuggled></ReceiptSha256>")
        res_rec = exp.parse_and_validate_xml(xml_rec)
        self.assertFalse(res_rec["verified"])
        self.assertIn("UNEXPECTED_LEAF_CHILD_ELEMENT:ReceiptSha256", res_rec["reasons"])

        xml_reg = self.xml_ok.replace("</Regulation>", "<Smuggled>x</Smuggled></Regulation>", 1)
        res_reg = exp.parse_and_validate_xml(xml_reg)
        self.assertFalse(res_reg["verified"])
        self.assertIn("UNEXPECTED_LEAF_CHILD_ELEMENT:Regulation", res_reg["reasons"])

    def test_rt04_rejects_container_text_and_tail_smuggling(self) -> None:
        xml_hdr = self.xml_ok.replace("<Header>", "<Header>HDR_SMUGGLE")
        res_hdr = exp.parse_and_validate_xml(xml_hdr)
        self.assertFalse(res_hdr["verified"])
        self.assertIn("UNEXPECTED_CONTAINER_TEXT:Header", res_hdr["reasons"])

        xml_tail = self.xml_ok.replace("</CNCode>", "</CNCode>SMUGGLED_TAIL")
        res_tail = exp.parse_and_validate_xml(xml_tail)
        self.assertFalse(res_tail["verified"])
        self.assertIn("UNEXPECTED_XML_TAIL_TEXT:CNCode", res_tail["reasons"])

    def test_rt05_sarif_sanitizes_chr36_in_uri_kind_and_reasons(self) -> None:
        s = exp.build_sarif_report(
            "bad_" + chr(36) + ".xml",
            {"verified": False, "reasons": ["ERR_" + chr(36) + "LEAK"]},
            artifact_kind="CBAM_" + chr(36) + "_XML",
        )
        s_json = json.dumps(s)
        self.assertEqual(s_json.count(chr(36)), 0)
        self.assertIn("[CHR36_REDACTED]", s_json)

    def test_rt06_rejects_zero_width_and_invisible_unicode_strings(self) -> None:
        for bad_val in ("\u200b", "\u200b\ufeff", "AlTech\u200bGmbH", "\u00ad"):
            payload = _valid_sample()
            payload["declarant_name"] = bad_val
            with self.assertRaises(exp.CbamExportValidationError) as ctx:
                exp.export_cbam_bundle(**payload)
            self.assertIn("FORBIDDEN_INVISIBLE_CHAR_DECLARANT_NAME", str(ctx.exception))

    def test_zero_ast_asserts_and_zero_chr36_in_altech_src(self) -> None:
        for py_file in sorted(SRC_DIR.glob("*.py")):
            txt = py_file.read_text(encoding="utf-8")
            self.assertEqual(txt.count(chr(36)), 0, msg=f"chr(36) in {py_file.name}")
            tree = ast.parse(txt)
            assert_cnt = sum(1 for n in ast.walk(tree) if isinstance(n, ast.Assert))
            self.assertEqual(assert_cnt, 0, msg=f"ast.Assert in {py_file.name}")


if __name__ == "__main__":
    unittest.main()

"""Security, C-level Expat/defusedxml XXE defense, canonical XML integrity, and CLI smoke tests for AlTech CBAM."""

from __future__ import annotations

import ast
from decimal import Decimal
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import altech_cbam_xml_exporter as exporter


def _sample_request() -> dict:
    return {
        "declaration_id": "ALTECH-2026-SEC-01",
        "importer_eori": "DE123456789012345",
        "declarant_name": "Original Industrial GmbH",
        "reporting_year": 2026,
        "reporting_date": "2026-12-04",
        "cbam_certificate_price_eur": "80.00",
        "eur_to_usd_rate": "1.1000",
        "consignments": [
            {
                "consignment_id": "STEEL-100T",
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


class TestAlTechCbamV11SecurityAndCli(unittest.TestCase):
    def test_01_xml_declarant_and_header_tamper_caught_by_canonical_sha256(self) -> None:
        req = _sample_request()
        bundle = exporter.export_cbam_bundle(**req)
        self.assertTrue(exporter.parse_and_validate_xml(bundle["xml_text"])["verified"])

        tampered_name = bundle["xml_text"].replace(
            "Original Industrial GmbH", "Altered Shell Corp", 1
        )
        res_name = exporter.parse_and_validate_xml(tampered_name)
        self.assertFalse(res_name["verified"])
        self.assertIn("XML_RECEIPT_SHA256_MISMATCH", res_name["reasons"])

        tampered_eori = bundle["xml_text"].replace("DE123456789012345", "FR999999999999999", 1)
        res_eori = exporter.parse_and_validate_xml(tampered_eori)
        self.assertFalse(res_eori["verified"])
        self.assertIn("XML_RECEIPT_SHA256_MISMATCH", res_eori["reasons"])

        tampered_usd = bundle["xml_text"].replace("4877.40 USD", "0.00 USD", 1)
        res_usd = exporter.parse_and_validate_xml(tampered_usd)
        self.assertFalse(res_usd["verified"])
        self.assertIn("XML_RECEIPT_SHA256_MISMATCH", res_usd["reasons"])

    def test_02_xmlns_reset_and_foreign_namespace_shadow_elements_rejected(self) -> None:
        bundle = exporter.export_cbam_bundle(**_sample_request())
        xmlns_reset = bundle["xml_text"].replace(
            "</Consignments>",
            '<Consignment xmlns=""><CNCode>99999999</CNCode></Consignment></Consignments>',
        )
        res_reset = exporter.parse_and_validate_xml(xmlns_reset)
        self.assertFalse(res_reset["verified"])
        self.assertTrue(
            any(r.startswith("XML_NAMESPACE_VIOLATION_OR_RESET") for r in res_reset["reasons"])
        )

        foreign_ns = bundle["xml_text"].replace(
            "</Header>",
            '<evil:Shadow xmlns:evil="urn:evil:ns">bypass</evil:Shadow></Header>',
        )
        res_foreign = exporter.parse_and_validate_xml(foreign_ns)
        self.assertFalse(res_foreign["verified"])
        self.assertTrue(
            any(r.startswith("XML_NAMESPACE_VIOLATION_OR_RESET") for r in res_foreign["reasons"])
        )

    def test_03_xsw_duplicate_sections_and_child_tags_rejected(self) -> None:
        bundle = exporter.export_cbam_bundle(**_sample_request())
        dup_declarant = bundle["xml_text"].replace(
            "<DeclarantName>Original Industrial GmbH</DeclarantName>",
            "<DeclarantName>Original Industrial GmbH</DeclarantName>"
            "<DeclarantName>Shadow Declarant</DeclarantName>",
            1,
        )
        res = exporter.parse_and_validate_xml(dup_declarant)
        self.assertFalse(res["verified"])
        self.assertIn("XSW_DUPLICATE_XML_ELEMENT:Header:DeclarantName", res["reasons"])

        dup_receipt = bundle["xml_text"].replace(
            "</CBAMDefinitiveDeclaration>",
            f"<Receipt><ReceiptSha256>{bundle['receipt_sha256']}</ReceiptSha256></Receipt>"
            "</CBAMDefinitiveDeclaration>",
        )
        res_rec = exporter.parse_and_validate_xml(dup_receipt)
        self.assertFalse(res_rec["verified"])
        self.assertIn("XSW_DUPLICATE_XML_ELEMENT:ROOT:Receipt", res_rec["reasons"])

    def test_04_doctype_and_entity_xxe_rejected_fail_closed(self) -> None:
        xxe = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY x "y">]><a/>'
        res = exporter.parse_and_validate_xml(xxe)
        self.assertFalse(res["verified"])
        self.assertEqual(res["reasons"], ["FORBIDDEN_XML_DOCTYPE_OR_ENTITY"])

    def test_05_mass_quantity_circumvention_for_50t_de_minimis_blocked(self) -> None:
        req = _sample_request()
        req["consignments"][0]["net_mass_kg"] = Decimal("1000")
        with self.assertRaises(exporter.CbamExportValidationError) as ctx:
            exporter.build_cbam_declaration(**req)
        self.assertIn("MASS_QUANTITY_MISMATCH_CIRCUMVENTION", str(ctx.exception))

        req_ok = _sample_request()
        req_ok["consignments"][0]["net_mass_kg"] = Decimal("99950")
        decl = exporter.build_cbam_declaration(**req_ok)
        self.assertFalse(decl["header"]["mass_de_minimis_exempt"])

    def test_06_impossible_calendar_date_and_invalid_eori_rejected(self) -> None:
        req_date = _sample_request()
        req_date["reporting_date"] = "2026-02-31"
        with self.assertRaises(exporter.CbamExportValidationError) as ctx_d:
            exporter.build_cbam_declaration(**req_date)
        self.assertIn("INVALID_CALENDAR_DATE", str(ctx_d.exception))

        req_eori = _sample_request()
        req_eori["importer_eori"] = "INVALID_EORI_999999999999"
        with self.assertRaises(exporter.CbamExportValidationError) as ctx_e:
            exporter.build_cbam_declaration(**req_eori)
        self.assertIn("INVALID_IMPORTER_EORI_FORMAT", str(ctx_e.exception))

    def test_07_electricity_nonzero_mass_rejected(self) -> None:
        req = _sample_request()
        req["consignments"] = [
            {
                "consignment_id": "ELEC-BAD-MASS",
                "cn_code": "27160000",
                "origin_country": "TR",
                "quantity_units": Decimal("10"),
                "net_mass_kg": Decimal("500"),
                "direct_embedded_tco2e_per_unit": Decimal("0.45"),
            }
        ]
        with self.assertRaises(exporter.CbamExportValidationError) as ctx:
            exporter.build_cbam_declaration(**req)
        self.assertIn("ELECTRICITY_NONZERO_MASS_NOT_ALLOWED", str(ctx.exception))

    def test_08_json_duplicate_key_and_nan_rejected(self) -> None:
        bundle = exporter.export_cbam_bundle(**_sample_request())
        dup_json = (
            '{"schema":"WRONG","schema":"'
            + bundle["declaration"]["schema"]
            + '","receipt_sha256":"'
            + bundle["receipt_sha256"]
            + '"}'
        )
        res_dup = exporter.verify_declaration_json(dup_json)
        self.assertFalse(res_dup["verified"])
        self.assertIn("DUPLICATE_JSON_KEY:schema", res_dup["reasons"])

        nan_json = '{"schema":"ALTECH-CBAM26-XML-V1","x":NaN}'
        res_nan = exporter.verify_declaration_json(nan_json)
        self.assertFalse(res_nan["verified"])
        self.assertIn("NON_FINITE_JSON_CONSTANT:NaN", res_nan["reasons"])

    def test_09_cli_export_verify_xml_sarif_and_self_test(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            in_path = root / "req.json"
            out_xml = root / "decl.xml"
            out_json = root / "decl.json"
            sarif_ok = root / "ok.sarif"
            sarif_bad = root / "bad.sarif"
            in_path.write_text(json.dumps(_sample_request()), encoding="utf-8")

            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc_self = exporter.main(["self-test"])
            self.assertEqual(rc_self, 0)
            self.assertTrue(json.loads(buf.getvalue())["ok"])

            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc_exp = exporter.main(
                    [
                        "export",
                        "--input",
                        str(in_path),
                        "--out-xml",
                        str(out_xml),
                        "--out-json",
                        str(out_json),
                        "--anchor",
                        str(root),
                    ]
                )
            self.assertEqual(rc_exp, 0)
            self.assertTrue(out_xml.is_file())
            self.assertTrue(out_json.is_file())

            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc_vok = exporter.main(
                    [
                        "verify-xml",
                        "--input",
                        str(out_xml),
                        "--sarif",
                        str(sarif_ok),
                        "--anchor",
                        str(root),
                    ]
                )
            self.assertEqual(rc_vok, 0)
            sarif_ok_obj = json.loads(sarif_ok.read_text(encoding="utf-8"))
            self.assertEqual(sarif_ok_obj["version"], "2.1.0")
            self.assertEqual(len(sarif_ok_obj["runs"][0]["results"]), 0)

            tampered_path = root / "tampered.xml"
            tampered_path.write_text(
                out_xml.read_text(encoding="utf-8").replace("Original Industrial GmbH", "Altered Corp", 1),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc_vbad = exporter.main(
                    [
                        "verify-xml",
                        "--input",
                        str(tampered_path),
                        "--sarif",
                        str(sarif_bad),
                        "--anchor",
                        str(root),
                    ]
                )
            self.assertEqual(rc_vbad, 2)
            sarif_bad_obj = json.loads(sarif_bad.read_text(encoding="utf-8"))
            rule_ids = [r["ruleId"] for r in sarif_bad_obj["runs"][0]["results"]]
            self.assertIn("XML_RECEIPT_SHA256_MISMATCH", rule_ids)

    def test_10_cli_anchor_escape_and_symlink_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            anchor = root / "jail"
            anchor.mkdir()
            outside = root / "outside.xml"
            outside.write_text("<x/>", encoding="utf-8")
            link_in_jail = anchor / "link.xml"
            os.symlink(outside, link_in_jail)

            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc_esc = exporter.main(["verify-xml", "--input", str(outside), "--anchor", str(anchor)])
            self.assertEqual(rc_esc, 1)
            self.assertIn("PATH_ESCAPES_ANCHOR", buf.getvalue())

            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc_sym = exporter.main(["verify-xml", "--input", str(link_in_jail), "--anchor", str(anchor)])
            self.assertEqual(rc_sym, 1)
            self.assertIn("SYMLINK_REJECTED", buf.getvalue())

    def test_11_chr36_zero_in_v11_test_file(self) -> None:
        self.assertNotIn(chr(36), Path(__file__).read_text(encoding="utf-8"))

    def test_12_ast_zero_unhardened_et_parser_and_zero_assert(self) -> None:
        src_path = SRC_DIR / "altech_cbam_xml_exporter.py"
        src_txt = src_path.read_text(encoding="utf-8")
        self.assertNotIn(chr(36), src_txt)
        tree = ast.parse(src_txt, filename=str(src_path))
        assert_nodes = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        self.assertEqual(len(assert_nodes), 0)
        forbidden_et_calls = [
            n.attr
            for n in ast.walk(tree)
            if isinstance(n, ast.Attribute)
            and getattr(n.value, "id", None) == "ET"
            and n.attr in {"fromstring", "parse", "XML", "iterparse", "XMLParser"}
        ]
        self.assertEqual(forbidden_et_calls, [])

        test_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        test_asserts = [n for n in ast.walk(test_tree) if isinstance(n, ast.Assert)]
        self.assertEqual(len(test_asserts), 0)

    def test_13_xxe_external_file_ssrf_param_entity_billion_laughs_and_dtd_blocked(self) -> None:
        payloads = [
            '<?xml version="1.0"?><!DOCTYPE c [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>',
            '<?xml version="1.0"?><!DOCTYPE c SYSTEM "http://127.0.0.1:9/evil.dtd"><r/>',
            '<?xml version="1.0"?><!DOCTYPE c PUBLIC "-//W3C//DTD XHTML 1.0//EN" "http://127.0.0.1:9/x.dtd"><r/>',
            '<?xml version="1.0"?><!DOCTYPE c [<!ENTITY % pe SYSTEM "http://127.0.0.1:9/pe.dtd"> %pe;]><r/>',
            (
                '<?xml version="1.0"?><!DOCTYPE lolz ['
                '<!ENTITY lol "lol"><!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">'
                '<!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">'
                ']><r>&lol2;</r>'
            ),
            '<?xml version="1.0"?><!ELEMENT CBAMDefinitiveDeclaration ANY><r/>',
            '<?xml version="1.0"?><!ATTLIST CBAMDefinitiveDeclaration id CDATA #IMPLIED><r/>',
            '<?xml version="1.0"?><!NOTATION evil SYSTEM "file:///etc/hosts"><r/>',
            '<?xml version="1.0" encoding="UTF-8" standalone="no"?><r/>',
            '<?xml version="1.0"?><r>&undeclared_ext;</r>',
        ]
        for p in payloads:
            res = exporter.parse_and_validate_xml(p)
            self.assertFalse(res["verified"], msg=p)
            self.assertEqual(res["reasons"], ["FORBIDDEN_XML_DOCTYPE_OR_ENTITY"], msg=p)
            with self.assertRaises(exporter.DefusedXmlSecurityError) as ctx:
                exporter.parse_xml_defused(p)
            self.assertEqual(ctx.exception.reason_code, "FORBIDDEN_XML_DOCTYPE_OR_ENTITY")

    def test_14_xxe_utf16_utf32_bom_non_utf8_encoding_and_cli_sarif_emission(self) -> None:
        utf16_le_xxe = (
            '<?xml version="1.0" encoding="UTF-16"?>'
            '<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>'
        ).encode("utf-16")
        utf16_be_xxe = b"\xfe\xff" + (
            '<?xml version="1.0" encoding="UTF-16BE"?><!DOCTYPE x SYSTEM "file:///etc/passwd"><x/>'
        ).encode("utf-16-be")
        utf32_le = b"\xff\xfe\x00\x00<x/>"

        for raw_bom in (utf16_le_xxe, utf16_be_xxe, utf32_le):
            res_bom = exporter.parse_and_validate_xml(raw_bom)
            self.assertFalse(res_bom["verified"])
            self.assertEqual(res_bom["reasons"], ["FORBIDDEN_XML_ENCODING_OR_BOM"])

        iso_decl = '<?xml version="1.0" encoding="ISO-8859-1"?><CBAMDefinitiveDeclaration/>'
        res_iso = exporter.parse_and_validate_xml(iso_decl)
        self.assertFalse(res_iso["verified"])
        self.assertEqual(res_iso["reasons"], ["FORBIDDEN_XML_ENCODING_OR_BOM"])

        xml11_decl = '<?xml version="1.1" encoding="UTF-8"?><CBAMDefinitiveDeclaration/>'
        res_v11 = exporter.parse_and_validate_xml(xml11_decl)
        self.assertFalse(res_v11["verified"])
        self.assertEqual(res_v11["reasons"], ["FORBIDDEN_XML_UNSUPPORTED_VERSION"])

        res_nul = exporter.parse_and_validate_xml(b"<?xml version='1.0'?><a/>\x00")
        self.assertFalse(res_nul["verified"])
        self.assertEqual(res_nul["reasons"], ["FORBIDDEN_XML_NUL_BYTE"])

        # CLI verify-xml on UTF-16LE XXE must emit SARIF 2.1.0 + return exit code 2 (no UnicodeDecodeError bypass).
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            evil_xml = root / "utf16_xxe.xml"
            sarif_out = root / "utf16_xxe.sarif"
            evil_xml.write_bytes(utf16_le_xxe)
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = exporter.main(
                    [
                        "verify-xml",
                        "--input",
                        str(evil_xml),
                        "--sarif",
                        str(sarif_out),
                        "--anchor",
                        str(root),
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertTrue(sarif_out.is_file())
            sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif_doc["version"], "2.1.0")
            rule_ids = [r["ruleId"] for r in sarif_doc["runs"][0]["results"]]
            self.assertEqual(rule_ids, ["FORBIDDEN_XML_ENCODING_OR_BOM"])

    def test_15_xinclude_and_external_xsi_schema_location_blocked(self) -> None:
        bundle = exporter.export_cbam_bundle(**_sample_request())
        xinc_payloads = [
            bundle["xml_text"].replace(
                "<Header>",
                '<Header><xi:include xmlns:xi="http://www.w3.org/2001/XInclude" href="file:///etc/passwd"/>',
                1,
            ),
            bundle["xml_text"].replace(
                "<Header>",
                '<Header xmlns:xi="https://www.w3.org/2001/XInclude">',
                1,
            ),
            bundle["xml_text"].replace(
                "<Header>",
                '<Header><include href="http://127.0.0.1:9/ssrf.xml"/>',
                1,
            ),
        ]
        for xp in xinc_payloads:
            res = exporter.parse_and_validate_xml(xp)
            self.assertFalse(res["verified"])
            self.assertEqual(res["reasons"], ["FORBIDDEN_XML_XINCLUDE"])

        xsi_payloads = [
            bundle["xml_text"].replace(
                f'schemaVersion="{exporter.SCHEMA_VERSION}"',
                f'schemaVersion="{exporter.SCHEMA_VERSION}" '
                'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
                'xsi:schemaLocation="urn:altech:eu:cbam:definitive:2026:v1 http://127.0.0.1:9/evil.xsd"',
                1,
            ),
            bundle["xml_text"].replace(
                f'schemaVersion="{exporter.SCHEMA_VERSION}"',
                f'schemaVersion="{exporter.SCHEMA_VERSION}" '
                'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
                'xsi:noNamespaceSchemaLocation="file:///etc/passwd"',
                1,
            ),
        ]
        for sp in xsi_payloads:
            res_s = exporter.parse_and_validate_xml(sp)
            self.assertFalse(res_s["verified"])
            self.assertEqual(res_s["reasons"], ["FORBIDDEN_XML_EXTERNAL_SCHEMA_LOCATION"])

    def test_16_xml_depth_attr_text_and_payload_size_caps_enforced(self) -> None:
        deep_xml = "<a>" * (exporter.MAX_XML_DEPTH + 1) + "</a>" * (exporter.MAX_XML_DEPTH + 1)
        res_deep = exporter.parse_and_validate_xml(deep_xml)
        self.assertFalse(res_deep["verified"])
        self.assertEqual(res_deep["reasons"], ["FORBIDDEN_XML_MAX_DEPTH_EXCEEDED"])

        many_attrs = " ".join(f'a{i}="1"' for i in range(exporter.MAX_ATTRS_PER_ELEM + 1))
        res_attrs = exporter.parse_and_validate_xml(f"<a {many_attrs}/>")
        self.assertFalse(res_attrs["verified"])
        self.assertEqual(res_attrs["reasons"], ["FORBIDDEN_XML_MAX_ATTRS_EXCEEDED"])

        huge_text = "<a>" + ("X" * (exporter.MAX_TEXT_NODE_CHARS + 10)) + "</a>"
        res_txt = exporter.parse_and_validate_xml(huge_text)
        self.assertFalse(res_txt["verified"])
        self.assertEqual(res_txt["reasons"], ["FORBIDDEN_XML_TEXT_TOO_LONG"])

        res_big = exporter.parse_and_validate_xml("<a>1234567890</a>", max_bytes=8)
        self.assertFalse(res_big["verified"])
        self.assertEqual(res_big["reasons"], ["XML_PAYLOAD_TOO_LARGE"])

    def test_17_defusedxml_dual_engine_hook_compatibility(self) -> None:
        class FakeDTDForbidden(Exception):
            pass

        fake_mod = types.SimpleNamespace(
            fromstring=mock.MagicMock(side_effect=FakeDTDForbidden("dtd blocked"))
        )
        with (
            mock.patch.object(exporter, "HAS_DEFUSEDXML", True),
            mock.patch.object(exporter, "_DEFUSED_ET", fake_mod),
            mock.patch.object(exporter, "_DefusedDTDForbidden", FakeDTDForbidden),
        ):
            res = exporter.parse_and_validate_xml("<a/>")
            self.assertFalse(res["verified"])
            self.assertEqual(res["reasons"], ["FORBIDDEN_XML_DOCTYPE_OR_ENTITY"])
            self.assertEqual(fake_mod.fromstring.call_count, 1)

    def test_18_cli_argument_hardening_version_bad_flags_missing_keys_and_opt_o_smoke(self) -> None:
        # 1) --version and --help return 0 cleanly without uncaught SystemExit
        ver_buf = io.StringIO()
        with mock.patch("sys.stdout", ver_buf):
            rc_ver = exporter.main(["--version"])
        self.assertEqual(rc_ver, 0)
        self.assertIn(exporter.TOOL_VERSION, ver_buf.getvalue())
        self.assertIn(exporter.SCHEMA_VERSION, ver_buf.getvalue())

        help_buf = io.StringIO()
        with mock.patch("sys.stdout", help_buf):
            rc_help = exporter.main(["--help"])
        self.assertEqual(rc_help, 0)

        # 2) Empty argv, unknown flags, abbreviated flags, and missing --input return 2 + JSON CLI_ARGUMENT_ERROR
        for bad_argv in ([], ["--bogus-flag"], ["verify-xml"], ["verify-xml", "--inp", "x.xml"]):
            err_buf = io.StringIO()
            with mock.patch("sys.stdout", err_buf):
                rc_bad = exporter.main(bad_argv)
            self.assertEqual(rc_bad, 2, msg=str(bad_argv))
            err_obj = json.loads(err_buf.getvalue())
            self.assertFalse(err_obj["ok"])
            self.assertTrue(err_obj["error"].startswith("CLI_ARGUMENT_ERROR:"))

        # 3) Control/NUL byte in CLI path, --max-bytes enforcement, missing JSON field, and python3 -O smoke test
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            nul_buf = io.StringIO()
            with mock.patch("sys.stdout", nul_buf):
                rc_nul = exporter.main(["verify-xml", "--input", "bad\x00path.xml"])
            self.assertEqual(rc_nul, 1)
            self.assertIn("CONTROL_OR_NUL_CHAR_IN_PATH", json.loads(nul_buf.getvalue())["error"])

            incomplete_req = root / "incomplete.json"
            incomplete_req.write_text(json.dumps({"importer_eori": "DE123456789012345"}), encoding="utf-8")
            miss_buf = io.StringIO()
            with mock.patch("sys.stdout", miss_buf):
                rc_miss = exporter.main(
                    ["export", "--input", str(incomplete_req), "--out-xml", str(root / "o.xml"), "--anchor", td]
                )
            self.assertEqual(rc_miss, 1)
            self.assertIn("MISSING_REQUIRED_FIELD:declaration_id", json.loads(miss_buf.getvalue())["error"])

            req_file = root / "valid_req.json"
            xml_file = root / "valid_decl.xml"
            sarif_file = root / "valid_decl.sarif"
            req_file.write_text(json.dumps(_sample_request()), encoding="utf-8")

            # --max-bytes too small -> rc=1 FILE_TOO_LARGE
            cap_buf = io.StringIO()
            with mock.patch("sys.stdout", cap_buf):
                rc_cap = exporter.main(
                    ["export", "--input", str(req_file), "--out-xml", str(xml_file), "--max-bytes", "32", "--anchor", td]
                )
            self.assertEqual(rc_cap, 1)
            self.assertIn("FILE_TOO_LARGE", json.loads(cap_buf.getvalue())["error"])

            # End-to-end subprocess CLI smoke test under python3 -O -W error
            script_path = str(SRC_DIR / "altech_cbam_xml_exporter.py")
            p_ver = subprocess.run(
                [sys.executable, "-O", "-W", "error", script_path, "--version"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_ver.returncode, 0, p_ver.stderr)

            p_st = subprocess.run(
                [sys.executable, "-O", "-W", "error", script_path, "self-test"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_st.returncode, 0, p_st.stderr)
            self.assertTrue(json.loads(p_st.stdout)["ok"])

            p_exp = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-W",
                    "error",
                    script_path,
                    "export",
                    "--input",
                    str(req_file),
                    "--out-xml",
                    str(xml_file),
                    "--anchor",
                    td,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_exp.returncode, 0, p_exp.stderr)

            p_vxml = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-W",
                    "error",
                    script_path,
                    "verify-xml",
                    "--input",
                    str(xml_file),
                    "--sarif",
                    str(sarif_file),
                    "--anchor",
                    td,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_vxml.returncode, 0, p_vxml.stderr)
            self.assertTrue(json.loads(p_vxml.stdout)["verified"])

            xxe_file = root / "smoke_xxe.xml"
            xxe_sarif = root / "smoke_xxe.sarif"
            xxe_file.write_text(
                '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><a/>',
                encoding="utf-8",
            )
            p_xxe = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-W",
                    "error",
                    script_path,
                    "verify-xml",
                    "--input",
                    str(xxe_file),
                    "--sarif",
                    str(xxe_sarif),
                    "--anchor",
                    td,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_xxe.returncode, 2, p_xxe.stderr)
            self.assertEqual(json.loads(p_xxe.stdout)["reasons"], ["FORBIDDEN_XML_DOCTYPE_OR_ENTITY"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Red-team security & EUDR regulatory compliance tests for Tahta Lab v1.2.1 (TL-SEC-01..08)."""

from __future__ import annotations

from dataclasses import replace
from datetime import date
from decimal import Decimal
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import tahtalab_eudr_dds_exporter as mod


class TestTahtaLabV121SecurityHardening(unittest.TestCase):
    def test_01_tl_sec_01_nan_infinity_bypass_in_coc_and_area_and_cost(self) -> None:
        for bad in (Decimal("NaN"), Decimal("Infinity"), Decimal("-Infinity"), Decimal("1e30")):
            coc = mod.audit_coc_mass_balance(bad, Decimal("5.0000"), Decimal("0.1000"))
            self.assertFalse(coc["passed"])
            self.assertIn("COC_NEGATIVE_OR_INVALID_VOLUME", coc["violations"])

            coc_loss = mod.audit_coc_mass_balance(Decimal("10.0000"), Decimal("5.0000"), bad)
            self.assertFalse(coc_loss["passed"])
            self.assertIn("COC_NEGATIVE_OR_INVALID_VOLUME", coc_loss["violations"])

            geo = mod.validate_rfc7946_traces_geometry(
                {"type": "Point", "coordinates": ["29.061234", "40.182654"]},
                bad,
            )
            self.assertFalse(geo["valid"])
            self.assertIn("INVALID_DECLARED_AREA_NON_POSITIVE", geo["violations"])

        lot = replace(mod.build_reference_sample_lots()[1], compliance_cost_usd=Decimal("NaN"))
        rep = mod.evaluate_dds_lot(lot)
        self.assertEqual(rep["decision"], "LOCKOUT_NON_COMPLIANT")
        self.assertIn("INVALID_COMPLIANCE_COST_USD", rep["violations"])

    def test_02_tl_sec_02_underscore_precision_spoofing_and_unicode_digits_and_exp_dos(self) -> None:
        # Underscore precision spoofing: Decimal('31.1_____') has only 1 decimal digit
        ok_u, _, _ = mod._parse_coord_with_decimals("31.1_____")
        self.assertFalse(ok_u)
        # Arabic-Indic digits accepted by raw Decimal() must be rejected
        ok_ar, _, _ = mod._parse_coord_with_decimals("\u0663\u0661.\u0666\u0660\u0668\u0660\u0660\u0660")
        self.assertFalse(ok_ar)
        # Huge Decimal exponent DoS must fail closed in O(1)
        ok_exp, _, _ = mod._parse_coord_with_decimals(Decimal("1e1000000"))
        self.assertFalse(ok_exp)
        # Huge string coordinate DoS
        ok_len, _, _ = mod._parse_coord_with_decimals("31." + "0" * 200)
        self.assertFalse(ok_len)

    def test_03_tl_sec_03_enum_strict_bool_iso2_hs_and_chronology_guards(self) -> None:
        base = mod.build_reference_sample_lots()[1]
        bad_lot = replace(
            base,
            operator_tier="enterprise",
            supply_chain_role="broker",
            country_risk_tier="ultra_low",
            country_of_production="TUR",
            deforestation_free_verified="false",  # type: ignore[arg-type]
            legally_produced_verified="false",  # type: ignore[arg-type]
            harvest_date=date(2027, 1, 15),
            market_placement_date=date(2026, 12, 30),
        )
        rep = mod.evaluate_dds_lot(bad_lot)
        self.assertEqual(rep["decision"], "LOCKOUT_NON_COMPLIANT")
        for expected in (
            "INVALID_OPERATOR_TIER",
            "INVALID_SUPPLY_CHAIN_ROLE",
            "INVALID_COUNTRY_RISK_TIER",
            "INVALID_COUNTRY_OF_PRODUCTION_ISO2",
            "INVALID_VERIFICATION_BOOLEAN",
            "HARVEST_AFTER_MARKET_PLACEMENT_DATE",
            "EUDR_ART3A_DEFORESTATION_FREE_UNVERIFIED",
            "EUDR_ART3B_LEGALITY_UNVERIFIED",
        ):
            self.assertIn(expected, rep["violations"])

        bad_hs = replace(base, hs_code="abc4407;DROP")
        rep_hs = mod.evaluate_dds_lot(bad_hs)
        self.assertEqual(rep_hs["decision"], "LOCKOUT_NON_COMPLIANT")
        self.assertIn("INVALID_HS_CODE_FORMAT", rep_hs["violations"])

    def test_04_tl_sec_04_xxe_tab_stylesheet_and_non_hex_sha_rejected(self) -> None:
        tab_system = '<?xml version="1.0"?><DueDiligenceStatement x="SYSTEM\t\x27file:///etc/passwd\x27"/>'
        res_tab = mod.verify_dds_xml(tab_system)
        self.assertFalse(res_tab["valid"])
        self.assertIn("XML_SECURITY_XXE_REJECTED", res_tab["reasons"])

        pi_style = '<?xml version="1.0"?><?xml-stylesheet type="text/xsl" href="evil.xsl"?><DueDiligenceStatement/>'
        res_pi = mod.verify_dds_xml(pi_style)
        self.assertFalse(res_pi["valid"])
        self.assertIn("XML_SECURITY_XXE_REJECTED", res_pi["reasons"])

        bundle = mod.build_dds_bundle("DE123456789012345", "Tahta Lab", mod.build_reference_sample_lots())
        xml_ok = mod.export_dds_xml(bundle)
        bad_sha = bundle["canonical_sha256"][:12] + "z" * 52
        xml_bad_sha = xml_ok.replace(bundle["canonical_sha256"], bad_sha)
        res_sha = mod.verify_dds_xml(xml_bad_sha)
        self.assertFalse(res_sha["valid"])
        self.assertIn("INVALID_RECEIPT_OR_SHA256", res_sha["reasons"])

    def test_05_tl_sec_04_xml_control_char_rejected_on_export(self) -> None:
        bundle = mod.build_dds_bundle("DE123456789012345", "Tahta Lab", mod.build_reference_sample_lots())
        bundle["operator_name"] = "Tahta\x07Lab"
        with self.assertRaises(mod.EudrExportError):
            mod.export_dds_xml(bundle)

    def test_06_tl_sec_04_cli_verify_xml_rejects_posix_fifo_without_hanging(self) -> None:
        if not hasattr(os, "mkfifo"):
            self.skipTest("POSIX mkfifo not available")
        script = SRC_DIR / "tahtalab_eudr_dds_exporter.py"
        with tempfile.TemporaryDirectory() as td:
            fifo_path = Path(td) / "trap.xml"
            os.mkfifo(fifo_path)
            proc = subprocess.run(
                [sys.executable, str(script), "--verify-xml", str(fifo_path)],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            out = json.loads(proc.stdout)
            self.assertFalse(out["valid"])
            self.assertIn("XML_FILE_NOT_REGULAR_FILE", out["reasons"])

    def test_07_tl_sec_05_sarif_path_traversal_sanitized_and_rules_complete(self) -> None:
        base = mod.build_reference_sample_lots()[1]
        evil_lot = replace(base, lot_id="../../etc/passwd\n", deforestation_free_verified=False)
        bundle = mod.build_dds_bundle("DE123456789012345", "Tahta Lab", [evil_lot])
        sarif = mod.export_sarif_report(bundle)
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["version"], mod.PACKAGE_VERSION)
        for r in sarif["runs"][0]["results"]:
            uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            self.assertNotIn("..", uri)
            self.assertNotIn("\n", uri)
            self.assertEqual(uri.count("/"), 1 if uri.startswith("lots/") else 0)
        for rule in sarif["runs"][0]["tool"]["driver"]["rules"]:
            self.assertNotEqual(rule["shortDescription"]["text"], rule["id"])

    def test_08_tl_sec_06_operator_eori_normalized_dup_lot_and_surrogate_guard(self) -> None:
        base = mod.build_reference_sample_lots()[1]
        dup_lot = replace(base, lot_id="  " + base.lot_id + "  ")
        bundle = mod.build_dds_bundle("BAD-EORI!", "   ", [base, dup_lot])
        self.assertFalse(bundle["overall_passed"])
        self.assertIn("INVALID_OPERATOR_EORI", bundle["batch_violations"])
        self.assertIn("INVALID_OPERATOR_NAME", bundle["batch_violations"])
        self.assertIn("DUPLICATE_LOT_ID", bundle["batch_violations"])

        with self.assertRaises(mod.EudrExportError):
            mod._canonical_json_bytes({"bad": "\ud800"})
        with self.assertRaises(mod.EudrExportError):
            mod._canonical_json_bytes({"bad": float("nan")})

    def test_09_tl_sec_07_non_dict_geometry_altitude_dup_vertex_and_dos_cap(self) -> None:
        res_nd = mod.validate_rfc7946_traces_geometry("not-a-dict", Decimal("2.0000"))  # type: ignore[arg-type]
        self.assertFalse(res_nd["valid"])
        self.assertIn("INVALID_GEOMETRY_OBJECT", res_nd["violations"])

        res_alt = mod.validate_rfc7946_traces_geometry(
            {"type": "Point", "coordinates": ["29.061234", "40.182654", float("nan")]},
            Decimal("2.0000"),
        )
        self.assertFalse(res_alt["valid"])
        self.assertIn("INVALID_ALTITUDE_COORD", res_alt["violations"])

        dup_v_poly = {
            "type": "Polygon",
            "coordinates": [[
                ["31.608000", "40.735000"],
                ["31.608000", "40.735000"],
                ["31.610786", "40.735000"],
                ["31.610786", "40.737113"],
                ["31.608000", "40.735000"],
            ]],
        }
        res_dup = mod.validate_rfc7946_traces_geometry(dup_v_poly, Decimal("3.0000"))
        self.assertFalse(res_dup["valid"])
        self.assertIn("POLYGON_DUPLICATE_CONSECUTIVE_VERTEX", res_dup["violations"])

        huge_ring = [["31.608000", "40.735000"]] * (mod.MAX_RING_VERTICES + 5)
        res_dos = mod.validate_rfc7946_traces_geometry(
            {"type": "Polygon", "coordinates": [huge_ring]},
            Decimal("5.0000"),
        )
        self.assertFalse(res_dos["valid"])
        self.assertIn("POLYGON_RING_EXCEEDS_MAX_VERTICES", res_dos["violations"])

    def test_10_tl_sec_08_zero_chr36_in_hardening_test_and_source(self) -> None:
        self.assertEqual(Path(mod.__file__).read_bytes().count(bytes([36])), 0)
        self.assertEqual(Path(__file__).read_bytes().count(bytes([36])), 0)


if __name__ == "__main__":
    unittest.main()

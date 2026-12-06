# SPDX-License-Identifier: MIT
"""Adversarial regression tests for Tahta Lab v1.2.2 (TL-RT-07..10) & Portfolio 0-Assert Closure."""

from __future__ import annotations

import ast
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

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import tahtalab_eudr_dds_exporter as mod


class TestTahtaLabV122Rt07Rt10Hardening(unittest.TestCase):
    def test_01_tl_rt07_zero_ast_assert_across_entire_products_v2_portfolio(self) -> None:
        src_files = sorted((REPO_ROOT / "products_v2").glob("*/src/*.py"))
        self.assertGreaterEqual(len(src_files), 18)
        offenders = []
        chr36_offenders = []
        for p in src_files:
            text = p.read_text(encoding="utf-8")
            if chr(36) in text:
                chr36_offenders.append(str(p))
            tree = ast.parse(text)
            lines = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)]
            if lines:
                offenders.append((str(p), lines))
        self.assertEqual(offenders, [], f"Remaining ast.Assert under python3 -O: {offenders}")
        self.assertEqual(chr36_offenders, [], f"ASCII-36 found in src: {chr36_offenders}")
        self.assertEqual(mod.PACKAGE_VERSION, "1.2.2")

    def test_02_tl_rt07_python_opt_o_cli_modes_and_chr36_free(self) -> None:
        script = SRC_DIR / "tahtalab_eudr_dds_exporter.py"
        for cli_args in (
            ["--self-test"],
            ["--export-sample", "--format", "json"],
            ["--export-sample", "--format", "xml"],
            ["--export-sample", "--format", "sarif"],
            ["--export-sample", "--format", "geojson"],
        ):
            proc = subprocess.run(
                [sys.executable, "-O", str(script), *cli_args],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"{cli_args} stderr={proc.stderr}")
            self.assertNotIn(chr(36), proc.stdout)

    def test_03_tl_rt08_read_xml_file_safe_rejects_symlinks_and_dirs(self) -> None:
        bundle = mod.build_dds_bundle("DE123456789012345", "Tahta Lab", mod.build_reference_sample_lots())
        xml_ok = mod.export_dds_xml(bundle)
        with tempfile.TemporaryDirectory() as td:
            real_xml = Path(td) / "real.xml"
            real_xml.write_text(xml_ok, encoding="utf-8")
            link_xml = Path(td) / "link.xml"
            os.symlink(real_xml, link_xml)
            with self.assertRaises(mod.EudrExportError) as ctx:
                mod._read_xml_file_safe(link_xml)
            self.assertIn("XML_FILE_OPEN_ERROR", str(ctx.exception))
            with self.assertRaises(mod.EudrExportError) as ctx_dir:
                mod._read_xml_file_safe(Path(td))
            self.assertIn("XML_FILE_NOT_REGULAR_FILE", str(ctx_dir.exception))
            # CLI --verify-xml on symlink must exit 1 fail-closed
            proc = subprocess.run(
                [sys.executable, "-O", str(SRC_DIR / "tahtalab_eudr_dds_exporter.py"), "--verify-xml", str(link_xml)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            parsed = json.loads(proc.stdout)
            self.assertFalse(parsed["valid"])

    def test_04_tl_rt09_verify_dds_xml_rejects_pi_smuggled_missing_duplicate_and_bad_asof(self) -> None:
        bundle = mod.build_dds_bundle("DE123456789012345", "Tahta Lab", mod.build_reference_sample_lots())
        xml_ok = mod.export_dds_xml(bundle)
        self.assertTrue(mod.verify_dds_xml(xml_ok)["valid"])

        # Arbitrary XML Processing Instruction
        xml_pi = xml_ok.replace("<Operator>", "<?evil payload?><Operator>")
        res_pi = mod.verify_dds_xml(xml_pi)
        self.assertFalse(res_pi["valid"])
        self.assertIn("XML_PROCESSING_INSTRUCTION_REJECTED", res_pi["reasons"])

        # Invalid asOf + smuggled child + missing Operator & Summary
        xml_smug = (
            f"<?xml version='1.0' encoding='utf-8'?>"
            f"<DueDiligenceStatement schemaVersion='{mod.SCHEMA_VERSION}' asOf='NOT-A-DATE' "
            f"receipt='{bundle['canonical_receipt']}' sha256='{bundle['canonical_sha256']}'>"
            f"<InjectedEvil>x</InjectedEvil>"
            f"<TimberLots><Lot id='L1' decision='PASS_DDS_READY'/></TimberLots>"
            f"</DueDiligenceStatement>"
        )
        res_smug = mod.verify_dds_xml(xml_smug)
        self.assertFalse(res_smug["valid"])
        self.assertIn("INVALID_OR_MISSING_AS_OF_DATE", res_smug["reasons"])
        self.assertIn("XML_SMUGGLED_CHILD:DueDiligenceStatement:InjectedEvil", res_smug["reasons"])
        self.assertIn("MISSING_REQUIRED_NODE:Operator", res_smug["reasons"])
        self.assertIn("MISSING_REQUIRED_NODE:Summary", res_smug["reasons"])

        # Duplicate required node
        xml_dup = xml_ok.replace("</Summary>", "</Summary><Summary/>")
        res_dup = mod.verify_dds_xml(xml_dup)
        self.assertFalse(res_dup["valid"])
        self.assertIn("DUPLICATE_REQUIRED_NODE:Summary", res_dup["reasons"])

    def test_05_tl_rt10_chr36_fail_closed_in_bundle_and_sarif_and_scientific_name_required(self) -> None:
        base_lot = mod.build_reference_sample_lots()[0]
        # Blank scientific_name rejected
        blank_sci = replace(base_lot, scientific_name="   ")
        ev_blank = mod.evaluate_dds_lot(blank_sci)
        self.assertEqual(ev_blank["decision"], "LOCKOUT_NON_COMPLIANT")
        self.assertIn("INVALID_SCIENTIFIC_NAME", ev_blank["violations"])

        # Control-char scientific_name rejected
        ctrl_sci = replace(base_lot, scientific_name="Quercus\x00robur")
        ev_ctrl = mod.evaluate_dds_lot(ctrl_sci)
        self.assertIn("INVALID_SCIENTIFIC_NAME", ev_ctrl["violations"])

        # ASCII-36 in scientific_name and operator_name rejected fail-closed
        c36_lot = replace(base_lot, scientific_name="Quercus " + chr(36) + "100")
        bundle_c36 = mod.build_dds_bundle("DE123456789012345", "Op " + chr(36) + "50", [c36_lot])
        self.assertFalse(bundle_c36["overall_passed"])
        self.assertIn("FORBIDDEN_ASCII36_IN_INPUT", bundle_c36["batch_violations"])
        self.assertIn("FORBIDDEN_ASCII36_IN_INPUT", bundle_c36["lots"][0]["violations"])

        # Tampered bundle dict with chr(36) rejected in export_sarif_report
        tampered = {
            "canonical_receipt": "TL-EUDR-DDS-V1-" + chr(36),
            "overall_passed": False,
            "batch_violations": [],
            "lots": [],
        }
        with self.assertRaises(mod.EudrExportError) as ctx_s:
            mod.export_sarif_report(tampered)
        self.assertIn("FORBIDDEN_ASCII36_IN_SARIF", str(ctx_s.exception))


if __name__ == "__main__":
    unittest.main()

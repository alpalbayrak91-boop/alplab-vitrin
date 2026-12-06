"""Regression tests for Muhur MUH-RT-06..08 security hardening.

Covers:
- MUH-RT-06: anchor boundary enforcement in audit_file_format() and load_json_file_strict()
- MUH-RT-07: zero ast.Assert statements in muhur_slsa_sarif.py (safe under python3 -O)
- MUH-RT-08: SARIF v2.1.0 tool_name / tool_version chr(36) sanitization
"""
from __future__ import annotations

import ast
import json
import pathlib
import sys
import unittest
from tempfile import TemporaryDirectory

SRC_DIR = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import muhur_slsa_sarif as ms
import muhur_v060_hardening as mh


class TestMuhurRt06ToRt08Hardening(unittest.TestCase):
    def test_rt06_audit_file_format_rejects_outside_anchor(self) -> None:
        with TemporaryDirectory() as td:
            base = pathlib.Path(td)
            sandbox = base / "sandbox"
            sandbox.mkdir()
            outside_pdf = base / "outside.pdf"
            outside_pdf.write_bytes(b"%PDF-1.4\n%clean\n%%EOF\n")

            res = mh.audit_file_format(outside_pdf, anchor=sandbox)
            self.assertFalse(res["ok"])
            self.assertEqual(res["verdict"], "OUTSIDE_ANCHOR")
            self.assertEqual(res["errors"], ["OUTSIDE_ANCHOR"])

    def test_rt06_audit_file_format_allows_inside_anchor(self) -> None:
        with TemporaryDirectory() as td:
            base = pathlib.Path(td)
            sandbox = base / "sandbox"
            sandbox.mkdir()
            inside_pdf = sandbox / "inside.pdf"
            inside_pdf.write_bytes(b"%PDF-1.4\n%clean\n%%EOF\n")

            res = mh.audit_file_format(inside_pdf, anchor=sandbox)
            self.assertTrue(res["ok"])
            self.assertEqual(res["verdict"], "OK")

    def test_rt06_load_json_file_strict_rejects_outside_anchor(self) -> None:
        with TemporaryDirectory() as td:
            base = pathlib.Path(td)
            sandbox = base / "sandbox"
            sandbox.mkdir()
            outside_json = base / "secret.json"
            outside_json.write_text('{"secret": 1}', encoding="utf-8")

            with self.assertRaises(ValueError) as ctx:
                mh.load_json_file_strict(outside_json, anchor=sandbox)
            self.assertIn("OUTSIDE_ANCHOR", str(ctx.exception))

    def test_rt06_load_json_file_strict_allows_inside_anchor(self) -> None:
        with TemporaryDirectory() as td:
            base = pathlib.Path(td)
            sandbox = base / "sandbox"
            sandbox.mkdir()
            inside_json = sandbox / "ok.json"
            inside_json.write_text('{"ok": true}', encoding="utf-8")

            data = mh.load_json_file_strict(inside_json, anchor=sandbox)
            self.assertEqual(data, {"ok": True})

    def test_rt07_zero_assert_statements_in_muhur_slsa_sarif(self) -> None:
        src_path = SRC_DIR / "muhur_slsa_sarif.py"
        tree = ast.parse(src_path.read_text(encoding="utf-8"))
        assert_nodes = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        self.assertEqual(assert_nodes, [])

    def test_rt08_sarif_sanitizes_tool_name_and_version_chr36(self) -> None:
        sarif = ms.build_sarif_v210_report(
            {"ok": True, "findings": []},
            tool_name="Muhur" + chr(36) + "Tool",
            tool_version="0.6.1" + chr(36),
        )
        raw = json.dumps(sarif, ensure_ascii=False)
        self.assertNotIn(chr(36), raw)
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "Muhur<CHR36>Tool")
        self.assertEqual(driver["version"], "0.6.1<CHR36>")


if __name__ == "__main__":
    unittest.main()

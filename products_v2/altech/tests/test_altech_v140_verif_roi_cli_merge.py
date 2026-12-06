#!/usr/bin/env python3
"""MASA-3 Verifier-First test suite for AlTech v1.4.0 `verif-roi` CLI merge & standalone ZIP.

Task: FLEX-202612060121-A4B091 (ALTECH-V140-VERIF-ROI-CLI-MERGE)
Policy: python3 -O safe (0 ast.Assert), 0 chr(36), 0.0000 USD.
"""
from __future__ import annotations

import ast
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

ALTECH_ROOT = Path(__file__).resolve().parents[1]
PROJECTS_ROOT = ALTECH_ROOT.parents[1]
SRC_DIR = ALTECH_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from altech_cbam_2026_verification_roi_engine import (
    InstallationCase,
    optimize_verification_portfolio,
    run_self_test,
)
from altech_cbam_xml_exporter import main as altech_cli_main


class TestAltechV140VerifRoiCliMerge(unittest.TestCase):
    def test_01_pyproject_version_140_and_py_modules(self) -> None:
        toml_txt = (ALTECH_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('version = "1.4.0"', toml_txt)
        self.assertIn('"altech_cbam_2026_verification_roi_engine"', toml_txt)
        self.assertNotIn(chr(36), toml_txt)

    def test_02_engine_self_test_and_zero_ast_assert(self) -> None:
        st = run_self_test()
        self.assertEqual(st["status"], "PASS")
        self.assertEqual(st["cost_usd"], "0.0000 USD")
        self.assertEqual(st["portfolio_2026_summary"]["receipt"]["receipt_id"], "ALTVROI-54E8E0A1C866")

        for rel in (
            SRC_DIR / "altech_cbam_2026_verification_roi_engine.py",
            ALTECH_ROOT / "tests" / "test_altech_v140_verif_roi_cli_merge.py",
        ):
            raw = rel.read_text(encoding="utf-8")
            self.assertNotIn(chr(36), raw)
            tree = ast.parse(raw, filename=str(rel))
            assert_nodes = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
            self.assertEqual(len(assert_nodes), 0, f"ast.Assert found in {rel}")

    def test_03_cli_verif_roi_roundtrip_and_opt_o_subprocess(self) -> None:
        req_payload = {
            "year": 2026,
            "ets_price_eur": "80.00",
            "eur_to_usd": "1.10",
            "verification_budget_usd": "15000.00",
            "installations": [
                {
                    "installation_id": "TR-CEM-PORTLAND-01",
                    "sector": "cement",
                    "annual_tonnes": "1200.00",
                    "actual_tco2e_per_t": "0.62",
                    "base_default_tco2e_per_t": "0.85",
                    "cbam_benchmark_tco2e_per_t": "0.60",
                    "verification_fee_usd": "6500.00",
                    "origin_carbon_price_eur_per_tco2e": "0.00",
                },
                {
                    "installation_id": "CN-STEEL-SLAB-01",
                    "sector": "iron_steel",
                    "annual_tonnes": "400.00",
                    "actual_tco2e_per_t": "1.45",
                    "base_default_tco2e_per_t": "2.10",
                    "cbam_benchmark_tco2e_per_t": "1.35",
                    "verification_fee_usd": "8000.00",
                    "origin_carbon_price_eur_per_tco2e": "0.00",
                },
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            in_file = Path(td) / "verif_roi_req.json"
            out_file = Path(td) / "verif_roi_out.json"
            in_file.write_text(json.dumps(req_payload), encoding="utf-8")

            rc = altech_cli_main(
                ["verif-roi", "--input", str(in_file), "--out-json", str(out_file), "--anchor", td]
            )
            self.assertEqual(rc, 0)
            out_txt = out_file.read_text(encoding="utf-8")
            self.assertNotIn(chr(36), out_txt)
            parsed = json.loads(out_txt)
            self.assertEqual(parsed["receipt"]["schema_version"], "altech-cbam-verif-roi-v1.0.0")
            self.assertEqual(Decimal(parsed["total_net_savings_usd"]), Decimal("49036.0000"))

            # Verify under python3 -O subprocess
            proc = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    str(SRC_DIR / "altech_cbam_xml_exporter.py"),
                    "verif-roi",
                    "--input",
                    str(in_file),
                    "--anchor",
                    td,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn(chr(36), proc.stdout)

    def test_04_standalone_v140_zip_integrity(self) -> None:
        zip_path = PROJECTS_ROOT / "dist" / "altech-cbam-exporter-v1.4.0-standalone.zip"
        self.assertTrue(zip_path.is_file(), f"Missing {zip_path}")
        with zipfile.ZipFile(zip_path, "r") as zf:
            names = set(zf.namelist())
            self.assertIn("MANIFEST_SHA256.json", names)
            self.assertIn("src/altech_cbam_2026_verification_roi_engine.py", names)
            self.assertIn("src/altech_cbam_xml_exporter.py", names)
            self.assertIn("pyproject.toml", names)
            man = json.loads(zf.read("MANIFEST_SHA256.json").decode("utf-8"))
            for rel, meta in man["files"].items():
                raw = zf.read(rel)
                self.assertEqual(len(raw), int(meta["bytes"]))
                self.assertEqual(hashlib.sha256(raw).hexdigest(), meta["sha256"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verifier-First remediation test suite for TahtaLab EUDR CoC Lineage Ledger v1.3.2.

Closes all 5 MASA-4 COI=0 counterexamples (CE-6..CE-10) from
NK-K9-TAHTALAB-EUDR-COC-V131-5NEWCE-20261206 (K9M4TL131-1943B2CFC7A8):
- CE-6: Exact arbitrary-precision Fraction cross-multiplication for TL-COC-006 yield ceiling.
- CE-7: Bounded Decimal exponents & high-precision quantize preventing InvalidOperation/Overflow DoS.
- CE-8: MERGE >= 2 distinct parents + passthrough HS-code conservation blocking commodity laundering.
- CE-9: Fail-closed cycle detection in trace_lot_lineage and CLI trace (compliant=False, rc=1).
- CE-10: Mandatory non-empty string species_scientific on HARVEST (EUDR Art. 9(1)(a), TL-COC-007).

Policy: Pure Python stdlib, 0 ast.Assert (python3 -O -W error safe), 0 chr(36), 0.0000 USD.
"""

from __future__ import annotations

import ast
import copy
from decimal import Decimal
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
TEST_DIR = Path(__file__).resolve().parent
for _p in (str(SRC_DIR), str(TEST_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import tahtalab_eudr_coc_lineage_ledger as coc
import test_tahtalab_eudr_coc_lineage_ledger as base_tests

FORBIDDEN_BYTE = bytes([36])


class TestTahtaLabEudrCocV132Ce6Ce10Remediation(unittest.TestCase):
    def test_00_hygiene_zero_chr36_zero_assert_and_version(self) -> None:
        src_path = Path(coc.__file__)
        src_bytes = src_path.read_bytes()
        self.assertEqual(src_bytes.count(FORBIDDEN_BYTE), 0)
        self.assertEqual(Path(__file__).read_bytes().count(FORBIDDEN_BYTE), 0)
        src_tree = ast.parse(src_bytes.decode("utf-8"), filename=str(src_path))
        self.assertEqual(sum(1 for n in ast.walk(src_tree) if isinstance(n, ast.Assert)), 0)
        self.assertGreaterEqual(tuple(int(x) for x in coc.TOOL_VERSION.split(".")), (1, 3, 2))

    def test_01_ce6_exact_cross_multiplication_blocks_28digit_yield_bypass(self) -> None:
        base = base_tests._make_valid_supply_chain()
        ledger = copy.deepcopy(base)
        ledger["lots"] = [copy.deepcopy(base["lots"][0]), copy.deepcopy(base["lots"][2])]
        ledger["lots"][0]["mass_kg"] = "100000000000000000000000000000"
        ledger["lots"][1]["inputs"] = [{"parent_lot_id": "LOT-H1", "consumed_mass_kg": "100000000000000000000000000000"}]
        ledger["lots"][1]["mass_kg"] = "65000000000000000000000000001"
        ledger["lots"][1]["waste_mass_kg"] = "34999999999999999999999999999"
        rep = coc.audit_coc_ledger(ledger)
        self.assertFalse(rep["overall_passed"])
        codes = {f["rule_id"] for f in rep["findings"]}
        self.assertIn("TL-COC-006", codes)
        # Exact boundary 65000000000000000000000000000 / 100000000000000000000000000000 == 0.6500 must pass
        ledger_ok = copy.deepcopy(ledger)
        ledger_ok["lots"][1]["mass_kg"] = "65000000000000000000000000000"
        ledger_ok["lots"][1]["waste_mass_kg"] = "35000000000000000000000000000"
        rep_ok = coc.audit_coc_ledger(ledger_ok)
        self.assertTrue(rep_ok["overall_passed"], rep_ok["findings"])

    def test_02_ce7_extreme_exponent_decimal_no_invalidop_or_overflow_crash(self) -> None:
        base = base_tests._make_valid_supply_chain()
        # Case A: 1e25 on EXPORT must not raise decimal.InvalidOperation
        ledger_a = copy.deepcopy(base)
        ledger_a["lots"] = [copy.deepcopy(base["lots"][0]), copy.deepcopy(base["lots"][4])]
        ledger_a["lots"][0]["mass_kg"] = "1e25"
        ledger_a["lots"][1]["hs_code"] = "440321"
        ledger_a["lots"][1]["inputs"] = [{"parent_lot_id": "LOT-H1", "consumed_mass_kg": "1e25"}]
        ledger_a["lots"][1]["mass_kg"] = "1e25"
        ledger_a["lots"][1]["waste_mass_kg"] = "0"
        ledger_a["lots"][1]["unit_value_usd_per_kg"] = "1.0"
        rep_a = coc.audit_coc_ledger(ledger_a)
        self.assertIsInstance(rep_a, dict)
        self.assertIn("overall_passed", rep_a)
        self.assertEqual(rep_a["chr36_count"], 0)

        # Case B: 1e500000000 extreme exponent DoS must fail closed with TL-COC-007 (no Overflow/InvalidOperation)
        ledger_b = copy.deepcopy(ledger_a)
        ledger_b["lots"][0]["mass_kg"] = "1e500000000"
        ledger_b["lots"][1]["inputs"] = [{"parent_lot_id": "LOT-H1", "consumed_mass_kg": "1e500000000"}]
        ledger_b["lots"][1]["mass_kg"] = "1e500000000"
        rep_b = coc.audit_coc_ledger(ledger_b)
        self.assertFalse(rep_b["overall_passed"])
        self.assertIn("TL-COC-007", {f["rule_id"] for f in rep_b["findings"]})

        # Case C: 1e-500000000 extreme negative exponent DoS must also fail closed with TL-COC-007
        ledger_c = copy.deepcopy(ledger_a)
        ledger_c["lots"][0]["mass_kg"] = "1e-500000000"
        rep_c = coc.audit_coc_ledger(ledger_c)
        self.assertFalse(rep_c["overall_passed"])
        self.assertIn("TL-COC-007", {f["rule_id"] for f in rep_c["findings"]})

    def test_03_ce8_merge_single_parent_and_passthrough_hs_laundering_blocked(self) -> None:
        base = base_tests._make_valid_supply_chain()
        # Single-parent MERGE + merge_lot laundering 440321 -> 940360 at 100% yield
        ledger_a = copy.deepcopy(base)
        ledger_a["lots"] = [copy.deepcopy(base["lots"][0]), copy.deepcopy(base["lots"][2])]
        ledger_a["lots"][1]["node_type"] = "MERGE"
        ledger_a["lots"][1]["process_type"] = "merge_lot"
        ledger_a["lots"][1]["hs_code"] = "940360"
        ledger_a["lots"][1]["mass_kg"] = "1000.000"
        ledger_a["lots"][1]["waste_mass_kg"] = "0.000"
        rep_a = coc.audit_coc_ledger(ledger_a)
        self.assertFalse(rep_a["overall_passed"])
        codes_a = {f["rule_id"] for f in rep_a["findings"]}
        self.assertTrue("TL-COC-006" in codes_a or "TL-COC-007" in codes_a)

        # Two-parent MERGE + merge_lot still cannot launder HS code 440321 -> 940360 at 100% yield
        ledger_b = copy.deepcopy(base)
        ledger_b["lots"] = [
            copy.deepcopy(base["lots"][0]),
            copy.deepcopy(base["lots"][1]),
            {
                "lot_id": "LOT-MERGE-LAUNDER",
                "node_type": "MERGE",
                "event_date": "2026-02-18",
                "country_iso2": "DE",
                "hs_code": "940360",
                "species_scientific": "Pinus sylvestris; Picea abies",
                "process_type": "merge_lot",
                "mass_kg": "1000.000",
                "waste_mass_kg": "0.000",
                "unit_value_usd_per_kg": "3.0000",
                "compliance_status": "COMPLIANT",
                "cutoff_verified": True,
                "inputs": [
                    {"parent_lot_id": "LOT-H1", "consumed_mass_kg": "600.000"},
                    {"parent_lot_id": "LOT-H2", "consumed_mass_kg": "400.000"},
                ],
            },
        ]
        rep_b = coc.audit_coc_ledger(ledger_b)
        self.assertFalse(rep_b["overall_passed"])
        self.assertIn("TL-COC-006", {f["rule_id"] for f in rep_b["findings"]})

    def test_04_ce9_trace_lot_lineage_and_cli_reject_cyclic_dag(self) -> None:
        base = base_tests._make_valid_supply_chain()
        cyclic = copy.deepcopy(base)
        cyclic["lots"][2]["inputs"].append({"parent_lot_id": "LOT-PLY-1", "consumed_mass_kg": "100.000"})
        rep = coc.audit_coc_ledger(cyclic)
        self.assertFalse(rep["overall_passed"])
        self.assertIn("TL-COC-001", {f["rule_id"] for f in rep["findings"]})

        tr = coc.trace_lot_lineage(cyclic, "LOT-EXP-1")
        self.assertFalse(tr["compliant"])
        self.assertGreater(len(tr["cycle_nodes"]), 0)

        with tempfile.TemporaryDirectory() as tmpdir:
            cyc_file = Path(tmpdir) / "cycle.json"
            cyc_file.write_text(json.dumps(cyclic), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-O", str(Path(coc.__file__)), "trace", "--input", str(cyc_file), "--lot-id", "LOT-EXP-1"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            parsed = json.loads(proc.stdout)
            self.assertFalse(parsed["compliant"])

    def test_05_ce10_harvest_requires_nonempty_string_species_scientific(self) -> None:
        base = base_tests._make_valid_supply_chain()
        ledger = copy.deepcopy(base)
        ledger["lots"][0]["species_scientific"] = ""
        ledger["lots"][1]["species_scientific"] = None
        rep = coc.audit_coc_ledger(ledger)
        self.assertFalse(rep["overall_passed"])
        codes = {f["rule_id"] for f in rep["findings"]}
        self.assertIn("TL-COC-007", codes)
        tr = coc.trace_lot_lineage(ledger, "LOT-EXP-1")
        self.assertFalse(tr["compliant"])


if __name__ == "__main__":
    unittest.main()

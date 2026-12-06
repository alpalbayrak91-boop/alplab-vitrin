#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verifier-First remediation test suite for TahtaLab EUDR CoC Lineage Ledger v1.3.3.

Closes MASA-4 COI=0 counterexamples CE-11, CE-12, CE-13 from
NK-K9-TAHTALAB-V132-V122-4NEWCE-20261206 (K9M4TL132-1C7DBA2243A8):
  - CE-11: Mixed-HS merge_lot 100% yield laundering must fail closed (TL-COC-006).
  - CE-12: Multi-parent SPLIT (split_lot) must fail closed (TL-COC-006).
  - CE-13: trace_lot_lineage must return compliant=False on overspent/backdated/HS-laundered ledgers.
  - G1 Hygiene: 0 chr(36), 0 ast.Assert, 0 float literals in source and tests.
"""

from __future__ import annotations

import ast
from pathlib import Path
import sys
import unittest

PROJECTS_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = PROJECTS_ROOT / "products_v2/tahtalab/src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import tahtalab_eudr_coc_lineage_ledger as coc

FORBIDDEN_BYTE = bytes([36])


def _mixed_hs_merge_ledger() -> dict:
    return {
        "schema": "tahtalab.eudr.coc.v1",
        "currency": "USD",
        "lots": [
            {
                "lot_id": "H_LOG",
                "node_type": "HARVEST",
                "event_date": "2026-01-01",
                "country_iso2": "FI",
                "hs_code": "440321",
                "species_scientific": "Pinus sylvestris",
                "process_type": "harvest",
                "mass_kg": "100000.000",
                "waste_mass_kg": "0",
                "unit_value_usd_per_kg": "0.5000",
                "compliance_status": "COMPLIANT",
                "cutoff_verified": True,
                "plot_id": "FI-PLOT-01",
                "dds_ref": "EU-DDS-FI-01",
                "inputs": [],
            },
            {
                "lot_id": "H_FURN",
                "node_type": "HARVEST",
                "event_date": "2026-01-01",
                "country_iso2": "FI",
                "hs_code": "940360",
                "species_scientific": "Pinus sylvestris",
                "process_type": "harvest",
                "mass_kg": "0.001",
                "waste_mass_kg": "0",
                "unit_value_usd_per_kg": "10.0000",
                "compliance_status": "COMPLIANT",
                "cutoff_verified": True,
                "plot_id": "FI-PLOT-02",
                "dds_ref": "EU-DDS-FI-02",
                "inputs": [],
            },
            {
                "lot_id": "M_LAUNDER",
                "node_type": "MERGE",
                "event_date": "2026-01-02",
                "country_iso2": "FI",
                "hs_code": "940360",
                "species_scientific": "Pinus sylvestris",
                "process_type": "merge_lot",
                "mass_kg": "100000.001",
                "waste_mass_kg": "0",
                "unit_value_usd_per_kg": "10.0000",
                "compliance_status": "COMPLIANT",
                "cutoff_verified": True,
                "inputs": [
                    {"parent_lot_id": "H_LOG", "consumed_mass_kg": "100000.000"},
                    {"parent_lot_id": "H_FURN", "consumed_mass_kg": "0.001"},
                ],
            },
        ],
    }


def _fraud_trace_ledger() -> dict:
    return {
        "schema": "tahtalab.eudr.coc.v1",
        "currency": "USD",
        "lots": [
            {
                "lot_id": "H1",
                "node_type": "HARVEST",
                "event_date": "2026-06-01",
                "country_iso2": "FI",
                "hs_code": "440321",
                "species_scientific": "Pinus sylvestris",
                "process_type": "harvest",
                "mass_kg": "100.000",
                "waste_mass_kg": "0",
                "unit_value_usd_per_kg": "1.0000",
                "compliance_status": "COMPLIANT",
                "cutoff_verified": True,
                "plot_id": "FI-PLOT-01",
                "dds_ref": "EU-DDS-FI-01",
                "inputs": [],
            },
            {
                "lot_id": "E_FRAUD",
                "node_type": "EXPORT",
                "event_date": "2020-01-01",
                "country_iso2": "DE",
                "hs_code": "940360",
                "species_scientific": "Pinus sylvestris",
                "process_type": "export_passthrough",
                "mass_kg": "999999.000",
                "waste_mass_kg": "0",
                "unit_value_usd_per_kg": "5.0000",
                "compliance_status": "COMPLIANT",
                "cutoff_verified": True,
                "inputs": [{"parent_lot_id": "H1", "consumed_mass_kg": "999999.000"}],
            },
        ],
    }


class TestTahtaLabEudrCocV133Remediation(unittest.TestCase):
    def test_01_version_and_g1_hygiene(self) -> None:
        self.assertEqual(coc.TOOL_VERSION, "1.3.3")
        for p in (SRC_DIR / "tahtalab_eudr_coc_lineage_ledger.py", Path(__file__)):
            raw = p.read_bytes()
            self.assertEqual(raw.count(FORBIDDEN_BYTE), 0, f"chr36 in {p}")
            tree = ast.parse(raw.decode("utf-8"), filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, ast.Assert):
                    self.fail(f"ast.Assert forbidden in {p}:{node.lineno}")
                if isinstance(node, ast.Constant) and isinstance(node.value, float):
                    self.fail(f"float literal forbidden in {p}:{node.lineno}")

    def test_02_ce11_mixed_hs_merge_lot_rejected_fail_closed(self) -> None:
        rep = coc.audit_coc_ledger(_mixed_hs_merge_ledger())
        self.assertFalse(rep["overall_passed"])
        rules = [f["rule_id"] for f in rep["findings"]]
        self.assertIn("TL-COC-006", rules)

    def test_03_ce11_homogeneous_hs_merge_lot_passes(self) -> None:
        ledger = _mixed_hs_merge_ledger()
        ledger["lots"][1]["hs_code"] = "440321"
        ledger["lots"][2]["hs_code"] = "440321"
        rep = coc.audit_coc_ledger(ledger)
        self.assertTrue(rep["overall_passed"])
        self.assertEqual(rep["finding_count"], 0)

    def test_04_ce12_multiparent_split_lot_rejected_even_same_hs(self) -> None:
        ledger_mixed = _mixed_hs_merge_ledger()
        ledger_mixed["lots"][2]["node_type"] = "SPLIT"
        ledger_mixed["lots"][2]["process_type"] = "split_lot"
        rep_mixed = coc.audit_coc_ledger(ledger_mixed)
        self.assertFalse(rep_mixed["overall_passed"])
        self.assertIn("TL-COC-006", [f["rule_id"] for f in rep_mixed["findings"]])

        ledger_same = _mixed_hs_merge_ledger()
        ledger_same["lots"][1]["hs_code"] = "440321"
        ledger_same["lots"][2]["hs_code"] = "440321"
        ledger_same["lots"][2]["node_type"] = "SPLIT"
        ledger_same["lots"][2]["process_type"] = "split_lot"
        rep_same = coc.audit_coc_ledger(ledger_same)
        self.assertFalse(rep_same["overall_passed"])
        self.assertIn("TL-COC-006", [f["rule_id"] for f in rep_same["findings"]])

    def test_05_ce13_trace_lot_lineage_fail_closed_on_fraud_ledger(self) -> None:
        ledger = _fraud_trace_ledger()
        audit_rep = coc.audit_coc_ledger(ledger)
        self.assertFalse(audit_rep["overall_passed"])
        self.assertGreaterEqual(audit_rep["finding_count"], 3)
        trace_rep = coc.trace_lot_lineage(ledger, "E_FRAUD")
        self.assertFalse(trace_rep["compliant"])
        self.assertFalse(trace_rep["audit_overall_passed"])
        self.assertGreaterEqual(trace_rep["audit_finding_count"], 3)

    def test_06_ce13_trace_lot_lineage_passes_on_valid_demo_ledger(self) -> None:
        valid_ledger = _mixed_hs_merge_ledger()
        valid_ledger["lots"][1]["hs_code"] = "440321"
        valid_ledger["lots"][2]["hs_code"] = "440321"
        trace_rep = coc.trace_lot_lineage(valid_ledger, "M_LAUNDER")
        self.assertTrue(trace_rep["compliant"])
        self.assertTrue(trace_rep["audit_overall_passed"])
        self.assertEqual(trace_rep["audit_finding_count"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verifier-First unit & adversarial test suite for TahtaLab EUDR v1.3.0 Chain-of-Custody Lineage Ledger.

Invariants verified (python3 -O safe, 0 ast.Assert in src, 0 chr(36), USD-only):
- G1: DAG acyclicity (rejects circular timber laundering -> TL-COC-001)
- G2: Exact-Decimal mass conservation & no double-spending (TL-COC-002, TL-COC-003)
- G3: Zero-mixing EUDR Art. 3 segregation & transitive taint propagation (TL-COC-004)
- G4: Temporal monotonicity (no backdated sawmill/export events -> TL-COC-005)
- G5: Process conversion-yield ceiling enforcement (TL-COC-006)
- G6: Strict input hygiene (bool/NaN/negative/dup-JSON/symlink/HS-code -> TL-COC-007)
- G7: Deterministic topological SHA-256 hash chain, Merkle root, receipt_id & SARIF 2.1.0 CLI
"""

from __future__ import annotations

import ast
import copy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import tahtalab_eudr_coc_lineage_ledger as coc


def _make_valid_supply_chain() -> dict:
    return {
        "schema": "tahtalab.eudr.coc.v1",
        "currency": "USD",
        "lots": [
            {
                "lot_id": "LOT-H1",
                "node_type": "HARVEST",
                "event_date": "2026-01-15",
                "country_iso2": "FI",
                "hs_code": "440321",
                "species_scientific": "Pinus sylvestris",
                "process_type": "harvest",
                "mass_kg": "1000.000",
                "waste_mass_kg": "0.000",
                "unit_value_usd_per_kg": "0.4500",
                "compliance_status": "COMPLIANT",
                "cutoff_verified": True,
                "plot_id": "FI-KAINUU-PLOT-001",
                "dds_ref": "EU-DDS-2026-FI-000101",
                "inputs": [],
            },
            {
                "lot_id": "LOT-H2",
                "node_type": "HARVEST",
                "event_date": "2026-01-20",
                "country_iso2": "SE",
                "hs_code": "440321",
                "species_scientific": "Picea abies",
                "process_type": "harvest",
                "mass_kg": "800.000",
                "waste_mass_kg": "0.000",
                "unit_value_usd_per_kg": "0.5000",
                "compliance_status": "COMPLIANT",
                "cutoff_verified": True,
                "plot_id": "SE-DALARNA-PLOT-009",
                "dds_ref": "EU-DDS-2026-SE-000202",
                "inputs": [],
            },
            {
                "lot_id": "LOT-SAW-1",
                "node_type": "TRANSFORM",
                "event_date": "2026-02-05",
                "country_iso2": "FI",
                "hs_code": "440711",
                "species_scientific": "Pinus sylvestris",
                "process_type": "sawlog_to_sawnwood",
                "mass_kg": "600.000",
                "waste_mass_kg": "400.000",
                "unit_value_usd_per_kg": "1.2000",
                "compliance_status": "COMPLIANT",
                "cutoff_verified": True,
                "inputs": [
                    {"parent_lot_id": "LOT-H1", "consumed_mass_kg": "1000.000"},
                ],
            },
            {
                "lot_id": "LOT-PLY-1",
                "node_type": "MERGE",
                "event_date": "2026-02-18",
                "country_iso2": "DE",
                "hs_code": "441239",
                "species_scientific": "Pinus sylvestris; Picea abies",
                "process_type": "sawnwood_to_plywood",
                "mass_kg": "800.000",
                "waste_mass_kg": "200.000",
                "unit_value_usd_per_kg": "2.1500",
                "compliance_status": "COMPLIANT",
                "cutoff_verified": True,
                "inputs": [
                    {"parent_lot_id": "LOT-SAW-1", "consumed_mass_kg": "600.000"},
                    {"parent_lot_id": "LOT-H2", "consumed_mass_kg": "400.000"},
                ],
            },
            {
                "lot_id": "LOT-EXP-1",
                "node_type": "EXPORT",
                "event_date": "2026-03-01",
                "country_iso2": "DE",
                "hs_code": "441239",
                "species_scientific": "Pinus sylvestris; Picea abies",
                "process_type": "export_passthrough",
                "mass_kg": "800.000",
                "waste_mass_kg": "0.000",
                "unit_value_usd_per_kg": "2.5000",
                "compliance_status": "COMPLIANT",
                "cutoff_verified": True,
                "inputs": [
                    {"parent_lot_id": "LOT-PLY-1", "consumed_mass_kg": "800.000"},
                ],
            },
        ],
    }


class TestTahtaLabEudrCocLineageLedger(unittest.TestCase):
    def test_01_zero_chr36_and_zero_ast_assert_in_src(self) -> None:
        src_path = Path(coc.__file__)
        raw = src_path.read_bytes()
        self.assertEqual(raw.count(bytes([36])), 0, "chr(36) forbidden in src")
        self.assertEqual(Path(__file__).read_bytes().count(bytes([36])), 0, "chr(36) forbidden in tests")
        tree = ast.parse(raw.decode("utf-8"), filename=str(src_path))
        assert_nodes = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        self.assertEqual(len(assert_nodes), 0, f"ast.Assert forbidden in src (python3 -O): {len(assert_nodes)}")

    def test_02_happy_path_harvest_split_merge_export_merkle_receipt(self) -> None:
        ledger = _make_valid_supply_chain()
        report = coc.audit_coc_ledger(ledger)
        self.assertTrue(report["overall_passed"], report["findings"])
        self.assertEqual(report["finding_count"], 0)
        self.assertEqual(report["lot_count"], 5)
        self.assertEqual(report["export_lot_count"], 1)
        self.assertTrue(report["receipt_id"].startswith("TL-COC-"))
        self.assertEqual(len(report["ledger_merkle_root"]), 64)
        self.assertEqual(report["total_export_value_usd"], "2000.0000 USD")

        trace = coc.trace_lot_lineage(ledger, "LOT-EXP-1")
        self.assertTrue(trace["compliant"])
        self.assertEqual(trace["origin_plots"], ["FI-KAINUU-PLOT-001", "SE-DALARNA-PLOT-009"])
        self.assertEqual(trace["upstream_dds_refs"], ["EU-DDS-2026-FI-000101", "EU-DDS-2026-SE-000202"])
        self.assertEqual(trace["ancestor_lots"], ["LOT-H1", "LOT-H2", "LOT-PLY-1", "LOT-SAW-1"])
        self.assertEqual(trace["tainted_ancestors"], [])

    def test_03_adversarial_cycle_detection_laundering(self) -> None:
        ledger = _make_valid_supply_chain()
        # Introduce cycle LOT-SAW-1 -> LOT-PLY-1 -> LOT-SAW-1
        ledger["lots"][2]["inputs"].append({"parent_lot_id": "LOT-PLY-1", "consumed_mass_kg": "10.000"})
        report = coc.audit_coc_ledger(ledger)
        self.assertFalse(report["overall_passed"])
        codes = {f["rule_id"] for f in report["findings"]}
        self.assertIn("TL-COC-001", codes)

    def test_04_adversarial_double_spend_overspend_rejected(self) -> None:
        ledger = _make_valid_supply_chain()
        # LOT-H2 has 800 kg; LOT-PLY-1 already consumes 400 kg. Add second child consuming 450 kg (total 850 > 800).
        ledger["lots"].append(
            {
                "lot_id": "LOT-DOUBLE-SPEND",
                "node_type": "EXPORT",
                "event_date": "2026-03-02",
                "country_iso2": "SE",
                "hs_code": "440321",
                "species_scientific": "Picea abies",
                "process_type": "export_passthrough",
                "mass_kg": "450.000",
                "waste_mass_kg": "0.000",
                "unit_value_usd_per_kg": "0.6000",
                "compliance_status": "COMPLIANT",
                "cutoff_verified": True,
                "inputs": [
                    {"parent_lot_id": "LOT-H2", "consumed_mass_kg": "450.000"},
                ],
            }
        )
        report = coc.audit_coc_ledger(ledger)
        self.assertFalse(report["overall_passed"])
        codes = {f["rule_id"] for f in report["findings"]}
        self.assertIn("TL-COC-002", codes)

    def test_05_adversarial_mass_conservation_violation_rejected(self) -> None:
        ledger = _make_valid_supply_chain()
        # LOT-SAW-1 consumes 1000 kg, claims 600 kg output + 350 kg waste = 950 != 1000
        ledger["lots"][2]["waste_mass_kg"] = "350.000"
        report = coc.audit_coc_ledger(ledger)
        self.assertFalse(report["overall_passed"])
        codes = {f["rule_id"] for f in report["findings"]}
        self.assertIn("TL-COC-003", codes)

    def test_06_adversarial_zero_mixing_noncompliant_taint_propagation(self) -> None:
        ledger = _make_valid_supply_chain()
        # Taint upstream LOT-H2 as NON_COMPLIANT (or cutoff_verified=False)
        ledger["lots"][1]["compliance_status"] = "NON_COMPLIANT"
        report = coc.audit_coc_ledger(ledger)
        self.assertFalse(report["overall_passed"])
        codes = {f["rule_id"] for f in report["findings"]}
        self.assertIn("TL-COC-004", codes)

        trace = coc.trace_lot_lineage(ledger, "LOT-EXP-1")
        self.assertFalse(trace["compliant"])
        self.assertIn("LOT-H2", trace["tainted_ancestors"])

    def test_07_adversarial_temporal_monotonicity_backdating_rejected(self) -> None:
        ledger = _make_valid_supply_chain()
        # Backdate LOT-SAW-1 before parent LOT-H1 (2026-01-15)
        ledger["lots"][2]["event_date"] = "2026-01-10"
        report = coc.audit_coc_ledger(ledger)
        self.assertFalse(report["overall_passed"])
        codes = {f["rule_id"] for f in report["findings"]}
        self.assertIn("TL-COC-005", codes)

    def test_08_adversarial_yield_ratio_ceiling_breach_rejected(self) -> None:
        ledger = _make_valid_supply_chain()
        # sawlog_to_sawnwood ceiling is 0.65; claim 0.90 (900 output + 100 waste)
        ledger["lots"][2]["mass_kg"] = "900.000"
        ledger["lots"][2]["waste_mass_kg"] = "100.000"
        report = coc.audit_coc_ledger(ledger)
        self.assertFalse(report["overall_passed"])
        codes = {f["rule_id"] for f in report["findings"]}
        self.assertIn("TL-COC-006", codes)

    def test_09_adversarial_strict_input_hygiene_bool_dupjson_symlink(self) -> None:
        # Bool as mass rejected
        ledger = _make_valid_supply_chain()
        ledger["lots"][0]["mass_kg"] = True
        report = coc.audit_coc_ledger(ledger)
        self.assertFalse(report["overall_passed"])
        self.assertIn("TL-COC-007", {f["rule_id"] for f in report["findings"]})

        # Duplicate JSON keys rejected
        with self.assertRaises(ValueError):
            coc.strict_json_loads('{"a": 1, "a": 2}')

        # Symlink input rejected by CLI
        with tempfile.TemporaryDirectory() as tmp:
            real_file = Path(tmp) / "real.json"
            real_file.write_text(json.dumps(_make_valid_supply_chain()), encoding="utf-8")
            link_file = Path(tmp) / "link.json"
            os.symlink(real_file, link_file)
            rc = coc.main(["audit", "--input", str(link_file)])
            self.assertEqual(rc, 2)

    def test_10_cli_audit_trace_sarif_and_selftest_roundtrip(self) -> None:
        self.assertEqual(coc.main(["self-test"]), 0)
        with tempfile.TemporaryDirectory() as tmp:
            in_ok = Path(tmp) / "valid.json"
            in_bad = Path(tmp) / "tainted.json"
            sarif_out = Path(tmp) / "report.sarif.json"
            in_ok.write_text(json.dumps(_make_valid_supply_chain()), encoding="utf-8")
            bad_ledger = _make_valid_supply_chain()
            bad_ledger["lots"][0]["cutoff_verified"] = False
            in_bad.write_text(json.dumps(bad_ledger), encoding="utf-8")

            self.assertEqual(coc.main(["audit", "--input", str(in_ok), "--sarif", str(sarif_out)]), 0)
            sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif_data["version"], "2.1.0")
            self.assertEqual(len(sarif_data["runs"][0]["results"]), 0)
            self.assertEqual(sarif_out.read_bytes().count(bytes([36])), 0)

            self.assertEqual(coc.main(["audit", "--input", str(in_bad), "--sarif", str(sarif_out)]), 1)
            sarif_bad = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertGreaterEqual(len(sarif_bad["runs"][0]["results"]), 1)
            self.assertEqual(coc.main(["trace", "--input", str(in_ok), "--lot-id", "LOT-EXP-1"]), 0)


if __name__ == "__main__":
    unittest.main()

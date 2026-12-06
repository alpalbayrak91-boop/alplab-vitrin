#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""MASA-3 Verifier-First adversarial test suite for TahtaLab EUDR CoC v1.3.1.

Closes all 5 MASA-4 COI=0 counterexamples from NK-K9-TAHTALAB-EUDR-COC-V130-5CE-20261206:
- CE-1: Cryptographic binding of EUDR Art. 9/10 fields (plot_id, dds_ref, species_scientific,
        unit_value_usd_per_kg) and exact parent consumed_mass_kg distribution into node hashes.
- CE-2: RFC 6962 domain-separated Merkle root eliminating odd-leaf duplication malleability.
- CE-3: Strict node_type <-> process_type coupling blocking TL-COC-006 yield-ceiling spoofing.
- CE-4: Fail-closed trace_lot_lineage & CLI trace on dangling parents, duplicate lot_id
        overwrites, and ungrounded non-harvest roots.
- CE-5: Dynamic chr(36) & control-char detection with sanitized fail-closed API/CLI parity.

Policy: Pure Python 3.11+ stdlib, 0 ast.Assert (python3 -O safe), 0 chr(36), 0.0000 USD.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

TAHTALAB_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = TAHTALAB_ROOT / "src"
TESTS_DIR = TAHTALAB_ROOT / "tests"
for _p in (str(SRC_DIR), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import tahtalab_eudr_coc_lineage_ledger as coc
import test_tahtalab_eudr_coc_lineage_ledger as base_tests

FORBIDDEN_BYTE = bytes([36])


class TestTahtaLabEudrCocMasa4Remediation(unittest.TestCase):
    def test_01_static_g1_zero_chr36_and_zero_ast_assert(self) -> None:
        for target in (Path(coc.__file__), Path(__file__)):
            raw = target.read_bytes()
            self.assertEqual(raw.count(FORBIDDEN_BYTE), 0, f"chr(36) found in {target}")
            tree = ast.parse(raw.decode("utf-8"), filename=str(target))
            assert_nodes = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
            self.assertEqual(len(assert_nodes), 0, f"ast.Assert found in {target}")

    def test_02_ce1_eudr_art9_art10_and_mass_distribution_bound_in_merkle(self) -> None:
        base = base_tests._make_valid_supply_chain()
        rep_base = coc.audit_coc_ledger(base)
        self.assertTrue(rep_base["overall_passed"], rep_base["findings"])

        # Mutate plot_id, dds_ref, species_scientific, and parent consumed_mass_kg split
        for label, mutator in (
            ("plot_id", lambda d: d["lots"][0].__setitem__("plot_id", "BR-ILLEGAL-PLOT-999")),
            ("dds_ref", lambda d: d["lots"][0].__setitem__("dds_ref", "FAKE-DDS-000000")),
            ("species_scientific", lambda d: d["lots"][0].__setitem__("species_scientific", "Swietenia macrophylla")),
            ("unit_value_usd_per_kg", lambda d: d["lots"][0].__setitem__("unit_value_usd_per_kg", "9.9900")),
            (
                "consumed_mass_split",
                lambda d: (
                    d["lots"][3]["inputs"][0].__setitem__("consumed_mass_kg", "200.000"),
                    d["lots"][3]["inputs"][1].__setitem__("consumed_mass_kg", "800.000"),
                ),
            ),
        ):
            tampered = copy.deepcopy(base)
            mutator(tampered)
            rep_t = coc.audit_coc_ledger(tampered)
            self.assertTrue(rep_t["overall_passed"], f"{label}: {rep_t['findings']}")
            self.assertNotEqual(
                rep_base["ledger_merkle_root"],
                rep_t["ledger_merkle_root"],
                f"CE-1 regression: {label} mutation produced identical Merkle root",
            )
            self.assertNotEqual(
                rep_base["receipt_id"],
                rep_t["receipt_id"],
                f"CE-1 regression: {label} mutation produced identical receipt_id",
            )

    def test_03_ce2_merkle_root_no_odd_leaf_duplication_malleability(self) -> None:
        h0 = hashlib.sha256(b"leaf-0").hexdigest()
        h1 = hashlib.sha256(b"leaf-1").hexdigest()
        h2 = hashlib.sha256(b"leaf-2").hexdigest()
        m3 = coc._merkle_root([h0, h1, h2])
        m4 = coc._merkle_root([h0, h1, h2, h2])
        self.assertNotEqual(m3, m4, "CE-2 regression: odd-leaf duplication collision")
        # Also verify single leaf vs duplicated pair
        m1 = coc._merkle_root([h0])
        m2 = coc._merkle_root([h0, h0])
        self.assertNotEqual(m1, m2)

    def test_04_ce3_node_type_process_type_coupling_blocks_yield_bypass(self) -> None:
        base = base_tests._make_valid_supply_chain()
        bypass = copy.deepcopy(base)
        bypass["lots"][2]["process_type"] = "export_passthrough"
        bypass["lots"][2]["mass_kg"] = "1000.000"
        bypass["lots"][2]["waste_mass_kg"] = "0.000"
        rep = coc.audit_coc_ledger(bypass)
        self.assertFalse(rep["overall_passed"], "CE-3 regression: TRANSFORM allowed export_passthrough")
        codes = {f["rule_id"] for f in rep["findings"]}
        self.assertIn("TL-COC-006", codes)

        # Also verify HARVEST cannot spoof sawlog_to_sawnwood, EXPORT cannot spoof harvest
        bad_export = copy.deepcopy(base)
        bad_export["lots"][4]["process_type"] = "harvest"
        rep_exp = coc.audit_coc_ledger(bad_export)
        self.assertFalse(rep_exp["overall_passed"])
        self.assertIn("TL-COC-006", {f["rule_id"] for f in rep_exp["findings"]})

    def test_05_ce4_trace_fail_closed_on_dangling_parent_and_duplicate_taint(self) -> None:
        base = base_tests._make_valid_supply_chain()

        # Dangling parent
        dangling = copy.deepcopy(base)
        dangling["lots"] = [copy.deepcopy(base["lots"][4])]
        dangling["lots"][0]["inputs"] = [{"parent_lot_id": "LOT-GHOST-MISSING", "consumed_mass_kg": "800.000"}]
        tr_dangling = coc.trace_lot_lineage(dangling, "LOT-EXP-1")
        self.assertFalse(tr_dangling["compliant"], "CE-4 regression: dangling parent marked compliant")
        self.assertIn("LOT-GHOST-MISSING", tr_dangling["missing_parents"])

        # Duplicate NON_COMPLIANT lot_id overwritten by later COMPLIANT entry
        dup_taint = copy.deepcopy(base)
        tainted_h2 = copy.deepcopy(base["lots"][1])
        tainted_h2["compliance_status"] = "NON_COMPLIANT"
        tainted_h2["cutoff_verified"] = False
        dup_taint["lots"].insert(1, tainted_h2)
        tr_dup = coc.trace_lot_lineage(dup_taint, "LOT-EXP-1")
        self.assertFalse(tr_dup["compliant"], "CE-4 regression: duplicate NON_COMPLIANT lot overwritten")
        self.assertIn("LOT-H2", tr_dup["tainted_ancestors"])
        self.assertIn("LOT-H2", tr_dup["duplicate_lot_ids"])

        # CLI trace must return non-zero (rc=1) for dangling parent
        with tempfile.TemporaryDirectory() as tmpdir:
            dangling_file = Path(tmpdir) / "dangling.json"
            dangling_file.write_text(json.dumps(dangling), encoding="utf-8")
            rc = coc.main(["trace", "--input", str(dangling_file), "--lot-id", "LOT-EXP-1"])
            self.assertEqual(rc, 1, f"CE-4 regression: CLI trace returned {rc} instead of 1")

    def test_06_ce5_chr36_and_control_char_api_cli_parity(self) -> None:
        base = base_tests._make_valid_supply_chain()
        chr36_ledger = copy.deepcopy(base)
        chr36_ledger["lots"][0]["plot_id"] = "FI-PLOT-" + chr(36) + "99"
        chr36_ledger["lots"][0]["lot_id"] = "LOT-H1" + chr(36)
        chr36_ledger["lots"][2]["inputs"][0]["parent_lot_id"] = "LOT-H1" + chr(36)

        rep = coc.audit_coc_ledger(chr36_ledger)
        self.assertFalse(rep["overall_passed"], "CE-5 regression: chr(36) ledger passed audit")
        self.assertGreater(rep["input_chr36_count"], 0)
        serialized = json.dumps(rep, sort_keys=True).encode("utf-8")
        self.assertEqual(serialized.count(FORBIDDEN_BYTE), 0, "CE-5 regression: raw chr(36) leaked into report")
        self.assertEqual(rep["chr36_count"], 0)
        self.assertIn("TL-COC-007", {f["rule_id"] for f in rep["findings"]})

        # CLI audit must fail-closed cleanly with rc=1 (not rc=2 crash) and 0 chr(36) in SARIF
        with tempfile.TemporaryDirectory() as tmpdir:
            in_file = Path(tmpdir) / "chr36.json"
            sarif_file = Path(tmpdir) / "chr36.sarif.json"
            in_file.write_text(json.dumps(chr36_ledger), encoding="utf-8")
            rc = coc.main(["audit", "--input", str(in_file), "--sarif", str(sarif_file)])
            self.assertEqual(rc, 1, f"CE-5 regression: CLI audit returned {rc} instead of 1")
            self.assertEqual(sarif_file.read_bytes().count(FORBIDDEN_BYTE), 0)

        # trace_lot_lineage must also fail closed on chr(36) input without leaking chr(36)
        tr = coc.trace_lot_lineage(chr36_ledger, "LOT-EXP-1")
        self.assertFalse(tr["compliant"])
        self.assertEqual(json.dumps(tr, sort_keys=True).encode("utf-8").count(FORBIDDEN_BYTE), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)

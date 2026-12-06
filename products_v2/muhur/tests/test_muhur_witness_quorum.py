"""Verifier-First (MASA-3) unit & adversarial tests for Muhur v0.7.0 C2SP tlog-checkpoint & k-of-n Witness Quorum."""

from __future__ import annotations

import ast
import base64
import json
import pathlib
import sys
import unittest

SRC_DIR = pathlib.Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from muhur_witness_quorum import (  # type: ignore
    QUORUM_VERSION,
    TlogCheckpoint,
    WitnessCosignature,
    build_checkpoint_from_manifest,
    build_quorum_sarif_report,
    detect_split_view_equivocation,
    format_c2sp_checkpoint,
    sign_checkpoint_hmac,
    verify_witness_quorum,
)


class TestMuhurWitnessQuorum(unittest.TestCase):
    def setUp(self) -> None:
        self.origin = "alplab.muhur/v0.7.0/prod-log"
        self.root_hex = "a" * 64
        self.root_hex_alt = "b" * 64
        self.cp = TlogCheckpoint(
            origin=self.origin,
            tree_size=42,
            root_hash_hex=self.root_hex,
        )
        self.trusted = {
            "witness-istanbul-01": "key-ist-alpha-01",
            "witness-frankfurt-02": "key-fra-beta-02",
            "witness-tokyo-03": "key-tyo-gamma-03",
        }

    def test_g1_zero_ast_assert_and_zero_chr36_in_module(self) -> None:
        mod_path = SRC_DIR / "muhur_witness_quorum.py"
        raw = mod_path.read_bytes()
        self.assertNotIn(bytes([36]), raw)
        tree = ast.parse(raw.decode("utf-8"))
        assert_nodes = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        self.assertEqual(assert_nodes, [], f"G1 violation: ast.Assert found at lines {assert_nodes}")

    def test_c2sp_checkpoint_3line_format_and_manifest_bridge(self) -> None:
        note = format_c2sp_checkpoint(self.cp)
        lines = note.splitlines()
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[0], self.origin)
        self.assertEqual(lines[1], "42")
        self.assertEqual(base64.b64decode(lines[2]), bytes.fromhex(self.root_hex))
        self.assertTrue(note.endswith("\n"))

        fake_manifest = {
            "files": [{"path": "a.txt"}, {"path": "b.txt"}],
            "merkle_root_sha256": self.root_hex,
        }
        cp2 = build_checkpoint_from_manifest(self.origin, fake_manifest)
        self.assertEqual(cp2.tree_size, 2)
        self.assertEqual(cp2.root_hash_hex, self.root_hex)

    def test_valid_2_of_3_quorum_passes_with_receipt_and_clean_sarif(self) -> None:
        sigs = [
            sign_checkpoint_hmac(self.cp, "witness-istanbul-01", self.trusted["witness-istanbul-01"], 1764980000),
            sign_checkpoint_hmac(self.cp, "witness-frankfurt-02", self.trusted["witness-frankfurt-02"], 1764980005),
        ]
        res = verify_witness_quorum(self.cp, sigs, self.trusted, threshold_k=2)
        self.assertTrue(res["quorum_satisfied"])
        self.assertEqual(res["valid_distinct_witnesses"], 2)
        self.assertEqual(res["violation_count"], 0)
        self.assertTrue(res["quorum_receipt_id"].startswith("QUORUM-"))
        self.assertEqual(res["version"], QUORUM_VERSION)
        sarif = build_quorum_sarif_report(res)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 0)
        self.assertNotIn(chr(36), json.dumps(res, sort_keys=True))
        self.assertNotIn(chr(36), json.dumps(sarif, sort_keys=True))

    def test_quorum_001_split_view_equivocation_detected(self) -> None:
        cp_fork = TlogCheckpoint(origin=self.origin, tree_size=42, root_hash_hex=self.root_hex_alt)
        eq = detect_split_view_equivocation([self.cp, cp_fork])
        self.assertTrue(eq["equivocation_detected"])
        self.assertEqual(eq["violations"][0]["rule_id"], "MUHUR-QUORUM-001")

    def test_quorum_002_sybil_duplicate_witness_rejected(self) -> None:
        s1 = sign_checkpoint_hmac(self.cp, "witness-istanbul-01", self.trusted["witness-istanbul-01"], 1764980000)
        s1_dup = sign_checkpoint_hmac(self.cp, "witness-istanbul-01", self.trusted["witness-istanbul-01"], 1764980001)
        res = verify_witness_quorum(self.cp, [s1, s1_dup], self.trusted, threshold_k=2)
        self.assertFalse(res["quorum_satisfied"])
        rule_ids = {v["rule_id"] for v in res["violations"]}
        self.assertIn("MUHUR-QUORUM-002", rule_ids)
        self.assertIn("MUHUR-QUORUM-005", rule_ids)

    def test_quorum_003_untrusted_witness_and_004_forged_sig_rejected(self) -> None:
        s_rogue = sign_checkpoint_hmac(self.cp, "rogue-witness-99", "rogue-key", 1764980000)
        s_good = sign_checkpoint_hmac(self.cp, "witness-istanbul-01", self.trusted["witness-istanbul-01"], 1764980000)
        s_tampered = WitnessCosignature(
            witness_id="witness-frankfurt-02",
            timestamp_unix=1764980005,
            signature_hex="0" * 64,
        )
        res = verify_witness_quorum(self.cp, [s_rogue, s_good, s_tampered], self.trusted, threshold_k=2)
        self.assertFalse(res["quorum_satisfied"])
        rule_ids = {v["rule_id"] for v in res["violations"]}
        self.assertIn("MUHUR-QUORUM-003", rule_ids)
        self.assertIn("MUHUR-QUORUM-004", rule_ids)
        self.assertIn("MUHUR-QUORUM-005", rule_ids)

    def test_quorum_005_invalid_threshold_rejected_fail_closed(self) -> None:
        s1 = sign_checkpoint_hmac(self.cp, "witness-istanbul-01", self.trusted["witness-istanbul-01"], 1764980000)
        res_zero = verify_witness_quorum(self.cp, [s1], self.trusted, threshold_k=0)
        self.assertFalse(res_zero["quorum_satisfied"])
        self.assertIn("MUHUR-QUORUM-005", {v["rule_id"] for v in res_zero["violations"]})

        res_bool = verify_witness_quorum(self.cp, [s1], self.trusted, threshold_k=True)  # type: ignore[arg-type]
        self.assertFalse(res_bool["quorum_satisfied"])
        self.assertIn("MUHUR-QUORUM-005", {v["rule_id"] for v in res_bool["violations"]})


if __name__ == "__main__":
    unittest.main()

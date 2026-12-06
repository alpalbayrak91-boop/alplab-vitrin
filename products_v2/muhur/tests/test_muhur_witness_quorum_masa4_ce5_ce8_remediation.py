"""Verifier-First (MASA-3) regression tests closing MASA-4 COI=0 counterexamples CE-5..CE-8
(NK-K9-MUHUR-V071-WITNESS-QUORUM-4NEWCE-20261206 / K9M4M71-8D50815F6251) on muhur_witness_quorum.py:
  - CE-5: Unauthenticated Byzantine cosignature front-running MUST NOT lock out honest witnesses
          (valid_witness_set only records HMAC-verified witnesses; Sybil duplicate still blocked).
  - CE-6: Adversarial threshold_k containing chr(36) MUST NOT crash verify_witness_quorum with
          ValueError DoS in _canonical_sha256; output & SARIF emit zero chr(36) bytes.
  - CE-7: _validate_hex64 MUST reject ASCII spaces (64 spaces / 0-byte root), CR/LF padded
          truncated hashes, and any non-hex characters.
  - CE-8: TlogCheckpoint.origin MUST reject Unicode line separators (U+2028, U+2029, U+0085)
          and leading/trailing whitespace so C2SP 3-line framing and equivocation detection hold.
  - G1: Zero ast.Assert nodes, zero chr(36) bytes, python3 -O --self-test exit_code=0.
"""

from __future__ import annotations

import ast
import json
import pathlib
import subprocess
import sys
import unittest

SRC_DIR = pathlib.Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import muhur_witness_quorum as mq  # type: ignore


class TestMuhurWitnessQuorumMasa4Ce5Ce8Remediation(unittest.TestCase):
    def setUp(self) -> None:
        self.cp = mq.TlogCheckpoint(
            origin="alplab.muhur/v0.7.2/bft-log",
            tree_size=64,
            root_hash_hex="b" * 64,
        )
        self.keys_4 = {
            "w1": "sec-1",
            "w2": "sec-2",
            "w3": "sec-3",
            "w4": "sec-4",
        }

    def test_ce5_byzantine_frontrunning_does_not_lock_out_honest_witnesses(self) -> None:
        honest = [
            mq.sign_checkpoint_hmac(self.cp, "w1", self.keys_4["w1"], 1765002001),
            mq.sign_checkpoint_hmac(self.cp, "w2", self.keys_4["w2"], 1765002002),
            mq.sign_checkpoint_hmac(self.cp, "w3", self.keys_4["w3"], 1765002003),
            mq.sign_checkpoint_hmac(self.cp, "w4", self.keys_4["w4"], 1765002004),
        ]
        forged_front = [
            mq.WitnessCosignature(witness_id="w1", timestamp_unix=1765002000, signature_hex="0" * 64),
            mq.WitnessCosignature(witness_id="w2", timestamp_unix=1765002000, signature_hex="0" * 64),
        ]
        res = mq.verify_witness_quorum(self.cp, forged_front + honest, self.keys_4, threshold_k=3)
        self.assertTrue(res["quorum_satisfied"], "Byzantine front-running broke BFT liveness")
        self.assertEqual(res["valid_distinct_witnesses"], 4)
        self.assertEqual(res["valid_witness_ids"], ["w1", "w2", "w3", "w4"])
        self.assertEqual(res["violation_count"], 2)
        self.assertEqual([v["rule_id"] for v in res["violations"]], ["MUHUR-QUORUM-004", "MUHUR-QUORUM-004"])

        # Sybil duplicate of an already-verified witness must still be blocked
        dup_w1 = mq.sign_checkpoint_hmac(self.cp, "w1", self.keys_4["w1"], 1765002099)
        res_sybil = mq.verify_witness_quorum(self.cp, [honest[0], dup_w1], self.keys_4, threshold_k=2)
        self.assertFalse(res_sybil["quorum_satisfied"])
        self.assertEqual(res_sybil["valid_distinct_witnesses"], 1)
        self.assertIn("MUHUR-QUORUM-002", {v["rule_id"] for v in res_sybil["violations"]})

    def test_ce6_threshold_k_chr36_sanitized_no_dos_crash(self) -> None:
        bad_threshold = "3" + chr(36) + "dos"
        res = mq.verify_witness_quorum(self.cp, [], self.keys_4, threshold_k=bad_threshold)  # type: ignore[arg-type]
        self.assertFalse(res["quorum_satisfied"])
        self.assertEqual(res["threshold_k"], -1)
        self.assertIn("MUHUR-QUORUM-005", {v["rule_id"] for v in res["violations"]})
        self.assertEqual(json.dumps(res, sort_keys=True).count(chr(36)), 0)
        sarif = mq.build_quorum_sarif_report(res)
        self.assertEqual(json.dumps(sarif, sort_keys=True).count(chr(36)), 0)

    def test_ce7_validate_hex64_rejects_spaces_crlf_and_truncated_roots(self) -> None:
        bad_roots = (
            " " * 64,
            ("aa" * 30) + "\n\r  ",
            ("a" * 63) + " ",
            " " + ("a" * 63),
            ("aa" * 31) + "\t ",
            "g" * 64,
        )
        for bad_root in bad_roots:
            with self.assertRaises(ValueError, msg=f"Invalid root_hash_hex accepted: {bad_root!r}"):
                mq.TlogCheckpoint(origin="alplab.muhur/v0.7.2/hex", tree_size=1, root_hash_hex=bad_root)

    def test_ce8_unicode_linesep_and_padded_origin_rejected(self) -> None:
        bad_origins = (
            "alplab.muhur/v0.7.2\u2028forged-line",
            "alplab.muhur/v0.7.2\u2029forged-para",
            "alplab.muhur/v0.7.2\u0085forged-nel",
            " alplab.muhur/v0.7.2/log ",
            " alplab.muhur/v0.7.2/log",
            "alplab.muhur/v0.7.2/log ",
            "alplab.muhur/v0.7.2/log\t",
        )
        for bad_origin in bad_origins:
            with self.assertRaises(ValueError, msg=f"Unsafe origin accepted: {bad_origin!r}"):
                mq.TlogCheckpoint(origin=bad_origin, tree_size=5, root_hash_hex="d" * 64)

        note = mq.format_c2sp_checkpoint(self.cp)
        self.assertEqual(len(note.splitlines()), 3)

    def test_g1_zero_ast_assert_zero_chr36_and_python_dash_O_self_test(self) -> None:
        mod_path = SRC_DIR / "muhur_witness_quorum.py"
        for p in (mod_path, pathlib.Path(__file__)):
            raw = p.read_bytes()
            self.assertEqual(raw.count(bytes([36])), 0, f"chr(36) in {p}")
        tree = ast.parse(mod_path.read_text(encoding="utf-8"))
        assert_nodes = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        self.assertEqual(assert_nodes, [], f"ast.Assert found at lines {assert_nodes}")

        proc = subprocess.run(
            [sys.executable, "-O", str(mod_path), "--self-test"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.count(chr(36)), 0)


if __name__ == "__main__":
    unittest.main()

"""Verifier-First (MASA-3) regression tests closing all 4 MASA-4 COI=0 counterexamples
(NK-K9-MUHUR-V129-WITNESS-QUORUM-4CE-20261206 / K9M4REF-116F11362679) on muhur_witness_quorum.py:
  - CE-1: witness_id containing chr(36) must NOT crash verify_witness_quorum with ValueError DoS;
          must sanitize in receipt/SARIF and emit zero chr(36) bytes.
  - CE-2: BFT liveness under n=4, f=1, k=3: 3 honest valid cosignatures + 1 Byzantine/corrupt
          cosignature MUST satisfy quorum_satisfied=True while still recording the Byzantine violation.
  - CE-3: Empty or whitespace-only shared_secret in trusted_witness_keys MUST fail closed
          (never yield quorum_satisfied=True).
  - CE-4: TlogCheckpoint.origin containing CR ('\r'), control chars, or chr(36) MUST raise ValueError.
  - G1: Zero ast.Assert nodes, zero chr(36) bytes, python3 -O --self-test exit_code=0.
"""

from __future__ import annotations

import ast
import hashlib
import hmac
import json
import pathlib
import subprocess
import sys
import unittest

SRC_DIR = pathlib.Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import muhur_witness_quorum as mq  # type: ignore


class TestMuhurWitnessQuorumMasa4Remediation(unittest.TestCase):
    def setUp(self) -> None:
        self.cp = mq.TlogCheckpoint(
            origin="alplab.muhur/v0.7.1/bft-log",
            tree_size=128,
            root_hash_hex="e" * 64,
        )
        self.keys_4 = {
            "w1": "secret-alpha-001",
            "w2": "secret-beta-002",
            "w3": "secret-gamma-003",
            "w4": "secret-delta-004",
        }

    def test_ce1_chr36_in_witness_id_no_dos_crash_and_zero_chr36_output(self) -> None:
        bad_wid = "evil" + chr(36) + "witness"
        cosig_bad = mq.WitnessCosignature(
            witness_id=bad_wid,
            timestamp_unix=1765000001,
            signature_hex="0" * 64,
        )
        s1 = mq.sign_checkpoint_hmac(self.cp, "w1", self.keys_4["w1"], 1765000002)
        s2 = mq.sign_checkpoint_hmac(self.cp, "w2", self.keys_4["w2"], 1765000003)
        s3 = mq.sign_checkpoint_hmac(self.cp, "w3", self.keys_4["w3"], 1765000004)

        # Must NOT raise ValueError in _canonical_sha256
        res = mq.verify_witness_quorum(self.cp, [cosig_bad, s1, s2, s3], self.keys_4, threshold_k=3)
        self.assertTrue(res["quorum_satisfied"])
        self.assertEqual(res["valid_distinct_witnesses"], 3)
        self.assertGreaterEqual(res["violation_count"], 1)
        serialized = json.dumps(res, sort_keys=True)
        self.assertEqual(serialized.count(chr(36)), 0)

        sarif = mq.build_quorum_sarif_report(res)
        self.assertEqual(json.dumps(sarif, sort_keys=True).count(chr(36)), 0)

        # sign_checkpoint_hmac must also reject chr(36) in witness_id
        with self.assertRaises(ValueError):
            mq.sign_checkpoint_hmac(self.cp, bad_wid, "sec-ok", 1765000005)

    def test_ce2_bft_liveness_n4_f1_k3_tolerates_one_byzantine_cosig(self) -> None:
        s1 = mq.sign_checkpoint_hmac(self.cp, "w1", self.keys_4["w1"], 1765000010)
        s2 = mq.sign_checkpoint_hmac(self.cp, "w2", self.keys_4["w2"], 1765000011)
        s3 = mq.sign_checkpoint_hmac(self.cp, "w3", self.keys_4["w3"], 1765000012)
        s4_byz = mq.WitnessCosignature(
            witness_id="w4",
            timestamp_unix=1765000013,
            signature_hex="f" * 64,
        )
        res = mq.verify_witness_quorum(self.cp, [s1, s2, s3, s4_byz], self.keys_4, threshold_k=3)
        self.assertTrue(res["quorum_satisfied"], "BFT liveness broken for n=4, f=1, k=3")
        self.assertEqual(res["valid_distinct_witnesses"], 3)
        self.assertEqual(res["valid_witness_ids"], ["w1", "w2", "w3"])
        self.assertEqual(res["violation_count"], 1)
        self.assertEqual(res["violations"][0]["rule_id"], "MUHUR-QUORUM-004")
        self.assertEqual(res["violations"][0]["witness_id"], "w4")

    def test_ce3_empty_or_whitespace_shared_secret_in_trusted_keys_rejected(self) -> None:
        for bad_secret in ("", "   ", "\t\n"):
            bad_keys = {"w1": bad_secret, "w2": "valid-secret-2"}
            body = mq.format_c2sp_checkpoint(self.cp)
            msg = f"cosignature/v1\ntime 1765000020\n{body}".encode("utf-8")
            sig1 = hmac.new(bad_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
            s1 = mq.WitnessCosignature(witness_id="w1", timestamp_unix=1765000020, signature_hex=sig1)
            s2 = mq.sign_checkpoint_hmac(self.cp, "w2", bad_keys["w2"], 1765000021)

            res = mq.verify_witness_quorum(self.cp, [s1, s2], bad_keys, threshold_k=2)
            self.assertFalse(res["quorum_satisfied"], f"Empty/whitespace secret accepted: {bad_secret!r}")
            rule_ids = {v["rule_id"] for v in res["violations"]}
            self.assertIn("MUHUR-QUORUM-004", rule_ids)

    def test_ce4_origin_rejects_cr_control_chars_and_chr36(self) -> None:
        for bad_origin in (
            "alplab.muhur\r/injected",
            "alplab.muhur\r\n/injected",
            "alplab.muhur\x00/null",
            "alplab.muhur/" + chr(36) + "usd",
        ):
            with self.assertRaises(ValueError, msg=f"Origin accepted: {bad_origin!r}"):
                mq.TlogCheckpoint(origin=bad_origin, tree_size=1, root_hash_hex="a" * 64)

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

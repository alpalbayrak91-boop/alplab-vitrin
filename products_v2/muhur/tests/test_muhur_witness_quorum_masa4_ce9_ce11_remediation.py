"""MASA-3 Verifier-First Remediation Tests for Muhur v0.7.3 & dist/muhur-v1.2.12-standalone.zip.

Closes GRV-K9-MUHUR-V073-V1211-CE9-CE11-REMEDIATION-20261207 and
FLEX-202612060614-AF0914 (NK-K9-MUHUR-V1210-LAUNCHER-WITNESS-PIN-070-20261206):
  - CE-9: Unauthenticated Byzantine witness timestamp_unix=10**5000 (and > uint64 max)
    must not trigger Python 3.11+ 4300-digit ValueError DoS; rejected as MUHUR-QUORUM-004
    while preserving 3-of-4 BFT liveness.
  - CE-10: TlogCheckpoint.tree_size enforces C2SP uint64 bound [0, 2**64 - 1], rejecting
    10**5000 and 2**64 at construction before format_c2sp_checkpoint.
  - CE-11: dist/muhur-v1.2.12-standalone.zip + .sha256 sidecar (superseding v1.2.11 0.7.2)
    bundles v0.7.3 quorum with synchronized muhur_standalone.py launcher passing both
    --witness-self-test and --self-test (rc=0) in an isolated clean-room directory under
    python3 -O -W error.

Pure Python 3.11+ stdlib. Zero ast.Assert. Zero chr(36).
"""

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

PROJECTS_ROOT = Path(__file__).resolve().parents[3]
MUHUR_SRC = PROJECTS_ROOT / "products_v2" / "muhur" / "src"
if str(MUHUR_SRC) not in sys.path:
    sys.path.insert(0, str(MUHUR_SRC))

import muhur_witness_quorum as mq  # noqa: E402

UINT64_MAX = (1 << 64) - 1
ZIP_V1212_PATH = PROJECTS_ROOT / "dist" / "muhur-v1.2.12-standalone.zip"
SIDECAR_V1212_PATH = PROJECTS_ROOT / "dist" / "muhur-v1.2.12-standalone.zip.sha256"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TestMuhurWitnessQuorumCe9Ce11Remediation(unittest.TestCase):
    def test_01_version_and_g1_zero_assert_zero_chr36(self) -> None:
        self.assertEqual(mq.QUORUM_VERSION, "0.7.3")
        self.assertEqual(mq.QUORUM_SCHEMA, "MUHUR-C2SP-QUORUM-V073")
        self.assertEqual(getattr(mq, "C2SP_UINT64_MAX", None), UINT64_MAX)
        src_path = MUHUR_SRC / "muhur_witness_quorum.py"
        src_text = src_path.read_text(encoding="utf-8")
        tree = ast.parse(src_text)
        assert_nodes = sum(1 for n in ast.walk(tree) if isinstance(n, ast.Assert))
        self.assertEqual(assert_nodes, 0)
        self.assertEqual(src_text.count(chr(36)), 0)

    def test_02_ce9_byzantine_huge_timestamp_dos_blocked_bft_liveness_preserved(self) -> None:
        cp = mq.TlogCheckpoint(
            origin="alplab.muhur/v0.7.3/ce9",
            tree_size=12,
            root_hash_hex="b" * 64,
        )
        keys = {"w1": "sec-1", "w2": "sec-2", "w3": "sec-3", "w4": "sec-4"}
        sigs = [
            mq.WitnessCosignature(witness_id="w1", timestamp_unix=10 ** 5000, signature_hex="0" * 64),
            mq.WitnessCosignature(witness_id="w2", timestamp_unix=UINT64_MAX + 1, signature_hex="0" * 64),
            mq.sign_checkpoint_hmac(cp, "w1", keys["w1"], 1764980100),
            mq.sign_checkpoint_hmac(cp, "w2", keys["w2"], 1764980101),
            mq.sign_checkpoint_hmac(cp, "w3", keys["w3"], 1764980102),
        ]
        res = mq.verify_witness_quorum(cp, sigs, keys, threshold_k=3)
        self.assertTrue(res["quorum_satisfied"])
        self.assertEqual(res["valid_distinct_witnesses"], 3)
        self.assertEqual(res["valid_witness_ids"], ["w1", "w2", "w3"])
        self.assertEqual(res["violation_count"], 2)
        self.assertTrue(all(v["rule_id"] == "MUHUR-QUORUM-004" for v in res["violations"]))
        self.assertEqual(json.dumps(res).count(chr(36)), 0)

        res_k = mq.verify_witness_quorum(cp, sigs[2:], keys, threshold_k=10 ** 5000)
        self.assertFalse(res_k["quorum_satisfied"])
        self.assertEqual(json.dumps(res_k).count(chr(36)), 0)

        with self.assertRaises(ValueError):
            mq.sign_checkpoint_hmac(cp, "w1", keys["w1"], 10 ** 5000)
        with self.assertRaises(ValueError):
            mq.sign_checkpoint_hmac(cp, "w1", keys["w1"], UINT64_MAX + 1)
        max_sig = mq.sign_checkpoint_hmac(cp, "w1", keys["w1"], UINT64_MAX)
        self.assertEqual(max_sig.timestamp_unix, UINT64_MAX)

    def test_03_ce10_tlog_checkpoint_tree_size_uint64_bound_enforced(self) -> None:
        for bad_size in (-1, UINT64_MAX + 1, 10 ** 5000, True, False):
            with self.assertRaises(ValueError):
                mq.TlogCheckpoint(
                    origin="alplab.muhur/v0.7.3/ce10",
                    tree_size=bad_size,
                    root_hash_hex="c" * 64,
                )
        cp_max = mq.TlogCheckpoint(
            origin="alplab.muhur/v0.7.3/ce10",
            tree_size=UINT64_MAX,
            root_hash_hex="c" * 64,
        )
        rendered = mq.format_c2sp_checkpoint(cp_max)
        self.assertIn(str(UINT64_MAX), rendered)
        self.assertEqual(rendered.count(chr(36)), 0)

    def test_04_ce11_dist_v1212_zip_cleanroom_witness_and_full_self_test_pass(self) -> None:
        self.assertTrue(ZIP_V1212_PATH.is_file(), f"Missing {ZIP_V1212_PATH}")
        self.assertTrue(SIDECAR_V1212_PATH.is_file(), f"Missing {SIDECAR_V1212_PATH}")
        zip_sha = _sha256_bytes(ZIP_V1212_PATH.read_bytes())
        sidecar_line = SIDECAR_V1212_PATH.read_text(encoding="utf-8").strip()
        self.assertEqual(sidecar_line, f"{zip_sha}  muhur-v1.2.12-standalone.zip")

        src_sha = _sha256_bytes((MUHUR_SRC / "muhur_witness_quorum.py").read_bytes())
        with zipfile.ZipFile(ZIP_V1212_PATH, "r") as zf:
            self.assertEqual(_sha256_bytes(zf.read("muhur_witness_quorum.py")), src_sha)
            for info in zf.infolist():
                self.assertEqual(zf.read(info.filename).count(bytes([36])), 0)

        with tempfile.TemporaryDirectory() as td:
            with zipfile.ZipFile(ZIP_V1212_PATH, "r") as zf:
                zf.extractall(td)
            p_wit = subprocess.run(
                [sys.executable, "-O", "-W", "error", "muhur_standalone.py", "--witness-self-test"],
                cwd=td,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(p_wit.returncode, 0, msg=f"witness-self-test stderr: {p_wit.stderr}")
            wit_out = json.loads(p_wit.stdout.strip().splitlines()[-1])
            self.assertEqual(wit_out["status"], "PASS")
            self.assertEqual(wit_out["witness_quorum_version"], "0.7.3")
            self.assertEqual(wit_out["chr36_count"], 0)

            p_self = subprocess.run(
                [sys.executable, "-O", "-W", "error", "muhur_standalone.py", "--self-test"],
                cwd=td,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(p_self.returncode, 0, msg=f"self-test stderr: {p_self.stderr}")
            self_lines = [ln for ln in p_self.stdout.strip().splitlines() if ln.strip()]
            manifest_out = json.loads(self_lines[0])
            self.assertEqual(manifest_out["status"], "OK")
            self.assertEqual(manifest_out["verified_files"], 13)
            self_out = json.loads(self_lines[-1])
            self.assertEqual(self_out["status"], "PASS")
            self.assertEqual(self_out["version"], "1.2.12")
            self.assertEqual(self_out["muhur_v2_version"], "0.7.3")
            self.assertEqual(self_out["chr36_count"], 0)


if __name__ == "__main__":
    unittest.main()

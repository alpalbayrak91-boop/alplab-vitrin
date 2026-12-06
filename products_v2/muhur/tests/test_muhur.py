"""End-to-end pytest and unittest suite for Muhur v0.5.0 file integrity sealer and verifier."""
from __future__ import annotations

import contextlib
import importlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT_DIR = pathlib.Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
EXAMPLES_DIR = ROOT_DIR / "examples"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from muhur import (  # noqa: E402
    CONSISTENCY_SCHEMA_VERSION,
    PROOF_SCHEMA_VERSION,
    SCHEMA_VERSION,
    canonical_bytes,
    compute_merkle_root,
    main,
    prove_consistency,
    prove_file_inclusion,
    seal_file,
    seal_files,
    seal_receipt,
    verify_consistency,
    verify_file,
    verify_file_inclusion,
    verify_manifest,
    verify_manifest_chain,
    verify_receipt,
)


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        rc = main(argv)
    return rc, out_buf.getvalue(), err_buf.getvalue()


class TestMuhurIntegritySuite(unittest.TestCase):
    def test_01_receipt_seal_and_verify(self) -> None:
        receipt = seal_receipt({"doc": "invoice-1", "amount_usd": 120.5})
        self.assertTrue(verify_receipt(receipt))

    def test_02_receipt_tamper_detected(self) -> None:
        receipt = seal_receipt({"doc": "invoice-1", "amount_usd": 120.5})
        receipt["payload"]["amount_usd"] = 999.0
        self.assertFalse(verify_receipt(receipt))

    def test_03_jcs_utf16_key_order_and_nan_rejection(self) -> None:
        payload = {"\ue000": 1, "\U00010000": 2, "zero": -0.0, "flag": True}
        encoded = canonical_bytes(payload).decode("utf-8")
        self.assertLess(encoded.index("\U00010000"), encoded.index("\ue000"))
        self.assertIn('"zero":0', encoded)
        self.assertIn('"flag":true', encoded)

        with self.assertRaises(ValueError):
            canonical_bytes({"bad": float("nan")})
        with self.assertRaises(ValueError):
            canonical_bytes({"bad": float("inf")})

    def test_04_seal_and_verify_files_happy_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            f1 = tmp_path / "a.txt"
            f2 = tmp_path / "sub" / "b.json"
            f2.parent.mkdir(parents=True)
            f1.write_text("alpess evidence alpha\n", encoding="utf-8")
            f2.write_text('{"amount_usd": 250.0}\n', encoding="utf-8")

            manifest = seal_files(
                [f1, f2],
                is_id="IS-TEST-HAPPY-01",
                base_dir=tmp_path,
                timestamp="2026-12-01T21:30:00Z",
            )
            self.assertEqual(manifest["schema_version"], SCHEMA_VERSION)
            self.assertEqual(manifest["is_id"], "IS-TEST-HAPPY-01")
            self.assertEqual([e["path"] for e in manifest["files"]], ["a.txt", "sub/b.json"])
            self.assertEqual(len(manifest["manifest_sha256"]), 64)
            self.assertEqual(len(manifest["merkle_root_sha256"]), 64)
            self.assertEqual(len(manifest["seal_sha256"]), 64)

            report = verify_manifest(manifest, base_dir=tmp_path)
            self.assertTrue(report["ok"])
            self.assertEqual(report["checked_files"], 2)
            self.assertEqual(report["errors"], [])

    def test_05_negative_same_size_byte_tamper_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            target = tmp_path / "corridor_quote.json"
            target.write_text('{"total_quote_usd": 2125.0}\n', encoding="utf-8")

            manifest = seal_files([target], is_id="IS-TEST-TAMPER-FILE-01", base_dir=tmp_path)
            self.assertTrue(verify_manifest(manifest, base_dir=tmp_path)["ok"])

            target.write_text('{"total_quote_usd": 9125.0}\n', encoding="utf-8")
            report = verify_manifest(manifest, base_dir=tmp_path)
            self.assertFalse(report["ok"])
            self.assertIn("HASH_MISMATCH:corridor_quote.json", report["errors"])
            self.assertNotIn("SIZE_MISMATCH:corridor_quote.json", report["errors"])

    def test_06_negative_size_and_hash_tamper_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            target = tmp_path / "ledger.txt"
            target.write_text("settlement=100.00 USD\n", encoding="utf-8")
            manifest = seal_files([target], is_id="IS-TEST-SIZE-01", base_dir=tmp_path)

            target.write_text("settlement=100000.00 USD\n", encoding="utf-8")
            report = verify_manifest(manifest, base_dir=tmp_path)
            self.assertFalse(report["ok"])
            self.assertIn("SIZE_MISMATCH:ledger.txt", report["errors"])
            self.assertIn("HASH_MISMATCH:ledger.txt", report["errors"])

    def test_07_negative_missing_file_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            target = tmp_path / "gone.txt"
            target.write_text("temporary evidence\n", encoding="utf-8")
            manifest = seal_files([target], is_id="IS-TEST-MISSING-01", base_dir=tmp_path)
            target.unlink()

            report = verify_manifest(manifest, base_dir=tmp_path)
            self.assertFalse(report["ok"])
            self.assertIn("MISSING_FILE:gone.txt", report["errors"])

    def test_08_negative_tampered_manifest_metadata_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            target = tmp_path / "item.txt"
            target.write_text("immutable\n", encoding="utf-8")
            manifest = seal_files([target], is_id="IS-TEST-META-01", base_dir=tmp_path)
            manifest["is_id"] = "IS-FORGED-99"

            report = verify_manifest(manifest, base_dir=tmp_path)
            self.assertFalse(report["ok"])
            self.assertIn("MANIFEST_SHA256_MISMATCH", report["errors"])
            self.assertIn("SEAL_SHA256_MISMATCH", report["errors"])

    def test_09_negative_tampered_merkle_root_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            target = tmp_path / "item.txt"
            target.write_text("merkle guarded\n", encoding="utf-8")
            manifest = seal_files([target], is_id="IS-TEST-MERKLE-01", base_dir=tmp_path)
            manifest["merkle_root_sha256"] = "f" * 64

            report = verify_manifest(manifest, base_dir=tmp_path)
            self.assertFalse(report["ok"])
            self.assertIn("MERKLE_ROOT_MISMATCH", report["errors"])

    def test_10_negative_path_traversal_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            target = tmp_path / "safe.txt"
            target.write_text("safe\n", encoding="utf-8")
            manifest = seal_files([target], is_id="IS-TEST-TRAVERSAL-01", base_dir=tmp_path)
            manifest["files"][0]["path"] = "../escape.txt"

            report = verify_manifest(manifest, base_dir=tmp_path)
            self.assertFalse(report["ok"])
            self.assertTrue(any(err.startswith("INVALID_PATH:") for err in report["errors"]))

    def test_11_negative_symlink_rejected_in_seal_and_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            real_file = tmp_path / "real.txt"
            real_file.write_text("secret payload\n", encoding="utf-8")
            sym_file = tmp_path / "alias.txt"
            sym_file.symlink_to(real_file)

            with self.assertRaises(ValueError):
                seal_files([sym_file], is_id="IS-SYM-SEAL", base_dir=tmp_path)

            target = tmp_path / "guarded.txt"
            target.write_text("secret payload\n", encoding="utf-8")
            manifest = seal_files([target], is_id="IS-SYM-VERIFY", base_dir=tmp_path)
            target.unlink()
            target.symlink_to(real_file)

            report = verify_manifest(manifest, base_dir=tmp_path)
            self.assertFalse(report["ok"])
            self.assertIn("SYMLINK_REJECTED:guarded.txt", report["errors"])

    def test_12_negative_strict_dir_detects_untracked_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            f1 = tmp_path / "clean.txt"
            f1.write_text("verified\n", encoding="utf-8")
            manifest_path = tmp_path / "dir.muhur.json"
            manifest = seal_files([f1], is_id="IS-STRICT-01", base_dir=tmp_path)
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

            ok_report = verify_manifest(
                manifest,
                base_dir=tmp_path,
                strict_dir=True,
                ignore_paths=[manifest_path],
            )
            self.assertTrue(ok_report["ok"])

            injected = tmp_path / "injected.txt"
            injected.write_text("untracked\n", encoding="utf-8")
            bad_report = verify_manifest(
                manifest,
                base_dir=tmp_path,
                strict_dir=True,
                ignore_paths=[manifest_path],
            )
            self.assertFalse(bad_report["ok"])
            self.assertIn("UNTRACKED_FILE:injected.txt", bad_report["errors"])

    def test_13_deterministic_seal_order_and_prev_hash_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            a = tmp_path / "a.txt"
            b = tmp_path / "b.txt"
            a.write_text("alpha", encoding="utf-8")
            b.write_text("beta", encoding="utf-8")

            m1 = seal_files([a, b], is_id="IS-ORDER-01", base_dir=tmp_path, timestamp="2026-12-01T21:30:00Z")
            m2 = seal_files([b, a], is_id="IS-ORDER-01", base_dir=tmp_path, timestamp="2026-12-01T21:30:00Z")
            self.assertEqual(m1["manifest_sha256"], m2["manifest_sha256"])
            self.assertEqual(m1["merkle_root_sha256"], m2["merkle_root_sha256"])
            self.assertEqual(m1["seal_sha256"], m2["seal_sha256"])

            m_next = seal_files(
                [a],
                is_id="IS-ORDER-02",
                base_dir=tmp_path,
                timestamp="2026-12-01T21:35:00Z",
                prev_hash=m1["seal_sha256"],
            )
            self.assertEqual(m_next["prev_hash"], m1["seal_sha256"])
            self.assertTrue(verify_manifest(m_next, base_dir=tmp_path)["ok"])

    def test_14_rfc6962_merkle_inclusion_proofs_across_tree_sizes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            for count in (1, 2, 3, 5, 7):
                sub = tmp_path / f"n_{count}"
                sub.mkdir()
                created: list[pathlib.Path] = []
                for idx in range(count):
                    fp = sub / f"file_{idx:02d}.txt"
                    fp.write_text(f"payload-{count}-{idx}\n", encoding="utf-8")
                    created.append(fp)

                manifest = seal_files(created, is_id=f"IS-MERKLE-{count}", base_dir=sub)
                self.assertEqual(manifest["merkle_root_sha256"], compute_merkle_root(manifest["files"]))

                for idx, fp in enumerate(created):
                    rel = fp.name
                    proof = prove_file_inclusion(manifest, rel)
                    self.assertEqual(proof["schema_version"], PROOF_SCHEMA_VERSION)
                    self.assertEqual(proof["leaf_index"], idx)
                    self.assertEqual(proof["tree_size"], count)

                    verified = verify_file_inclusion(proof, file_path=fp)
                    self.assertTrue(verified["ok"], verified["errors"])
                    self.assertEqual(verified["file_status"], "OK")

                    tampered_copy = tmp_path / f"tampered_{count}_{idx}.txt"
                    tampered_copy.write_text("tampered-bytes\n", encoding="utf-8")
                    bad_file_res = verify_file_inclusion(proof, file_path=tampered_copy)
                    self.assertFalse(bad_file_res["ok"])
                    self.assertTrue(any(e.startswith("HASH_MISMATCH:") for e in bad_file_res["errors"]))

                if count > 1:
                    proof0 = prove_file_inclusion(manifest, "file_00.txt")
                    proof0["audit_path"][0]["position"] = (
                        "left" if proof0["audit_path"][0]["position"] == "right" else "right"
                    )
                    bad_pos = verify_file_inclusion(proof0)
                    self.assertFalse(bad_pos["ok"])
                    self.assertIn("INVALID_AUDIT_STEP:0", bad_pos["errors"])

    def test_15_cli_seal_verify_prove_and_negative_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            doc = tmp_path / "evidence.json"
            doc.write_text('{"settlement_usd": 2080.0}\n', encoding="utf-8")
            out_manifest = tmp_path / "manifest.json"
            out_proof = tmp_path / "evidence.proof.json"

            rc_seal, _, err_seal = _run_cli([
                "seal",
                str(doc),
                "--is-id",
                "IS-CLI-SMOKE-01",
                "--base-dir",
                str(tmp_path),
                "--output",
                str(out_manifest),
            ])
            self.assertEqual(rc_seal, 0, err_seal)
            self.assertTrue(out_manifest.exists())

            rc_ok, out_ok, _ = _run_cli(["verify", str(out_manifest)])
            self.assertEqual(rc_ok, 0)
            ok_payload = json.loads(out_ok)
            self.assertTrue(ok_payload["ok"])
            self.assertEqual(ok_payload["is_id"], "IS-CLI-SMOKE-01")

            rc_prove, _, err_prove = _run_cli([
                "prove",
                str(out_manifest),
                "evidence.json",
                "--output",
                str(out_proof),
            ])
            self.assertEqual(rc_prove, 0, err_prove)

            rc_vp_ok, out_vp_ok, _ = _run_cli(["verify-proof", str(out_proof), "--file", str(doc)])
            self.assertEqual(rc_vp_ok, 0)
            self.assertTrue(json.loads(out_vp_ok)["ok"])

            doc.write_text('{"settlement_usd": 9999.0}\n', encoding="utf-8")
            rc_bad, out_bad, _ = _run_cli(["verify", str(out_manifest)])
            self.assertEqual(rc_bad, 1)
            bad_payload = json.loads(out_bad)
            self.assertFalse(bad_payload["ok"])
            self.assertIn("HASH_MISMATCH:evidence.json", bad_payload["errors"])

            rc_vp_bad, out_vp_bad, _ = _run_cli(["verify-proof", str(out_proof), "--file", str(doc)])
            self.assertEqual(rc_vp_bad, 1)
            self.assertFalse(json.loads(out_vp_bad)["ok"])

    def test_16_cli_override_file_and_input_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            original = tmp_path / "orig.json"
            tampered = tmp_path / "tampered.json"
            manifest_path = tmp_path / "orig.muhur.json"
            original.write_text('{"budget_usd": 500.0}\n', encoding="utf-8")
            tampered.write_text('{"budget_usd": 750.0}\n', encoding="utf-8")

            rc_seal, _, _ = _run_cli(["seal", str(original), "--is-id", "IS-OVERRIDE-01", "-o", str(manifest_path)])
            self.assertEqual(rc_seal, 0)

            rc_orig, _, _ = _run_cli(["verify", str(manifest_path), "--file", str(original)])
            self.assertEqual(rc_orig, 0)

            rc_tamp, out_tamp, _ = _run_cli(["verify", str(manifest_path), "--file", str(tampered)])
            self.assertEqual(rc_tamp, 1)
            self.assertIn("HASH_MISMATCH:orig.json", json.loads(out_tamp)["errors"])

            rc_missing, _, _ = _run_cli(["seal", str(tmp_path / "does_not_exist.txt")])
            self.assertEqual(rc_missing, 2)

            rc_missing_manifest, _, _ = _run_cli(["verify", str(tmp_path / "no_manifest.json")])
            self.assertEqual(rc_missing_manifest, 2)

    def test_17_subprocess_entrypoints_and_integrity_demo_fixture(self) -> None:
        manifest_path = EXAMPLES_DIR / "integrity_demo" / "sample_settlement_usd.muhur.json"
        self.assertTrue(manifest_path.exists(), "Integrity demo manifest must exist.")
        proc = subprocess.run(
            [sys.executable, str(SRC_DIR / "muhur.py"), "verify", str(manifest_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertTrue(report["ok"])
        self.assertEqual(report["is_id"], "IS-MUHUR-INTEGRITY-DEMO-01")
        self.assertEqual(report["checked_files"], 1)

    def test_18_alpess_vitrin_demo_backward_compatibility(self) -> None:
        manifest_path = EXAMPLES_DIR / "alpess_vitrin_demo_manifest.json"
        self.assertTrue(manifest_path.exists(), "ALPESS demo manifest must exist.")
        proc = subprocess.run(
            [sys.executable, str(SRC_DIR / "muhur.py"), "verify", str(manifest_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertTrue(report["ok"])
        self.assertEqual(report["is_id"], "IS-ALPESS-VITRIN-MUHUR-DEMO-01")
        self.assertEqual(report["checked_files"], 3)

    def test_19_package_init_exports_and_single_file_cli(self) -> None:
        pkg = importlib.import_module("src")
        for sym in (
            "seal_file",
            "verify_file",
            "build_inclusion_proof",
            "verify_inclusion_proof",
            "prove_consistency",
            "verify_consistency",
            "verify_manifest_chain",
        ):
            self.assertTrue(hasattr(pkg, sym), f"Missing export in src/__init__.py: {sym}")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            target = tmp_path / "single_doc.json"
            sidecar = tmp_path / "single_doc.json.muhur.json"
            target.write_text('{"reserve_usd": 125.0}\n', encoding="utf-8")

            rc_sf, _, err_sf = _run_cli([
                "seal-file",
                str(target),
                "--is-id",
                "IS-SINGLE-FILE-01",
                "--timestamp",
                "2026-12-01T22:55:00Z",
                "-o",
                str(sidecar),
            ])
            self.assertEqual(rc_sf, 0, err_sf)

            rc_vf_ok, out_vf_ok, _ = _run_cli(["verify-file", str(target)])
            self.assertEqual(rc_vf_ok, 0)
            self.assertTrue(json.loads(out_vf_ok)["ok"])

            target.write_text('{"reserve_usd": 925.0}\n', encoding="utf-8")
            rc_vf_bad, out_vf_bad, _ = _run_cli(["verify-file", str(target)])
            self.assertEqual(rc_vf_bad, 1)
            self.assertIn("HASH_MISMATCH:single_doc.json", json.loads(out_vf_bad)["errors"])

    def test_20_merkle_stripping_and_proof_seal_forgery_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            target = tmp_path / "guarded.json"
            target.write_text('{"amount_usd": 40.0}\n', encoding="utf-8")

            manifest = seal_file(target, is_id="IS-STRIP-GUARD-01", timestamp="2026-12-01T22:55:00Z")
            stripped = dict(manifest)
            stripped.pop("merkle_root_sha256", None)
            rep_strip = verify_file(target, stripped)
            self.assertFalse(rep_strip["ok"])
            self.assertIn("MANIFEST_SHA256_MISMATCH", rep_strip["errors"])

            proof = prove_file_inclusion(manifest, "guarded.json")
            forged_proof = dict(proof, seal_sha256="a" * 64)
            rep_forged = verify_file_inclusion(forged_proof, file_path=target)
            self.assertFalse(rep_forged["ok"])
            self.assertIn("SEAL_SHA256_MISMATCH", rep_forged["errors"])

    def test_21_naive_timestamp_trailing_newline_hex_and_bool_size_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            zero_file = tmp_path / "empty.bin"
            zero_file.write_bytes(b"")

            with self.assertRaises(ValueError):
                seal_files([zero_file], is_id="IS-NAIVE-TS", base_dir=tmp_path, timestamp="2026-12-01T22:30:00")
            with self.assertRaises(ValueError):
                seal_files([zero_file], is_id="IS-NL-HEX", base_dir=tmp_path, prev_hash=("0" * 64) + "\n")

            manifest = seal_files([zero_file], is_id="IS-BOOL-SIZE", base_dir=tmp_path)
            manifest["files"][0]["size_bytes"] = False
            rep = verify_manifest(manifest, base_dir=tmp_path)
            self.assertFalse(rep["ok"])
            self.assertIn("SIZE_MISMATCH:empty.bin", rep["errors"])

    def test_22_negative_symlinked_subdirectory_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            real_dir = tmp_path / "real_sub"
            real_dir.mkdir()
            (real_dir / "inner.txt").write_text("payload\n", encoding="utf-8")
            sym_dir = tmp_path / "sym_sub"
            sym_dir.symlink_to(real_dir)

            with self.assertRaises(ValueError):
                seal_files([sym_dir / "inner.txt"], is_id="IS-SYM-SUBDIR", base_dir=tmp_path)

    def test_23_rfc6962_consistency_proofs_exhaustive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            all_files: list[pathlib.Path] = []
            manifests: list[dict] = []
            for idx in range(1, 10):
                fp = tmp_path / f"log_{idx:02d}.txt"
                fp.write_text(f"append-entry-{idx}\n", encoding="utf-8")
                all_files.append(fp)
                manifests.append(
                    seal_files(
                        all_files,
                        is_id=f"IS-CONS-{idx}",
                        base_dir=tmp_path,
                        timestamp=f"2026-12-01T22:{idx:02d}:00Z",
                    )
                )

            for m_idx in range(len(manifests)):
                for n_idx in range(m_idx, len(manifests)):
                    cproof = prove_consistency(manifests[m_idx], manifests[n_idx])
                    self.assertEqual(cproof["schema_version"], CONSISTENCY_SCHEMA_VERSION)
                    ver = verify_consistency(cproof)
                    self.assertTrue(ver["ok"], ver["errors"])
                    if cproof["consistency_path"]:
                        bad_proof = dict(cproof)
                        bad_path = list(cproof["consistency_path"])
                        bad_path[0] = "e" * 64
                        bad_proof["consistency_path"] = bad_path
                        self.assertFalse(verify_consistency(bad_proof)["ok"])

            # CLI consistency smoke + negative check
            m3_path = tmp_path / "m3.muhur.json"
            m7_path = tmp_path / "m7.muhur.json"
            cp_path = tmp_path / "m3_m7.consistency.json"
            m3_path.write_text(json.dumps(manifests[2]), encoding="utf-8")
            m7_path.write_text(json.dumps(manifests[6]), encoding="utf-8")

            rc_pc, _, err_pc = _run_cli(["prove-consistency", str(m3_path), str(m7_path), "-o", str(cp_path)])
            self.assertEqual(rc_pc, 0, err_pc)
            rc_vc, out_vc, _ = _run_cli(["verify-consistency", str(cp_path)])
            self.assertEqual(rc_vc, 0)
            self.assertTrue(json.loads(out_vc)["ok"])

    def test_24_manifest_chain_cli_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            f1 = tmp_path / "step1.json"
            f2 = tmp_path / "step2.json"
            f1.write_text('{"step": 1, "usd": 10.0}\n', encoding="utf-8")
            f2.write_text('{"step": 2, "usd": 20.0}\n', encoding="utf-8")

            m1 = seal_files([f1], is_id="IS-CHAIN-1", base_dir=tmp_path, timestamp="2026-12-01T22:10:00Z")
            m2 = seal_files(
                [f1, f2],
                is_id="IS-CHAIN-2",
                base_dir=tmp_path,
                timestamp="2026-12-01T22:20:00Z",
                prev_hash=m1["seal_sha256"],
            )
            p1 = tmp_path / "m1.muhur.json"
            p2 = tmp_path / "m2.muhur.json"
            p1.write_text(json.dumps(m1), encoding="utf-8")
            p2.write_text(json.dumps(m2), encoding="utf-8")

            rc_ok, out_ok, _ = _run_cli(["verify-chain", "--require-genesis", str(p1), str(p2)])
            self.assertEqual(rc_ok, 0)
            self.assertTrue(json.loads(out_ok)["ok"])

            # Break chain link by swapping order (timestamp regression + chain link mismatch)
            bad_chain = verify_manifest_chain([m2, m1], base_dirs=[tmp_path, tmp_path], require_genesis=True)
            self.assertFalse(bad_chain["ok"])
            self.assertIn("NON_ZERO_GENESIS_PREV_HASH:0", bad_chain["errors"])
            self.assertIn("CHAIN_LINK_MISMATCH:1", bad_chain["errors"])
            self.assertIn("TIMESTAMP_REGRESSION:1", bad_chain["errors"])

    def test_25_zero_prohibited_currency_symbols_kural3(self) -> None:
        prohibited = (chr(36), chr(8364), chr(163), chr(8378), chr(165))
        for path in (
            ROOT_DIR / "pyproject.toml",
            ROOT_DIR / "README.md",
            ROOT_DIR / "bin" / "muhur",
            SRC_DIR / "__init__.py",
            SRC_DIR / "muhur.py",
            pathlib.Path(__file__),
        ):
            text = path.read_text(encoding="utf-8")
            for ch in prohibited:
                self.assertNotIn(ch, text, f"Prohibited currency symbol ord={ord(ch)} found in {path}")


if __name__ == "__main__":
    unittest.main()

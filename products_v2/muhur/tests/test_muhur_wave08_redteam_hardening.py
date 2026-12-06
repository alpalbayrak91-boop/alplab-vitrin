"""Regression test suite for Wave-08 adversarial red-team findings (RED-01..RED-08)."""
from __future__ import annotations

import hashlib
import json
import pathlib
import sys

SRC_DIR = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import muhur
import muhur_slsa_sarif
import muhur_v060_hardening


def test_red01_verify_file_inclusion_blocks_outside_anchor(tmp_path: pathlib.Path) -> None:
    """RED-01: verify_file_inclusion must fail closed with OUTSIDE_ANCHOR without reading outside files."""
    base = tmp_path / "base"
    base.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_bytes(b"TOPSECRET")
    ok_file = base / "ok.txt"
    ok_file.write_bytes(b"hello")

    stmt = muhur_slsa_sarif.build_slsa_merkle_statement(
        [ok_file], is_id="RED01", base_dir=base, timestamp="2026-12-05T00:00:00Z"
    )
    proof = stmt["predicate"]["muhurEvidence"]["inclusion_proofs"][0]
    proof["entry"]["path"] = "../secret.txt"
    proof["entry"]["size_bytes"] = len(b"TOPSECRET")
    proof["entry"]["sha256"] = hashlib.sha256(b"TOPSECRET").hexdigest()

    res = muhur.verify_file_inclusion(proof, file_path=base / "../secret.txt", anchor=base)
    assert res["ok"] is False
    assert res["file_status"] == "OUTSIDE_ANCHOR"
    assert any(err.startswith("OUTSIDE_ANCHOR:") for err in res["errors"])


def test_red01_audit_disk_archives_blocks_outside_base_dir(tmp_path: pathlib.Path) -> None:
    """RED-01: audit_release_artifact and verify_slsa_merkle_statement(audit_disk_archives=True) block outside paths."""
    base = tmp_path / "base"
    base.mkdir()
    secret = tmp_path / "secret.pdf"
    secret.write_bytes(b"%PDF-1.7\n%%EOF\n")

    direct = muhur_slsa_sarif.audit_release_artifact(
        base / "../secret.pdf", rel_path="../secret.pdf", anchor=base
    )
    assert direct["ok"] is False
    assert direct["verdict"] == "OUTSIDE_ANCHOR"

    ok_pdf = base / "ok.pdf"
    ok_pdf.write_bytes(b"%PDF-1.7\n%%EOF\n")
    stmt = muhur_slsa_sarif.build_slsa_merkle_statement(
        [ok_pdf], is_id="RED01B", base_dir=base, timestamp="2026-12-05T00:00:00Z"
    )
    stmt["predicate"]["muhurEvidence"]["manifest"]["files"][0]["path"] = "../secret.pdf"
    stmt["predicate"]["muhurEvidence"]["inclusion_proofs"][0]["entry"]["path"] = "../secret.pdf"
    ver = muhur_slsa_sarif.verify_slsa_merkle_statement(
        stmt, base_dir=base, check_disk_files=True, audit_disk_archives=True
    )
    assert ver["ok"] is False
    assert any("OUTSIDE_ANCHOR" in f["message"] for f in ver["findings"])


def test_red02_has_any_symlink_component_detects_abs_symlink_ancestor(tmp_path: pathlib.Path) -> None:
    """RED-02: anchor=None on an absolute path must still reject intermediate symlink directories."""
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    target = real_dir / "doc.pdf"
    target.write_bytes(b"%PDF-1.7\n%%EOF\n")
    sym_dir = tmp_path / "symdir"
    sym_dir.symlink_to(real_dir)
    abs_via_sym = sym_dir / "doc.pdf"

    assert muhur_v060_hardening.has_any_symlink_component(abs_via_sym, anchor=None) is True
    audit = muhur_v060_hardening.audit_file_format(abs_via_sym, follow_symlinks=False)
    assert audit["ok"] is False
    assert audit["verdict"] == "SYMLINK_REJECTED"


def test_red03_huge_tree_size_fails_closed_without_recursion_error() -> None:
    """RED-03: tree_size/new_tree_size > (1<<63) must return ok=False without RecursionError."""
    inc_proof = {
        "schema_version": muhur.PROOF_SCHEMA_VERSION,
        "algorithm": muhur.ALGORITHM,
        "tree_size": 1 << 2000,
        "leaf_index": 0,
        "entry": {"path": "a.txt", "sha256": "0" * 64, "size_bytes": 1},
        "leaf_sha256": "0" * 64,
        "audit_path": [],
        "merkle_root_sha256": "0" * 64,
    }
    res_inc = muhur.verify_file_inclusion(inc_proof)
    assert res_inc["ok"] is False
    assert "INVALID_TREE_SIZE" in res_inc["errors"]

    cons_proof = {
        "schema_version": muhur.CONSISTENCY_SCHEMA_VERSION,
        "algorithm": muhur.ALGORITHM,
        "old_tree_size": 1,
        "new_tree_size": 1 << 2000,
        "old_merkle_root_sha256": "0" * 64,
        "new_merkle_root_sha256": "0" * 64,
        "consistency_path": [],
    }
    res_cons = muhur.verify_consistency(cons_proof)
    assert res_cons["ok"] is False
    assert "INVALID_NEW_TREE_SIZE" in res_cons["errors"]


def test_red04_unhashable_byproduct_name_returns_finding_not_typeerror() -> None:
    """RED-04: Non-string/unhashable byproducts[].name must fail closed with MUH-SLSA-003."""
    stmt = {
        "_type": muhur_slsa_sarif.IN_TOTO_STATEMENT_TYPE,
        "predicateType": muhur_slsa_sarif.SLSA_PROVENANCE_V1_TYPE,
        "subject": [{}],
        "predicate": {
            "buildDefinition": {"buildType": muhur_slsa_sarif.MUHUR_BUILD_TYPE},
            "runDetails": {"byproducts": [{"name": ["unhashable"], "digest": {}}]},
            "muhurEvidence": {"manifest": {}, "statement_jcs_sha256": ""},
        },
    }
    ver = muhur_slsa_sarif.verify_slsa_merkle_statement(stmt)
    assert ver["ok"] is False
    assert any(f["rule_id"] == "MUH-SLSA-003" for f in ver["findings"])


def test_red05_sarif_sanitizes_chr36_and_cli_does_not_crash(tmp_path: pathlib.Path) -> None:
    """RED-05: Untrusted chr(36) inputs must be sanitized in SARIF output and not crash CLI verify."""
    stmt = {
        "_type": "bad" + chr(36) + "type",
        "predicateType": muhur_slsa_sarif.SLSA_PROVENANCE_V1_TYPE,
        "subject": [{"name": "evil" + chr(36) + ".txt"}],
        "predicate": {
            "buildDefinition": {"buildType": muhur_slsa_sarif.MUHUR_BUILD_TYPE},
            "runDetails": {"byproducts": []},
            "muhurEvidence": {"manifest": {}, "statement_jcs_sha256": ""},
        },
    }
    stmt_path = tmp_path / "bad_stmt.json"
    out_sarif = tmp_path / "out.sarif"
    stmt_path.write_text(json.dumps(stmt), encoding="utf-8")

    rc = muhur_slsa_sarif.main(["verify", str(stmt_path), "--out-sarif", str(out_sarif)])
    assert rc == 1
    sarif_text = out_sarif.read_text(encoding="utf-8")
    assert chr(36) not in sarif_text


def test_red06_sarif_uri_strips_traversal_and_percent_encodes_rfc3986() -> None:
    """RED-06: SARIF artifactLocation.uri must strip '..' traversal and percent-encode non-URI chars."""
    stmt = {
        "_type": muhur_slsa_sarif.IN_TOTO_STATEMENT_TYPE,
        "predicateType": muhur_slsa_sarif.SLSA_PROVENANCE_V1_TYPE,
        "subject": [{"name": "../../etc/passwd?a=1#frag name"}],
        "predicate": {
            "buildDefinition": {"buildType": muhur_slsa_sarif.MUHUR_BUILD_TYPE},
            "runDetails": {"byproducts": []},
            "muhurEvidence": {"manifest": {}, "statement_jcs_sha256": ""},
        },
    }
    ver = muhur_slsa_sarif.verify_slsa_merkle_statement(stmt)
    sarif = muhur_slsa_sarif.build_sarif_v210_report(ver)
    uris = [
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in sarif["runs"][0]["results"]
    ]
    assert all(".." not in u for u in uris)
    assert all(" " not in u and "?" not in u and "#" not in u for u in uris)
    assert any("etc/passwd%3Fa%3D1%23frag%20name" == u for u in uris)


def test_red07_subject_size_bytes_rejects_bool_injection(tmp_path: pathlib.Path) -> None:
    """RED-07: Boolean size_bytes (True==1, False==0) in subject annotations must be rejected."""
    f1 = tmp_path / "one.txt"
    f1.write_bytes(b"x")
    stmt = muhur_slsa_sarif.build_slsa_merkle_statement(
        [f1], is_id="RED07", base_dir=tmp_path, timestamp="2026-12-05T00:00:00Z", audit_archives=False
    )
    stmt["subject"][0]["annotations"]["size_bytes"] = True
    stmt["predicate"]["muhurEvidence"]["statement_jcs_sha256"] = muhur_slsa_sarif.compute_statement_jcs_sha256(stmt)

    ver = muhur_slsa_sarif.verify_slsa_merkle_statement(stmt, require_archive_audits=False)
    assert ver["ok"] is False
    assert any(f["rule_id"] == "MUH-SLSA-004" and "byte count" in f["message"] for f in ver["findings"])


def test_red08_inclusion_proof_prev_hash_and_seal_must_match_manifest(tmp_path: pathlib.Path) -> None:
    """RED-08: Divergent prev_hash/seal_sha256 in inclusion_proofs must fail verification."""
    f1 = tmp_path / "ok.pdf"
    f1.write_bytes(b"%PDF-1.7\n%%EOF\n")
    stmt = muhur_slsa_sarif.build_slsa_merkle_statement(
        [f1], is_id="RED08", base_dir=tmp_path, timestamp="2026-12-05T00:00:00Z"
    )
    p0 = stmt["predicate"]["muhurEvidence"]["inclusion_proofs"][0]
    forged_prev = "a" * 64
    p0["prev_hash"] = forged_prev
    p0["seal_sha256"] = muhur.sha256_bytes(f"{forged_prev}:{p0['manifest_sha256']}".encode("utf-8"))
    stmt["predicate"]["muhurEvidence"]["statement_jcs_sha256"] = muhur_slsa_sarif.compute_statement_jcs_sha256(stmt)

    ver = muhur_slsa_sarif.verify_slsa_merkle_statement(stmt)
    assert ver["ok"] is False
    assert any(f["rule_id"] == "MUH-SLSA-004" and "seal mismatch" in f["message"] for f in ver["findings"])

"""Unit & adversarial tests for Muhur v0.6.1 SLSA v1.0 / in-toto Statement v1 & SARIF v2.1.0 auditor."""
from __future__ import annotations

import copy
import json
import pathlib
import zipfile

import muhur_slsa_sarif as mss


def _make_clean_zip(path: pathlib.Path, member_name: str, payload: bytes) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(member_name, payload)


def test_slsa_merkle_roundtrip_and_sarif_export(tmp_path: pathlib.Path) -> None:
    z1 = tmp_path / "alpha.zip"
    z2 = tmp_path / "beta.zip"
    _make_clean_zip(z1, "README.md", b"Muhur alpha release artifact\n")
    _make_clean_zip(z2, "index.html", b"<!doctype html><title>Beta</title>\n")

    stmt = mss.build_slsa_merkle_statement(
        ["alpha.zip", "beta.zip"],
        is_id="IS-TEST-SLSA-01",
        base_dir=tmp_path,
        timestamp="2026-12-04T17:15:00Z",
    )
    assert stmt["_type"] == mss.IN_TOTO_STATEMENT_TYPE
    assert stmt["predicateType"] == mss.SLSA_PROVENANCE_V1_TYPE
    assert len(stmt["subject"]) == 2

    stmt_json = json.dumps(stmt, indent=2)
    assert chr(36) not in stmt_json

    ver = mss.verify_slsa_merkle_statement(
        stmt_json,
        base_dir=tmp_path,
        check_disk_files=True,
        audit_disk_archives=True,
    )
    assert ver["ok"] is True
    assert ver["checked_subjects"] == 2
    assert ver["checked_proofs"] == 2
    assert ver["findings"] == []
    assert ver["cost_usd"] == "0.0000 USD"

    sarif = mss.build_sarif_v210_report(ver)
    sarif_text = json.dumps(sarif)
    assert chr(36) not in sarif_text
    assert sarif["version"] == "2.1.0"
    assert sarif["properties"]["verification_ok"] is True
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is True
    assert sarif["runs"][0]["results"] == []


def test_tampered_subject_digest_fails_closed(tmp_path: pathlib.Path) -> None:
    z1 = tmp_path / "pkg.zip"
    _make_clean_zip(z1, "app.txt", b"deterministic payload")
    stmt = mss.build_slsa_merkle_statement(
        ["pkg.zip"],
        is_id="IS-TEST-TAMPER-01",
        base_dir=tmp_path,
        timestamp="2026-12-04T17:15:00Z",
    )
    tampered = copy.deepcopy(stmt)
    tampered["subject"][0]["digest"]["sha256"] = "0" * 64

    ver = mss.verify_slsa_merkle_statement(tampered)
    assert ver["ok"] is False
    rule_ids = {f["rule_id"] for f in ver["findings"]}
    assert "MUH-SLSA-002" in rule_ids
    assert "MUH-SLSA-004" in rule_ids

    sarif = mss.build_sarif_v210_report(ver)
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is False
    assert len(sarif["runs"][0]["results"]) >= 2


def test_disk_drift_after_attestation_fails_closed(tmp_path: pathlib.Path) -> None:
    z1 = tmp_path / "release.zip"
    _make_clean_zip(z1, "hello.txt", b"v1 content")
    stmt = mss.build_slsa_merkle_statement(
        ["release.zip"],
        is_id="IS-TEST-DRIFT-01",
        base_dir=tmp_path,
        timestamp="2026-12-04T17:15:00Z",
    )
    # Mutate file on disk after sealing
    _make_clean_zip(z1, "hello.txt", b"v2 silently mutated")
    ver = mss.verify_slsa_merkle_statement(stmt, base_dir=tmp_path, check_disk_files=True)
    assert ver["ok"] is False
    rule_ids = {f["rule_id"] for f in ver["findings"]}
    assert "MUH-SLSA-003" in rule_ids
    assert "MUH-SLSA-004" in rule_ids


def test_zip_slip_archive_payload_fails_closed(tmp_path: pathlib.Path) -> None:
    bad_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(bad_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../escape.txt", b"pwned")
    stmt = mss.build_slsa_merkle_statement(
        ["evil.zip"],
        is_id="IS-TEST-ZIPSLIP-01",
        base_dir=tmp_path,
        timestamp="2026-12-04T17:15:00Z",
    )
    ver = mss.verify_slsa_merkle_statement(stmt, base_dir=tmp_path, check_disk_files=True, audit_disk_archives=True)
    assert ver["ok"] is False
    assert any(f["rule_id"] == "MUH-SLSA-005" for f in ver["findings"])


def test_duplicate_json_key_and_chr36_rejected() -> None:
    dup_json = '{"_type": "https://in-toto.io/Statement/v1", "_type": "dup"}'
    ver_dup = mss.verify_slsa_merkle_statement(dup_json)
    assert ver_dup["ok"] is False
    assert any(f["rule_id"] == "MUH-SLSA-002" for f in ver_dup["findings"])

    chr36_json = '{"_type": "https://in-toto.io/Statement/v1", "note": "cost ' + chr(36) + '5"}'
    ver_c36 = mss.verify_slsa_merkle_statement(chr36_json)
    assert ver_c36["ok"] is False
    assert any(f["rule_id"] == "MUH-SLSA-006" for f in ver_c36["findings"])


def test_cli_attest_and_verify_roundtrip(tmp_path: pathlib.Path) -> None:
    z1 = tmp_path / "one.zip"
    _make_clean_zip(z1, "a.txt", b"one")
    out_stmt = tmp_path / "out" / "stmt.json"
    out_sarif = tmp_path / "out" / "audit.sarif.json"

    rc1 = mss.main(
        [
            "attest",
            "one.zip",
            "--is-id",
            "IS-CLI-01",
            "--base-dir",
            str(tmp_path),
            "--timestamp",
            "2026-12-04T17:15:00Z",
            "--out-statement",
            str(out_stmt),
            "--out-sarif",
            str(out_sarif),
        ]
    )
    assert rc1 == 0
    assert out_stmt.exists() and out_sarif.exists()

    rc2 = mss.main(
        [
            "verify",
            str(out_stmt),
            "--base-dir",
            str(tmp_path),
            "--check-disk",
        ]
    )
    assert rc2 == 0


def test_live_konu9_7_active_zips_slsa_merkle_attestation() -> None:
    """Verify live SLSA v1.0 + RFC 6962 + archive format integrity over all 7 active Wave-18 KONU-9 dist/ ZIPs."""
    ws_root = pathlib.Path(__file__).resolve().parents[3]
    active_7_zips = [
        "dist/muhur-v1.2.7-standalone.zip",
        "dist/altech-v3.9.0-standalone.zip",
        "dist/tahtalab-v1.2.0-standalone.zip",
        "dist/kiosk-v2.4.0-standalone.zip",
        "dist/konu9-bireysel-hibe-v1.2.0-standalone.zip",
        "dist/tastetwin-v0.6.5-cws24-optperm.zip",
        "dist/kaynakli-rapor-v4.3-apify.zip",
    ]
    missing = [rel for rel in active_7_zips if not (ws_root / rel).is_file()]
    if missing:
        import pytest
        pytest.skip(f"Legacy monorepo 7-ZIP fixtures absent in standalone repo: {missing[0]}")

    stmt = mss.build_slsa_merkle_statement(
        active_7_zips,
        is_id="IS-KONU9-POST-WAVE18-REGRESSION-SLSA-SARIF-CLOSURE-20261204",
        base_dir=ws_root,
        timestamp="2026-12-04T23:10:00Z",
        audit_archives=True,
    )
    ver = mss.verify_slsa_merkle_statement(
        stmt,
        base_dir=ws_root,
        check_disk_files=True,
        audit_disk_archives=True,
    )
    assert ver["ok"] is True, f"Live 7-ZIP SLSA verification failed: {ver['findings']}"
    assert ver["checked_subjects"] == 7
    assert ver["checked_proofs"] == 7
    assert len(ver["merkle_root_sha256"]) == 64
    assert len(ver["statement_jcs_sha256"]) == 64

"""Adversarial regression tests for Muhur v0.6.1 red-team closures (MUH-RT-01, 03, 04, 05).

Covers:
- MUH-RT-01: Forged CD file_size=10 (and matching LH+CRC) on 2 MiB deflate payload caught fail-closed
- MUH-RT-03: Normalized duplicate ZIP member detection (a.txt vs ./a.txt)
- MUH-RT-04: Duplicate and unexpected SLSA byproducts rejected without silent dict shadowing
- MUH-RT-05: buildDefinition.externalParameters and archive_audits inner fields validated fail-closed
"""
from __future__ import annotations

import copy
import pathlib
import struct
import sys
import zipfile
import zlib

SRC_DIR = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import muhur_slsa_sarif as mss  # noqa: E402


def _make_clean_zip(path: pathlib.Path, member_name: str, payload: bytes) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(member_name, payload)


def test_muh_rt_01_forged_cd_file_size_zip_bomb_aborted_in_streaming(tmp_path: pathlib.Path) -> None:
    """MUH-RT-01: Forging CD file_size=10 (and even matching LH+CRC) on a 2 MiB deflate payload must fail closed."""
    # Case A: Forged CD file_size=10 while local header still has 2 MiB
    bomb_cd = tmp_path / "forged_cd_only.zip"
    with zipfile.ZipFile(bomb_cd, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.bin", b"\x00" * (2 * 1024 * 1024))
    raw_a = bytearray(bomb_cd.read_bytes())
    cd_off = raw_a.rfind(b"PK\x01\x02")
    assert cd_off != -1
    struct.pack_into("<I", raw_a, cd_off + 24, 10)
    bomb_cd.write_bytes(bytes(raw_a))
    res_a = mss.audit_release_artifact(bomb_cd)
    assert res_a["ok"] is False
    assert any(e.startswith("ZIP_SIZE_MISMATCH:") for e in res_a["errors"]), res_a["errors"]

    # Case B: Forged CD + Local Header file_size=10 AND forged CRC for 10 zero bytes
    bomb_both = tmp_path / "forged_cd_lh_crc.zip"
    raw_b = bytearray(raw_a)
    lh_off = raw_b.find(b"PK\x03\x04")
    assert lh_off != -1
    crc10 = zlib.crc32(b"\x00" * 10) & 0xFFFFFFFF
    struct.pack_into("<I", raw_b, cd_off + 16, crc10)
    struct.pack_into("<I", raw_b, lh_off + 14, crc10)
    struct.pack_into("<I", raw_b, lh_off + 22, 10)
    bomb_both.write_bytes(bytes(raw_b))
    res_b = mss.audit_release_artifact(bomb_both)
    assert res_b["ok"] is False
    assert any(e.startswith("ZIP_SIZE_MISMATCH:") for e in res_b["errors"]), res_b["errors"]


def test_muh_rt_03_normalized_duplicate_zip_member_a_vs_dot_slash_a_blocked(tmp_path: pathlib.Path) -> None:
    """MUH-RT-03: a.txt and ./a.txt inside one ZIP must trigger ZIP_DUPLICATE_MEMBER."""
    dup_zip = tmp_path / "dot_dup.zip"
    with zipfile.ZipFile(dup_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.txt", b"clean")
        zf.writestr("./a.txt", b"shadowed")
    res = mss.audit_release_artifact(dup_zip)
    assert res["ok"] is False
    assert any(e.startswith("ZIP_DUPLICATE_MEMBER:") for e in res["errors"]), res["errors"]


def test_muh_rt_04_duplicate_and_unexpected_byproducts_blocked(tmp_path: pathlib.Path) -> None:
    """MUH-RT-04: Duplicate byproducts key shadowing and extra rogue byproducts must fail closed."""
    z_a = tmp_path / "a.zip"
    _make_clean_zip(z_a, "a.txt", b"aaa")
    stmt = mss.build_slsa_merkle_statement(
        ["a.zip"], is_id="IS-RT-04", base_dir=tmp_path, timestamp="2026-12-05T08:45:00Z"
    )

    dup_bp = copy.deepcopy(stmt)
    dup_bp["predicate"]["runDetails"]["byproducts"].insert(
        0, {"name": "muhur_manifest", "digest": {"sha256": "f" * 64}}
    )
    dup_bp["predicate"]["muhurEvidence"]["statement_jcs_sha256"] = mss.compute_statement_jcs_sha256(dup_bp)
    ver_dup = mss.verify_slsa_merkle_statement(dup_bp)
    assert ver_dup["ok"] is False
    assert any("Duplicate SLSA byproduct" in f["message"] for f in ver_dup["findings"]), ver_dup["findings"]

    extra_bp = copy.deepcopy(stmt)
    extra_bp["predicate"]["runDetails"]["byproducts"].append(
        {"name": "rogue_byproduct", "digest": {"sha256": "e" * 64}}
    )
    extra_bp["predicate"]["muhurEvidence"]["statement_jcs_sha256"] = mss.compute_statement_jcs_sha256(extra_bp)
    ver_extra = mss.verify_slsa_merkle_statement(extra_bp)
    assert ver_extra["ok"] is False
    assert any("Unexpected SLSA byproduct" in f["message"] for f in ver_extra["findings"]), ver_extra["findings"]


def test_muh_rt_05_tampered_external_params_and_archive_audit_inner_fields_blocked(tmp_path: pathlib.Path) -> None:
    """MUH-RT-05: Tampered externalParameters or forged archive_audits inner fields must fail closed."""
    z_a = tmp_path / "a.zip"
    _make_clean_zip(z_a, "a.txt", b"aaa")
    stmt = mss.build_slsa_merkle_statement(
        ["a.zip"], is_id="IS-RT-05", base_dir=tmp_path, timestamp="2026-12-05T08:45:00Z"
    )

    bad_ext = copy.deepcopy(stmt)
    bad_ext["predicate"]["buildDefinition"]["externalParameters"]["is_id"] = "FORGED-ID"
    bad_ext["predicate"]["buildDefinition"]["externalParameters"]["artifact_count"] = 999
    bad_ext["predicate"]["buildDefinition"]["externalParameters"]["currency"] = "EUR"
    bad_ext["predicate"]["muhurEvidence"]["statement_jcs_sha256"] = mss.compute_statement_jcs_sha256(bad_ext)
    ver_ext = mss.verify_slsa_merkle_statement(bad_ext)
    assert ver_ext["ok"] is False
    msgs_ext = " ".join(f["message"] for f in ver_ext["findings"])
    assert "externalParameters.is_id" in msgs_ext
    assert "externalParameters.artifact_count" in msgs_ext
    assert "externalParameters.currency" in msgs_ext

    bad_aa = copy.deepcopy(stmt)
    bad_aa["predicate"]["muhurEvidence"]["archive_audits"]["a.zip"] = {
        "ok": True,
        "path": "wrong.zip",
        "detected_format": "TXT",
        "member_count": True,
        "verdict": "ZIP_BOMB_RATIO",
        "errors": ["ZIP_BOMB_RATIO:x:999"],
    }
    bad_aa["predicate"]["muhurEvidence"]["statement_jcs_sha256"] = mss.compute_statement_jcs_sha256(bad_aa)
    ver_aa = mss.verify_slsa_merkle_statement(bad_aa)
    assert ver_aa["ok"] is False
    aa_msgs = " ".join(f["message"] for f in ver_aa["findings"])
    assert "path mismatch" in aa_msgs
    assert "non-empty or malformed errors" in aa_msgs
    assert "invalid member_count" in aa_msgs
    assert "detected_format must be 'ZIP'" in aa_msgs
    assert "verdict is not clean" in aa_msgs


def test_kural3_zero_chr36_in_redteam_patch_files() -> None:
    for p in (SRC_DIR / "muhur_slsa_sarif.py", pathlib.Path(__file__)):
        assert bytes([36]) not in p.read_bytes()

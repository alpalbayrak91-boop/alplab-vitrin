"""Adversarial red-team regression tests for Muhur v0.6.1 security closures (MUH-SEC-01..08)."""
from __future__ import annotations

import copy
import pathlib
import stat
import struct
import sys
import zipfile
import zlib

SRC_DIR = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import muhur_slsa_sarif as mss  # noqa: E402
import muhur_v060_hardening as h  # noqa: E402


def _png_chunk(ctype: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def _make_valid_png(idat_payload: bytes = b"\x78\x9c\x63\x00\x00\x00\x02\x00\x01") -> bytes:
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat_payload)
        + _png_chunk(b"IEND", b"")
    )


def _make_valid_jpeg() -> bytes:
    app0 = b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    sos = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00"
    entropy = b"\xaa\xff\x00\xbb\xff\xd0\xcc"
    return b"\xff\xd8" + app0 + sos + entropy + b"\xff\xd9"


def _make_clean_zip(path: pathlib.Path, member_name: str, payload: bytes) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(member_name, payload)


# --- MUH-SEC-01: PDF #XX hex-escape active-content obfuscation ---
def test_muh_sec_01_pdf_hex_escaped_and_extended_active_names_blocked(tmp_path: pathlib.Path) -> None:
    hex_pdf = tmp_path / "hex_obf.pdf"
    hex_pdf.write_bytes(
        b"%PDF-1.7\n1 0 obj<</Open#41ction<</S/Java#53cript/#4aS(alert(1))>>>>endobj\n%%EOF\n"
    )
    res = h.audit_file_format(hex_pdf, declared_mime="application/pdf")
    assert res["ok"] is False
    assert "PDF_ACTIVE_CONTENT_DETECTED:OpenAction" in res["errors"]
    assert "PDF_ACTIVE_CONTENT_DETECTED:JavaScript" in res["errors"]
    assert "PDF_ACTIVE_CONTENT_DETECTED:JS" in res["errors"]

    ext_pdf = tmp_path / "submit_form.pdf"
    ext_pdf.write_bytes(b"%PDF-1.7\n1 0 obj<</S/Submit#46orm/F(https://evil.invalid)>>endobj\n%%EOF\n")
    res_ext = h.audit_file_format(ext_pdf, declared_mime="application/pdf")
    assert res_ext["ok"] is False
    assert "PDF_ACTIVE_CONTENT_DETECTED:SubmitForm" in res_ext["errors"]

    clean_pdf = tmp_path / "clean_uri.pdf"
    clean_pdf.write_bytes(b"%PDF-1.7\n1 0 obj<</Type/Catalog/URI(https://orcid.org/0009-0008-9737-4477)>>endobj\n%%EOF\n")
    res_clean = h.audit_file_format(clean_pdf, declared_mime="application/pdf")
    assert res_clean["ok"] is True


# --- MUH-SEC-02 & 02b: Structural PNG IEND & JPEG EOI walk defeating spoofed trailing markers ---
def test_muh_sec_02_png_spoofed_iend_blocked_and_clean_png_accepted(tmp_path: pathlib.Path) -> None:
    # Clean PNG whose IDAT contains literal b'IEND' bytes must still pass (zero false positive)
    clean_png = tmp_path / "clean.png"
    clean_png.write_bytes(_make_valid_png(idat_payload=b"DATA_WITH_IEND_INSIDE_IDAT"))
    res_clean = h.audit_file_format(clean_png, declared_mime="image/png", strict_trailer=True)
    assert res_clean["ok"] is True

    # Spoofed trailing IEND chunk after covert payload must be caught
    spoof_png = tmp_path / "spoof_iend.png"
    spoof_png.write_bytes(_make_valid_png() + b"COVERT_EXFIL_PAYLOAD" + _png_chunk(b"IEND", b""))
    res_spoof = h.audit_file_format(spoof_png, declared_mime="image/png")
    assert res_spoof["ok"] is False
    assert "TRAILING_PAYLOAD_AFTER_IEND" in res_spoof["errors"]


def test_muh_sec_02b_jpeg_spoofed_eoi_blocked_and_clean_jpeg_accepted(tmp_path: pathlib.Path) -> None:
    clean_jpg = tmp_path / "clean.jpg"
    clean_jpg.write_bytes(_make_valid_jpeg())
    res_clean = h.audit_file_format(clean_jpg, declared_mime="image/jpeg", strict_trailer=True)
    assert res_clean["ok"] is True

    spoof_jpg = tmp_path / "spoof_eoi.jpg"
    spoof_jpg.write_bytes(_make_valid_jpeg() + b"COVERT_TAIL" + b"\xff\xd9")
    res_spoof = h.audit_file_format(spoof_jpg, declared_mime="image/jpeg")
    assert res_spoof["ok"] is False
    assert "TRAILING_PAYLOAD_AFTER_EOI" in res_spoof["errors"]


# --- MUH-SEC-03: PDF >1024-byte post-EOF tail smuggling ---
def test_muh_sec_03_pdf_long_post_eof_tail_blocked(tmp_path: pathlib.Path) -> None:
    long_tail = tmp_path / "long_tail.pdf"
    long_tail.write_bytes(b"%PDF-1.7\n1 0 obj<<>>endobj\n%%EOF\n" + b"X" * 2048)
    res = h.audit_file_format(long_tail, declared_mime="application/pdf")
    assert res["ok"] is False
    assert res["verdict"] == "TRAILING_PAYLOAD_AFTER_EOF"


# --- MUH-SEC-04: Silent truncation above max_scan_bytes fails closed ---
def test_muh_sec_04_file_exceeding_max_scan_bytes_fails_closed(tmp_path: pathlib.Path) -> None:
    oversize = tmp_path / "oversize.pdf"
    oversize.write_bytes(b"%PDF-1.7\n" + b"A" * 4096 + b"<script>evil()</script>\n%%EOF\n")
    res = h.audit_file_format(oversize, declared_mime="application/pdf", max_scan_bytes=2048)
    assert res["ok"] is False
    assert res["verdict"] == "FILE_EXCEEDS_MAX_SCAN_BYTES"
    assert "FILE_EXCEEDS_MAX_SCAN_BYTES" in res["errors"]


# --- MUH-SEC-05: Pre-decompression ZIP safety (symlink, bomb total size, member count, NUL, encrypted) ---
def test_muh_sec_05_zip_symlink_total_size_member_cap_and_nul_blocked(tmp_path: pathlib.Path) -> None:
    # 1. Unix symlink stored inside ZIP
    z_sym = tmp_path / "symlink_inside.zip"
    with zipfile.ZipFile(z_sym, "w") as zf:
        zi = zipfile.ZipInfo("evil_link")
        zi.create_system = 3
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, "/etc/passwd")
    r_sym = mss.audit_release_artifact(z_sym)
    assert r_sym["ok"] is False
    assert any(e.startswith("ZIP_SYMLINK_MEMBER:") for e in r_sym["errors"])

    # 2. Total uncompressed cap enforced BEFORE testzip()
    z_tot = tmp_path / "total_size.zip"
    with zipfile.ZipFile(z_tot, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for idx in range(4):
            zf.writestr(f"chunk_{idx}.txt", b"A" * 4096)
    r_tot = mss.audit_release_artifact(z_tot, max_zip_total_uncompressed_bytes=8192)
    assert r_tot["ok"] is False
    assert any(e.startswith("ZIP_TOTAL_SIZE_EXCEEDED:") for e in r_tot["errors"])

    # 3. Member count cap enforced BEFORE testzip()
    r_cnt = mss.audit_release_artifact(z_tot, max_zip_members=2)
    assert r_cnt["ok"] is False
    assert any(e.startswith("ZIP_TOO_MANY_MEMBERS:") for e in r_cnt["errors"])

    # 4. Pre-decompression ratio bomb (zero-filled 2 MiB compresses to ~2 KiB -> ratio > 500x)
    z_bomb = tmp_path / "ratio_bomb.zip"
    with zipfile.ZipFile(z_bomb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.bin", b"\x00" * (2 * 1024 * 1024))
    r_bomb = mss.audit_release_artifact(z_bomb)
    assert r_bomb["ok"] is False
    assert any(e.startswith("ZIP_BOMB_RATIO:") for e in r_bomb["errors"])

    # 5. Encrypted ZIP reports ZIP_ENCRYPTED_MEMBER cleanly (not ZIP_AUDIT_ERROR:RuntimeError)
    z_enc = tmp_path / "enc_flag.zip"
    with zipfile.ZipFile(z_enc, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("secret.txt", b"hello")
    # Flip bit 0 (encrypted flag) in both local header and central directory
    raw = bytearray(z_enc.read_bytes())
    raw[6] |= 0x01
    cd_off = raw.rfind(b"PK\x01\x02")
    raw[cd_off + 8] |= 0x01
    z_enc.write_bytes(bytes(raw))
    r_enc = mss.audit_release_artifact(z_enc)
    assert r_enc["ok"] is False
    assert any(e.startswith("ZIP_ENCRYPTED_MEMBER:") for e in r_enc["errors"])
    assert not any(e.startswith("ZIP_AUDIT_ERROR:") for e in r_enc["errors"])


# --- MUH-SEC-06: Duplicate subject dropping second artifact & forged annotations ---
def test_muh_sec_06_duplicate_subject_and_forged_annotations_blocked(tmp_path: pathlib.Path) -> None:
    z_a = tmp_path / "a.zip"
    z_b = tmp_path / "b.zip"
    _make_clean_zip(z_a, "a.txt", b"aaa")
    _make_clean_zip(z_b, "b.txt", b"bbb")
    stmt = mss.build_slsa_merkle_statement(
        ["a.zip", "b.zip"],
        is_id="IS-SEC-06",
        base_dir=tmp_path,
        timestamp="2026-12-05T02:45:00Z",
    )

    dup_stmt = copy.deepcopy(stmt)
    dup_stmt["subject"] = [copy.deepcopy(stmt["subject"][0]), copy.deepcopy(stmt["subject"][0])]
    dup_stmt["predicate"]["muhurEvidence"]["statement_jcs_sha256"] = mss.compute_statement_jcs_sha256(dup_stmt)
    ver_dup = mss.verify_slsa_merkle_statement(dup_stmt)
    assert ver_dup["ok"] is False
    msgs = " ".join(f["message"] for f in ver_dup["findings"])
    assert "Duplicate subject entry" in msgs
    assert "missing from statement subjects" in msgs

    idx_stmt = copy.deepcopy(stmt)
    idx_stmt["subject"][0]["annotations"]["merkle_leaf_index"] = 99
    idx_stmt["predicate"]["muhurEvidence"]["statement_jcs_sha256"] = mss.compute_statement_jcs_sha256(idx_stmt)
    ver_idx = mss.verify_slsa_merkle_statement(idx_stmt)
    assert ver_idx["ok"] is False
    assert any("merkle_leaf_index" in f["message"] for f in ver_idx["findings"])


# --- MUH-SEC-07: Stripped archive_audits and tampered resolvedDependencies ---
def test_muh_sec_07_stripped_archive_audits_and_tampered_resolved_deps_blocked(tmp_path: pathlib.Path) -> None:
    z_a = tmp_path / "a.zip"
    _make_clean_zip(z_a, "a.txt", b"aaa")
    stmt = mss.build_slsa_merkle_statement(
        ["a.zip"],
        is_id="IS-SEC-07",
        base_dir=tmp_path,
        timestamp="2026-12-05T02:45:00Z",
    )

    stripped = copy.deepcopy(stmt)
    stripped["predicate"]["muhurEvidence"]["archive_audits"] = {}
    stripped["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]["sha256"] = "0" * 64
    stripped["predicate"]["muhurEvidence"]["statement_jcs_sha256"] = mss.compute_statement_jcs_sha256(stripped)
    ver = mss.verify_slsa_merkle_statement(stripped)
    assert ver["ok"] is False
    rule_ids = {f["rule_id"] for f in ver["findings"]}
    assert "MUH-SLSA-003" in rule_ids
    assert "MUH-SLSA-005" in rule_ids


# --- MUH-SEC-08: Malformed runDetails / non-finite dict fail closed without crashing ---
def test_muh_sec_08_malformed_structures_and_non_finite_dict_fail_closed(tmp_path: pathlib.Path) -> None:
    z_a = tmp_path / "a.zip"
    _make_clean_zip(z_a, "a.txt", b"aaa")
    stmt = mss.build_slsa_merkle_statement(
        ["a.zip"],
        is_id="IS-SEC-08",
        base_dir=tmp_path,
        timestamp="2026-12-05T02:45:00Z",
    )

    bad_rd = copy.deepcopy(stmt)
    bad_rd["predicate"]["runDetails"] = None
    ver_rd = mss.verify_slsa_merkle_statement(bad_rd)
    assert ver_rd["ok"] is False
    assert any(f["rule_id"] == "MUH-SLSA-001" for f in ver_rd["findings"])

    bad_entry = copy.deepcopy(stmt)
    bad_entry["predicate"]["muhurEvidence"]["inclusion_proofs"] = [{"entry": None}]
    ver_ent = mss.verify_slsa_merkle_statement(bad_entry)
    assert ver_ent["ok"] is False
    assert any(f["rule_id"] == "MUH-SLSA-004" for f in ver_ent["findings"])

    nan_stmt = copy.deepcopy(stmt)
    nan_stmt["predicate"]["buildDefinition"]["externalParameters"]["bad_float"] = float("nan")
    ver_nan = mss.verify_slsa_merkle_statement(nan_stmt)
    assert ver_nan["ok"] is False
    assert any(f["rule_id"] == "MUH-SLSA-002" for f in ver_nan["findings"])


def test_kural3_zero_chr36_in_hardened_modules() -> None:
    root = pathlib.Path(__file__).resolve().parents[1]
    for rel in (
        "src/muhur_v060_hardening.py",
        "src/muhur_slsa_sarif.py",
        "tests/test_muhur_v061_security_hardening.py",
    ):
        raw = (root / rel).read_bytes()
        assert bytes([36]) not in raw, f"KURAL-3 chr(36) violation in {rel}"

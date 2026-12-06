"""Regression and parity tests for Muhur v0.6.0 hardening helpers (V1-V8) and DR-KONU-MUH-18 gate."""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys

import pytest

SRC_DIR = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import muhur  # noqa: E402
import muhur_v060_hardening as h  # noqa: E402


# --- V1: Partial seal stripping ---
def test_v1_partial_seal_stripping_blocked() -> None:
    prev_h = "0" * 64
    man_h = "a" * 64
    good_seal = muhur.sha256_bytes(f"{prev_h}:{man_h}".encode("utf-8"))
    fake_seal = "f" * 64

    assert h.validate_proof_seal_triple(None, None, None) == []
    assert h.validate_proof_seal_triple(prev_h, man_h, good_seal) == []

    partials = [
        (None, man_h, fake_seal),
        (prev_h, None, fake_seal),
        (prev_h, man_h, None),
        (None, None, fake_seal),
        (prev_h, None, None),
        (None, man_h, None),
    ]
    for p, m, s in partials:
        errs = h.validate_proof_seal_triple(p, m, s)
        assert "INCOMPLETE_SEAL_TRIPLE" in errs

    assert h.validate_proof_seal_triple(prev_h, man_h, fake_seal) == ["SEAL_SHA256_MISMATCH"]


def test_v1_reproduces_v050_bypass_and_v060_blocks(tmp_path: pathlib.Path) -> None:
    sample = tmp_path / "settlement_usd.json"
    sample.write_text(json.dumps({"amount_usd": 100.0}), encoding="utf-8")
    manifest = muhur.seal_files(
        [sample],
        base_dir=tmp_path,
        is_id="IS-TEST-V1",
        timestamp="2026-12-03T00:00:00Z",
    )
    proof = muhur.build_inclusion_proof(manifest, "settlement_usd.json")
    proof["prev_hash"] = None
    proof["seal_sha256"] = "f" * 64

    v060_res = muhur.verify_file_inclusion(proof, file_path=sample)
    assert v060_res["ok"] is False
    assert "INCOMPLETE_SEAL_TRIPLE" in v060_res["errors"]

    v060_errs = h.audit_inclusion_proof_v060(proof, file_path=sample)
    assert "INCOMPLETE_SEAL_TRIPLE" in v060_errs


# --- V2: Canonical relative POSIX path validation ---
@pytest.mark.parametrize(
    "valid_path",
    ["a.txt", "sub/b.txt", "a/b/c/file_1.json", "dir.v1/report-2026.pdf"],
)
def test_v2_canonical_posix_accepts_clean_paths(valid_path: str) -> None:
    assert h.is_canonical_rel_posix(valid_path) is True


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "/abs/path.txt",
        "sub//b.txt",
        "sub/./b.txt",
        "../escape.txt",
        "sub/../b.txt",
        "sub/trailing/",
        "win\\sep.txt",
        "nul\x00byte.txt",
        123,
        None,
    ],
)
def test_v2_canonical_posix_rejects_alias_and_traversal(bad_path: object) -> None:
    assert h.is_canonical_rel_posix(bad_path) is False


# --- V3: Duplicate JSON keys and non-finite constants ---
def test_v3_strict_json_rejects_duplicate_keys_and_non_finite() -> None:
    assert h.load_json_strict('{"a": 1, "nested": {"b": 2}}') == {"a": 1, "nested": {"b": 2}}
    with pytest.raises(ValueError, match="INVALID_DUPLICATE_JSON_KEY:a"):
        h.load_json_strict('{"a": 1, "a": 2}')
    with pytest.raises(ValueError, match="INVALID_DUPLICATE_JSON_KEY:k"):
        h.load_json_strict('{"outer": {"k": 1, "k": 2}}')
    for bad_const in ["NaN", "Infinity", "-Infinity"]:
        with pytest.raises(ValueError, match="NON_FINITE_JSON_CONSTANT"):
            h.load_json_strict(f'{{"x": {bad_const}}}')


# --- V4: Anchor-bounded ancestor symlink detection ---
def test_v4_ancestor_symlink_detected(tmp_path: pathlib.Path) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    target = real_dir / "data.json"
    target.write_text('{"currency": "USD"}', encoding="utf-8")

    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(real_dir, target_is_directory=True)
    via_symlink = sym_dir / "data.json"

    assert h.has_any_symlink_component(target, anchor=tmp_path) is False
    assert h.has_any_symlink_component(via_symlink, anchor=tmp_path) is True

    with pytest.raises(ValueError, match="SYMLINK_REJECTED"):
        h.load_json_file_strict(via_symlink, follow_symlinks=False, anchor=tmp_path)

    assert h.load_json_file_strict(via_symlink, follow_symlinks=True, anchor=tmp_path) == {"currency": "USD"}


# --- V5: Strict canonical leaf entry keys ---
def test_v5_unhashed_extra_entry_fields_rejected() -> None:
    clean = {"path": "sub/a.txt", "sha256": "a" * 64, "size_bytes": 42}
    smuggled = {**clean, "forged_role": "admin"}
    bad_path = {"path": "../escape.txt", "sha256": "a" * 64, "size_bytes": 42}

    assert h.validate_canonical_leaf_entry_keys(clean) is True
    assert h.validate_leaf_entry_strict(clean) == []
    assert h.validate_canonical_leaf_entry_keys(smuggled) is False
    assert "NON_CANONICAL_ENTRY_KEYS" in h.validate_leaf_entry_strict(smuggled)
    assert any(e.startswith("INVALID_PATH:") for e in h.validate_leaf_entry_strict(bad_path))


# --- V6: RFC 8785 Section 3.2.2.3 (ES6 Number::toString) ---
@pytest.mark.parametrize(
    ("val", "expected"),
    [
        (0.0, "0"),
        (-0.0, "0"),
        (1.0, "1"),
        (-1.0, "-1"),
        (120.5, "120.5"),
        (1e-5, "0.00001"),
        (1e-6, "0.000001"),
        (1.23e-6, "0.00000123"),
        (1e-7, "1e-7"),
        (1e20, "100000000000000000000"),
        (1e21, "1e+21"),
        (-1e21, "-1e+21"),
        (1.7976931348623157e308, "1.7976931348623157e+308"),
        (5e-324, "5e-324"),
    ],
)
def test_v6_rfc8785_es6_float_formatting(val: float, expected: str) -> None:
    assert h.format_jcs_number(val) == expected
    assert h.serialize_jcs_v060({"x": val}) == f'{{"x":{expected}}}'


def test_v6_node_js_json_stringify_cross_parity() -> None:
    values = [
        0.0,
        -0.0,
        1.0,
        -1.0,
        0.1,
        120.5,
        1e-5,
        1e-6,
        1.23e-6,
        1e-7,
        9.999999999999999e-7,
        1e20,
        1.23e20,
        1e21,
        -1e21,
        1.7976931348623157e308,
        5e-324,
    ]
    js_code = "const arr = JSON.parse(process.argv[1]); console.log(JSON.stringify(arr.map(v => JSON.stringify(v))));"
    proc = subprocess.run(
        ["node", "-e", js_code, json.dumps(values)],
        check=True,
        capture_output=True,
        text=True,
    )
    node_outputs = json.loads(proc.stdout)
    for val, js_str in zip(values, node_outputs):
        assert h.format_jcs_number(val) == js_str


def test_v6_rejects_non_finite_and_bool() -> None:
    with pytest.raises(ValueError):
        h.format_jcs_number(float("nan"))
    with pytest.raises(ValueError):
        h.format_jcs_number(float("inf"))
    with pytest.raises(TypeError):
        h.format_jcs_number(True)


# --- DR-KONU-MUH-18: PRONOM / MIME / Extension Format Gate ---
def test_muh18_supported_formats_and_disjoint_verdicts(tmp_path: pathlib.Path) -> None:
    pdf_ok = tmp_path / "invoice.pdf"
    pdf_ok.write_bytes(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    res_ok = h.audit_file_format(pdf_ok, declared_mime="application/pdf; charset=binary")
    assert res_ok["ok"] is True
    assert res_ok["verdict"] == "OK"
    assert res_ok["pronom_puid"] == "fmt/18"

    polyglot = tmp_path / "polyglot.pdf"
    polyglot.write_bytes(b"MZ\x90\x00" + b"A" * 60 + b"%PDF-1.7\n")
    res_poly = h.audit_file_format(polyglot, declared_mime="application/pdf")
    assert res_poly["ok"] is False
    assert res_poly["verdict"] == "POLYGLOT_HEADER_OFFSET"

    corrupt_pdf = tmp_path / "bad.pdf"
    corrupt_pdf.write_bytes(b"%PDF-9.9\n")
    assert h.audit_file_format(corrupt_pdf)["verdict"] == "CORRUPT_HEADER"

    png_ok = tmp_path / "scan.png"
    png_ok.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + b"\x00" * 16)
    assert h.audit_file_format(png_ok, declared_mime="image/png")["verdict"] == "OK"

    png_bad = tmp_path / "bad.png"
    png_bad.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rXXXX" + b"\x00" * 16)
    assert h.audit_file_format(png_bad)["verdict"] == "CORRUPT_HEADER"

    unsup = tmp_path / "archive.bin"
    unsup.write_bytes(b"PK\x03\x04" + b"\x00" * 20)
    res_unsup = h.audit_file_format(unsup, declared_mime="application/pdf")
    assert res_unsup["verdict"] == "UNSUPPORTED_FORMAT"
    assert res_unsup["detected_format"] is None

    trunc = tmp_path / "tiny.pdf"
    trunc.write_bytes(b"%PD")
    assert h.audit_file_format(trunc)["verdict"] == "TRUNCATED_OR_CORRUPT"

    ext_mis = tmp_path / "disguised.txt"
    ext_mis.write_bytes(b"%PDF-1.7\n")
    assert h.audit_file_format(ext_mis, declared_mime="application/pdf")["verdict"] == "EXTENSION_MISMATCH"
    assert h.audit_file_format(pdf_ok, declared_mime="image/png")["verdict"] == "MIME_MISMATCH"
    assert h.audit_file_format(ext_mis, declared_mime="text/plain")["verdict"] == "DUAL_LABEL_MISMATCH"

    assert h.audit_file_format(tmp_path / "missing.pdf")["verdict"] == "MISSING_FILE"
    sym_pdf = tmp_path / "link.pdf"
    sym_pdf.symlink_to(pdf_ok)
    assert h.audit_file_format(sym_pdf)["verdict"] == "SYMLINK_REJECTED"


# --- V7 & V8: Full-file polyglot, PDF active content, and post-trailer append protection ---
def test_v7_v8_full_file_polyglot_active_content_and_post_trailer_blocked(tmp_path: pathlib.Path) -> None:
    # Payload placed beyond byte 2048 (defeats legacy head-only fh.read(2048) scan)
    deep_xss = tmp_path / "deep_xss.pdf"
    deep_xss.write_bytes(b"%PDF-1.7\n" + b"%" + b"A" * 3000 + b"\n<SCRIPT>alert(1)</SCRIPT>\n%%EOF\n")
    r_xss = h.audit_file_format(deep_xss, declared_mime="application/pdf")
    assert r_xss["ok"] is False
    assert "POLYGLOT_PAYLOAD_DETECTED:HTML_SCRIPT_TAG" in r_xss["errors"]

    active_pdf = tmp_path / "active.pdf"
    active_pdf.write_bytes(b"%PDF-1.4\n1 0 obj<</OpenAction<</S/JavaScript/JS(1)>>>>endobj\n%%EOF\n")
    r_act = h.audit_file_format(active_pdf, declared_mime="application/pdf")
    assert r_act["ok"] is False
    assert "PDF_ACTIVE_CONTENT_DETECTED:OpenAction" in r_act["errors"]
    assert "PDF_ACTIVE_CONTENT_DETECTED:JavaScript" in r_act["errors"]

    pdf_tail = tmp_path / "tail.pdf"
    pdf_tail.write_bytes(b"%PDF-1.4\n1 0 obj<<>>endobj\n%%EOF\nCOVERT_TAIL")
    r_pt = h.audit_file_format(pdf_tail, declared_mime="application/pdf")
    assert r_pt["ok"] is False
    assert r_pt["verdict"] == "TRAILING_PAYLOAD_AFTER_EOF"

    png_tail = tmp_path / "tail.png"
    png_tail.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + b"\x00" * 16 + b"IEND\xaeB`\x82COVERT")
    r_png = h.audit_file_format(png_tail, declared_mime="image/png")
    assert r_png["ok"] is False
    assert r_png["verdict"] == "TRAILING_PAYLOAD_AFTER_IEND"

    jpg_tail = tmp_path / "tail.jpg"
    jpg_tail.write_bytes(b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9COVERT")
    r_jpg = h.audit_file_format(jpg_tail, declared_mime="image/jpeg")
    assert r_jpg["ok"] is False
    assert r_jpg["verdict"] == "TRAILING_PAYLOAD_AFTER_EOI"

    # strict_trailer=True rejects header-only truncated PDF without %%EOF
    no_eof = tmp_path / "no_eof.pdf"
    no_eof.write_bytes(b"%PDF-1.7\n1 0 obj<<>>endobj\n")
    r_strict = h.audit_file_format(no_eof, declared_mime="application/pdf", strict_trailer=True)
    assert r_strict["ok"] is False
    assert r_strict["verdict"] == "MISSING_EOF_TRAILER"

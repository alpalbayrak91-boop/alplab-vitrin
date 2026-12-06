"""Integration tests for Muhur v0.6.0 hardening (V1-V6) and anchor-bounded V4 symlink handling."""
from __future__ import annotations

import contextlib
import importlib
import io
import json
import pathlib
import sys

import pytest

ROOT_DIR = pathlib.Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import muhur  # noqa: E402
import muhur_v060_hardening as h  # noqa: E402


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        rc = muhur.main(argv)
    return rc, out_buf.getvalue(), err_buf.getvalue()


def test_v060_version_and_package_exports() -> None:
    assert muhur.VERSION == "0.7.0"
    pyproject_text = (ROOT_DIR / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "0.7.0"' in pyproject_text
    assert '"muhur_slsa_sarif"' in pyproject_text

    pkg = importlib.import_module("src")
    assert pkg.VERSION == "0.7.0"
    for sym in (
        "audit_file_format",
        "audit_inclusion_proof_v060",
        "format_jcs_number",
        "has_any_symlink_component",
        "is_canonical_rel_posix",
        "load_json_file_strict",
        "load_json_strict",
        "serialize_jcs_v060",
        "validate_canonical_leaf_entry_keys",
        "validate_leaf_entry_strict",
        "validate_proof_seal_triple",
    ):
        assert hasattr(pkg, sym), f"Missing v0.6.0 export in src/__init__.py: {sym}"


def test_a_prev_hash_none_with_forged_seal_sha256_rejected_api_and_cli(tmp_path: pathlib.Path) -> None:
    """(a) prev_hash=None + forged seal_sha256 must fail closed in verify_file_inclusion and CLI."""
    doc = tmp_path / "settlement_usd.json"
    doc.write_text('{"amount_usd": 500.0}\n', encoding="utf-8")
    manifest = muhur.seal_files(
        [doc],
        base_dir=tmp_path,
        is_id="IS-V060-V1-01",
        timestamp="2026-12-03T12:00:00Z",
    )
    proof = muhur.prove_file_inclusion(manifest, "settlement_usd.json")
    forged = dict(proof)
    forged["prev_hash"] = None
    forged["seal_sha256"] = "f" * 64

    rep = muhur.verify_file_inclusion(forged, file_path=doc)
    assert rep["ok"] is False
    assert "INCOMPLETE_SEAL_TRIPLE" in rep["errors"]

    proof_path = tmp_path / "forged.proof.json"
    proof_path.write_text(json.dumps(forged), encoding="utf-8")
    rc, out, _ = _run_cli(["verify-proof", str(proof_path), "--file", str(doc)])
    assert rc == 1
    cli_rep = json.loads(out)
    assert cli_rep["ok"] is False
    assert "INCOMPLETE_SEAL_TRIPLE" in cli_rep["errors"]


def test_b_real_symlink_attacks_rejected(tmp_path: pathlib.Path) -> None:
    """(b) Real symlink targets and symlinked subdirectories inside anchor must be rejected."""
    real_dir = tmp_path / "real_sub"
    real_dir.mkdir()
    real_file = real_dir / "secret.json"
    real_file.write_text('{"usd": 99.0}\n', encoding="utf-8")

    # 1. Direct file symlink rejected by has_any_symlink_component (with and without anchor)
    sym_file = tmp_path / "sym_file.json"
    sym_file.symlink_to(real_file)
    assert h.has_any_symlink_component(sym_file) is True
    assert h.has_any_symlink_component(sym_file, anchor=tmp_path) is True

    with pytest.raises(ValueError):
        muhur.seal_file(sym_file, is_id="IS-V060-SYM-1")

    # 2. Subdirectory symlink inside target_dir/anchor rejected
    sym_sub = tmp_path / "sym_sub"
    sym_sub.symlink_to(real_dir, target_is_directory=True)
    via_sub = sym_sub / "secret.json"
    assert h.has_any_symlink_component(via_sub, anchor=tmp_path) is True

    with pytest.raises(ValueError):
        muhur.seal_files([via_sub], is_id="IS-V060-SYM-2", base_dir=tmp_path)

    # 3. Inclusion proof verification rejects symlinked target file and symlinked subdir under anchor
    manifest = muhur.seal_files([real_file], is_id="IS-V060-SYM-3", base_dir=tmp_path)
    proof = muhur.prove_file_inclusion(manifest, "real_sub/secret.json")
    rep_file_sym = muhur.verify_file_inclusion(proof, file_path=sym_file)
    assert rep_file_sym["ok"] is False
    assert rep_file_sym["file_status"] == "SYMLINK_REJECTED"

    rep_sub_sym = muhur.verify_file_inclusion(proof, file_path=via_sub, anchor=tmp_path)
    assert rep_sub_sym["ok"] is False
    assert rep_sub_sym["file_status"] == "SYMLINK_REJECTED"


def test_c_normal_file_under_symlinked_parent_root_accepted(tmp_path: pathlib.Path) -> None:
    """(c) Normal files under a symlinked parent root (like /home/alp/agent-hub) must be accepted."""
    workspace_root = tmp_path / "workspace" / "agent-hub"
    project_dir = workspace_root / "projects" / "case_01"
    project_dir.mkdir(parents=True)
    normal_file = project_dir / "invoice.json"
    normal_file.write_text('{"total_usd": 420.5}\n', encoding="utf-8")

    # Emulate /home/alp/agent-hub -> /home/alp/workspace/agent-hub
    symlinked_root = tmp_path / "agent-hub"
    symlinked_root.symlink_to(workspace_root, target_is_directory=True)

    via_parent_symlink_dir = symlinked_root / "projects" / "case_01"
    via_parent_symlink_file = via_parent_symlink_dir / "invoice.json"

    # Anchor-free absolute call and anchor-bounded calls must NOT false-positive on parent root symlink
    assert h.has_any_symlink_component(via_parent_symlink_file) is False
    assert h.has_any_symlink_component(via_parent_symlink_file, anchor=via_parent_symlink_dir) is False
    assert h.has_any_symlink_component(via_parent_symlink_file, anchor=project_dir) is False
    assert h.load_json_file_strict(via_parent_symlink_file) == {"total_usd": 420.5}

    # Full seal -> verify -> prove -> verify-proof workflow via symlinked parent root path
    manifest_path = via_parent_symlink_dir / "invoice.muhur.json"
    proof_path = via_parent_symlink_dir / "invoice.proof.json"

    rc_seal, _, err_seal = _run_cli([
        "seal",
        str(via_parent_symlink_file),
        "--is-id",
        "IS-V060-PARENT-SYM-01",
        "--base-dir",
        str(via_parent_symlink_dir),
        "-o",
        str(manifest_path),
    ])
    assert rc_seal == 0, err_seal

    rc_ver, out_ver, err_ver = _run_cli(["verify", str(manifest_path)])
    assert rc_ver == 0, err_ver
    assert json.loads(out_ver)["ok"] is True

    rc_prove, _, err_prove = _run_cli(["prove", str(manifest_path), "invoice.json", "-o", str(proof_path)])
    assert rc_prove == 0, err_prove

    rc_vp, out_vp, err_vp = _run_cli(["verify-proof", str(proof_path), "--file", str(via_parent_symlink_file)])
    assert rc_vp == 0, err_vp
    assert json.loads(out_vp)["ok"] is True

    # Yet a real symlink INSIDE the symlinked parent root must still be rejected!
    inner_sym = via_parent_symlink_dir / "evil_link.json"
    inner_sym.symlink_to(normal_file)
    assert h.has_any_symlink_component(inner_sym, anchor=via_parent_symlink_dir) is True
    assert h.has_any_symlink_component(inner_sym, anchor=project_dir) is True
    rc_bad, _, _ = _run_cli([
        "seal",
        str(inner_sym),
        "--is-id",
        "IS-V060-EVIL-01",
        "--base-dir",
        str(via_parent_symlink_dir),
    ])
    assert rc_bad == 2


def test_v2_v3_v5_v6_integrated_in_main_api_and_cli(tmp_path: pathlib.Path) -> None:
    """Verify V2, V3, V5, V6 and audit-format are wired into muhur.py API and CLI."""
    # V6: ES6 Number::toString via muhur.canonical_bytes
    assert muhur.canonical_bytes({"x": 1.0, "y": 1e20, "z": 1e-6}) == b'{"x":1,"y":100000000000000000000,"z":0.000001}'

    # V3: Duplicate JSON keys rejected by CLI verify
    dup_manifest = tmp_path / "dup.muhur.json"
    dup_manifest.write_text('{"is_id": "A", "is_id": "B"}', encoding="utf-8")
    rc_dup, _, err_dup = _run_cli(["verify", str(dup_manifest)])
    assert rc_dup == 2
    assert "INVALID_DUPLICATE_JSON_KEY" in err_dup

    # V2 + V5: Extra unhashed key or non-canonical POSIX path rejected in verify_file_inclusion
    doc = tmp_path / "ok.txt"
    doc.write_text("clean\n", encoding="utf-8")
    manifest = muhur.seal_files([doc], is_id="IS-V060-V5", base_dir=tmp_path)
    proof = muhur.prove_file_inclusion(manifest, "ok.txt")
    smuggled = dict(proof, entry={**proof["entry"], "forged_extra": "admin"})
    rep_v5 = muhur.verify_file_inclusion(smuggled, file_path=doc)
    assert rep_v5["ok"] is False
    assert "NON_CANONICAL_ENTRY_KEYS" in rep_v5["errors"]

    # DR-KONU-MUH-18 CLI audit-format smoke
    pdf = tmp_path / "doc.pdf"
    pdf.write_bytes(b"%PDF-1.7\n")
    rc_fmt, out_fmt, _ = _run_cli(["audit-format", str(pdf), "--mime", "application/pdf"])
    assert rc_fmt == 0
    assert json.loads(out_fmt)["verdict"] == "OK"


def test_d_zero_chr36_kural3_across_muhur_package() -> None:
    """(d) KURAL-3: chr(36) count must be strictly 0 across Muhur source, tests, and metadata."""
    targets = [
        ROOT_DIR / "pyproject.toml",
        SRC_DIR / "__init__.py",
        SRC_DIR / "muhur.py",
        SRC_DIR / "muhur_v060_hardening.py",
        ROOT_DIR / "tests" / "test_muhur.py",
        ROOT_DIR / "tests" / "test_muhur_v060_hardening.py",
        pathlib.Path(__file__),
    ]
    dollar = chr(36)
    for target in targets:
        content = target.read_text(encoding="utf-8")
        assert content.count(dollar) == 0, f"KURAL-3 violation: chr(36) found in {target}"

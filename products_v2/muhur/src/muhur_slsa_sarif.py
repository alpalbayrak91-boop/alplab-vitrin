#!/usr/bin/env python3
"""Muhur v0.6.1 SLSA v1.0 / in-toto Statement v1 Provenance & SARIF v2.1.0 Supply-Chain Auditor.

Extends Muhur v0.6.0 (RFC 8785 JCS + RFC 6962 Merkle proofs + archive payload hardening) with:
  1. in-toto Statement v1 (https://in-toto.io/Statement/v1) + SLSA Provenance v1.0
     (https://slsa.dev/provenance/v1) generation binding per-artifact SHA-256 digests,
     byte sizes, RFC 6962 Merkle Root + detached inclusion proofs, and ZIP/archive audits.
  2. Fail-closed verification (hardened MUH-SEC-05..08) catching duplicate JSON keys,
     KURAL-3 chr(36) leaks, non-finite/malformed payloads, statement JCS tamper,
     Merkle root/proof tamper, duplicate/missing subject entries, forged annotations,
     resolvedDependencies drift, archive_audits stripping, byproduct mismatch, and
     pre-decompression ZIP safety anomalies (zip-bomb ratio/total-size/member-count,
     Unix symlink-in-ZIP, zip-slip/NUL, encryption, duplicate ZIP entries, CRC-32).
  3. OASIS SARIF v2.1.0 compliant audit report export (with zero chr(36) characters,
     placing schema_uri in top-level SARIF properties per OASIS SARIF v2.1.0 Section 3.13.3).

Zero external runtime dependencies (Python 3.11+ stdlib), 0 chr(36) (USD-only).
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import pathlib
import posixpath
import stat
import struct
import sys
import urllib.parse
import zipfile
import zlib
from typing import Any, Sequence

try:
    from . import muhur
except ImportError:
    import muhur  # type: ignore[no-redef]

SLSA_SARIF_VERSION = "0.7.0"
IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
SLSA_PROVENANCE_V1_TYPE = "https://slsa.dev/provenance/v1"
MUHUR_BUILD_TYPE = "https://alplab.org/muhur/slsa-merkle-release/v1"
DEFAULT_BUILDER_ID = "https://github.com/alpalbayrak91-boop/muhur"
SARIF_V210_VERSION = "2.1.0"
SARIF_V210_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
MAX_ZIP_BOMB_RATIO = 100.0
ZIP_BOMB_MIN_UNCOMPRESSED_BYTES = 1_048_576
MAX_ZIP_MEMBERS = 4096
MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES = 256 * 1024 * 1024  # 256 MiB

SARIF_RULES: tuple[dict[str, Any], ...] = (
    {
        "id": "MUH-SLSA-001",
        "name": "StatementSchemaAndEnvelope",
        "shortDescription": {"text": "in-toto Statement v1 and SLSA Provenance v1.0 envelope integrity"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "MUH-SLSA-002",
        "name": "CanonicalJcsDigestIntegrity",
        "shortDescription": {"text": "RFC 8785 JCS canonical statement digest and duplicate-key rejection"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "MUH-SLSA-003",
        "name": "MerkleManifestAndByproductBinding",
        "shortDescription": {"text": "RFC 6962 Merkle root, manifest_sha256, resolvedDependencies, and SLSA byproduct binding"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "MUH-SLSA-004",
        "name": "SubjectInclusionProofParity",
        "shortDescription": {"text": "1-to-1 unique subject digest/annotation parity and RFC 6962 detached inclusion proof verification"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "MUH-SLSA-005",
        "name": "ArchiveFormatAndPayloadSafety",
        "shortDescription": {"text": "ZIP/archive pre-decompression bomb/symlink/CRC-32/zip-slip/encryption/duplicate-member and format safety"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "MUH-SLSA-006",
        "name": "UsdOnlyCurrencyAndZeroChr36Policy",
        "shortDescription": {"text": "USD-only policy with zero chr(36) characters across provenance payloads"},
        "defaultConfiguration": {"level": "error"},
    },
)


def audit_release_artifact(
    path: str | pathlib.Path,
    *,
    rel_path: str | None = None,
    follow_symlinks: bool = False,
    anchor: str | pathlib.Path | None = None,
    max_zip_members: int = MAX_ZIP_MEMBERS,
    max_zip_total_uncompressed_bytes: int = MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES,
) -> dict[str, Any]:
    """Audit a release artifact: pre-decompression hardened ZIP audit for .zip, or Muhur format audit otherwise."""
    p = pathlib.Path(path)
    label = rel_path or p.name
    if anchor is not None:
        try:
            p.resolve().relative_to(pathlib.Path(anchor).resolve())
        except ValueError:
            return {
                "ok": False,
                "path": label,
                "detected_format": None,
                "member_count": 0,
                "verdict": "OUTSIDE_ANCHOR",
                "errors": ["OUTSIDE_ANCHOR"],
            }
    if not follow_symlinks and muhur.has_any_symlink_component(p, anchor=anchor):
        return {
            "ok": False,
            "path": label,
            "detected_format": None,
            "member_count": 0,
            "verdict": "SYMLINK_REJECTED",
            "errors": ["SYMLINK_REJECTED"],
        }
    if not p.exists() or not p.is_file():
        return {
            "ok": False,
            "path": label,
            "detected_format": None,
            "member_count": 0,
            "verdict": "MISSING_FILE",
            "errors": ["MISSING_FILE"],
        }

    if p.suffix.lower() == ".zip":
        errors: list[str] = []
        member_count = 0
        try:
            with p.open("rb") as fh:
                magic = fh.read(4)
            if magic not in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
                errors.append("INVALID_ZIP_MAGIC")
            with zipfile.ZipFile(p, "r") as zf:
                # MUH-SEC-05: Inspect central directory metadata BEFORE zf.testzip()
                # so zip bombs, excessive member counts, and encrypted entries fail closed
                # without decompressing untrusted payloads into memory.
                infos = zf.infolist()
                member_count = len(infos)
                unsafe_to_decompress = False
                if member_count > max_zip_members:
                    errors.append(f"ZIP_TOO_MANY_MEMBERS:{member_count}")
                    unsafe_to_decompress = True
                seen_names: set[str] = set()
                seen_norm_names: set[str] = set()
                total_uncompressed = 0
                for info in infos:
                    name = info.filename
                    stripped_name = name.rstrip("/")
                    norm_name = posixpath.normpath(stripped_name) if stripped_name else name
                    if name in seen_names or norm_name in seen_norm_names:
                        errors.append(f"ZIP_DUPLICATE_MEMBER:{name}")
                    seen_names.add(name)
                    seen_norm_names.add(norm_name)
                    if "\x00" in name or "\\" in name or name.startswith("/") or (len(name) >= 2 and name[1] == ":"):
                        errors.append(f"ZIP_SLIP_PATH:{name}")
                    parts = [seg for seg in name.split("/") if seg]
                    if ".." in parts:
                        errors.append(f"ZIP_SLIP_TRAVERSAL:{name}")
                    unix_mode = (info.external_attr >> 16) & 0o170000
                    if stat.S_ISLNK(unix_mode):
                        errors.append(f"ZIP_SYMLINK_MEMBER:{name}")
                    if info.flag_bits & 0x1:
                        errors.append(f"ZIP_ENCRYPTED_MEMBER:{name}")
                        unsafe_to_decompress = True
                    if not (info.flag_bits & 0x08):
                        with p.open("rb") as lfh:
                            lfh.seek(info.header_offset)
                            lh_bytes = lfh.read(30)
                        if len(lh_bytes) == 30 and lh_bytes[:4] == b"PK":
                            _lh_crc, lh_comp, lh_uncomp = struct.unpack_from("<III", lh_bytes, 14)
                            if lh_uncomp != 0xFFFFFFFF and lh_uncomp != info.file_size:
                                errors.append(f"ZIP_SIZE_MISMATCH:{name}")
                                unsafe_to_decompress = True
                            elif lh_comp != 0xFFFFFFFF and lh_comp != info.compress_size:
                                errors.append(f"ZIP_SIZE_MISMATCH:{name}")
                                unsafe_to_decompress = True
                    total_uncompressed += max(0, int(info.file_size))
                    if info.file_size >= ZIP_BOMB_MIN_UNCOMPRESSED_BYTES:
                        ratio = info.file_size / max(info.compress_size, 1)
                        if ratio > MAX_ZIP_BOMB_RATIO:
                            errors.append(f"ZIP_BOMB_RATIO:{name}:{ratio:.1f}")
                            unsafe_to_decompress = True
                if total_uncompressed > max_zip_total_uncompressed_bytes:
                    errors.append(f"ZIP_TOTAL_SIZE_EXCEEDED:{total_uncompressed}")
                    unsafe_to_decompress = True
                if not unsafe_to_decompress:
                    # MUH-RT-01: Stream-verify each member with strict byte/ratio/total caps
                    # so forged Central Directory file_size cannot bypass zip-bomb limits.
                    actual_total_uncompressed = 0
                    for info in infos:
                        if info.is_dir():
                            continue
                        member_bytes = 0
                        crc_val = 0
                        aborted_member = False
                        try:
                            with zf.open(info, "r") as zmember:
                                while True:
                                    chunk = zmember.read(65536)
                                    if not chunk:
                                        break
                                    member_bytes += len(chunk)
                                    actual_total_uncompressed += len(chunk)
                                    crc_val = zlib.crc32(chunk, crc_val)
                                    if member_bytes > info.file_size:
                                        errors.append(f"ZIP_SIZE_MISMATCH:{info.filename}")
                                        aborted_member = True
                                        break
                                    if actual_total_uncompressed > max_zip_total_uncompressed_bytes:
                                        errors.append(f"ZIP_TOTAL_SIZE_EXCEEDED:{actual_total_uncompressed}")
                                        aborted_member = True
                                        break
                                    if member_bytes >= ZIP_BOMB_MIN_UNCOMPRESSED_BYTES:
                                        actual_ratio = member_bytes / max(info.compress_size, 1)
                                        if actual_ratio > MAX_ZIP_BOMB_RATIO:
                                            errors.append(f"ZIP_BOMB_RATIO:{info.filename}:{actual_ratio:.1f}")
                                            aborted_member = True
                                            break
                                decomp = getattr(zmember, "_decompressor", None)
                                if not aborted_member and decomp is not None and (not decomp.eof or bool(decomp.unconsumed_tail)):
                                    errors.append(f"ZIP_SIZE_MISMATCH:{info.filename}")
                                    aborted_member = True
                            if not aborted_member:
                                if member_bytes != info.file_size:
                                    errors.append(f"ZIP_SIZE_MISMATCH:{info.filename}")
                                elif (crc_val & 0xFFFFFFFF) != (info.CRC & 0xFFFFFFFF):
                                    errors.append(f"ZIP_CRC_CORRUPT:{info.filename}")
                        except (zipfile.BadZipFile, zlib.error, RuntimeError):
                            errors.append(f"ZIP_CRC_CORRUPT:{info.filename}")
                        if actual_total_uncompressed > max_zip_total_uncompressed_bytes:
                            break
        except zipfile.BadZipFile:
            errors.append("BAD_ZIP_FILE")
        except Exception as exc:
            errors.append(f"ZIP_AUDIT_ERROR:{type(exc).__name__}")

        return {
            "ok": len(errors) == 0,
            "path": label,
            "detected_format": "ZIP" if "INVALID_ZIP_MAGIC" not in errors and "BAD_ZIP_FILE" not in errors else None,
            "member_count": member_count,
            "verdict": "ZIP_VERIFIED_CLEAN" if not errors else errors[0],
            "errors": errors,
        }

    raw_audit = muhur.audit_file_format(p, follow_symlinks=follow_symlinks, anchor=anchor)
    return {
        "ok": bool(raw_audit.get("ok")),
        "path": label,
        "detected_format": raw_audit.get("detected_format"),
        "member_count": 1,
        "verdict": raw_audit.get("verdict"),
        "errors": list(raw_audit.get("errors", [])),
    }


def _statement_core_for_jcs(statement: dict[str, Any]) -> dict[str, Any]:
    """Return a deep copy of statement without the self-referential statement_jcs_sha256 field."""
    core = copy.deepcopy(statement)
    pred = core.get("predicate")
    if isinstance(pred, dict):
        ev = pred.get("muhurEvidence")
        if isinstance(ev, dict):
            ev.pop("statement_jcs_sha256", None)
    return core


def compute_statement_jcs_sha256(statement: dict[str, Any]) -> str:
    """Compute SHA-256 over the RFC 8785 JCS canonical serialization of the statement core."""
    core = _statement_core_for_jcs(statement)
    canonical = muhur.serialize_jcs_v060(core).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def build_slsa_merkle_statement(
    paths: Sequence[str | pathlib.Path],
    *,
    is_id: str,
    base_dir: str | pathlib.Path | None = None,
    builder_id: str = DEFAULT_BUILDER_ID,
    timestamp: str | None = None,
    invocation_id: str | None = None,
    metadata: dict[str, Any] | None = None,
    audit_archives: bool = True,
    follow_symlinks: bool = False,
) -> dict[str, Any]:
    """Seal artifacts with Muhur RFC 6962/8785 and wrap them in an in-toto SLSA v1.0 Statement."""
    if not paths:
        raise ValueError("At least one artifact path is required.")
    resolved_base = pathlib.Path(base_dir).resolve() if base_dir is not None else pathlib.Path.cwd().resolve()
    ts = timestamp if timestamp is not None else muhur.utc_now_iso()

    manifest = muhur.seal_files(
        paths,
        is_id=is_id,
        base_dir=resolved_base,
        timestamp=ts,
        metadata=metadata,
        follow_symlinks=follow_symlinks,
    )

    subjects: list[dict[str, Any]] = []
    inclusion_proofs: list[dict[str, Any]] = []
    archive_audits: dict[str, dict[str, Any]] = {}

    for idx, entry in enumerate(manifest["files"]):
        rel_path = entry["path"]
        proof = muhur.prove_file_inclusion(manifest, rel_path)
        inclusion_proofs.append(proof)

        audit_res: dict[str, Any] | None = None
        if audit_archives:
            abs_target = resolved_base / rel_path
            audit_res = audit_release_artifact(
                abs_target,
                rel_path=rel_path,
                follow_symlinks=follow_symlinks,
                anchor=resolved_base,
            )
            archive_audits[rel_path] = audit_res

        subjects.append(
            {
                "name": rel_path,
                "digest": {"sha256": entry["sha256"]},
                "annotations": {
                    "size_bytes": entry["size_bytes"],
                    "merkle_leaf_index": idx,
                    "format_audit_ok": (audit_res["ok"] if audit_res is not None else True),
                },
            }
        )

    inv_id = invocation_id or f"muhur-slsa-{is_id.strip()}-{manifest['manifest_sha256'][:12]}"
    statement: dict[str, Any] = {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": SLSA_PROVENANCE_V1_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": MUHUR_BUILD_TYPE,
                "externalParameters": {
                    "is_id": is_id.strip(),
                    "artifact_count": len(subjects),
                    "currency": "USD",
                    "cost_usd": "0.0000 USD",
                },
                "internalParameters": {
                    "muhur_version": muhur.VERSION,
                    "slsa_sarif_version": SLSA_SARIF_VERSION,
                    "manifest_schema_version": muhur.SCHEMA_VERSION,
                    "canonicalization": "RFC-8785-JCS",
                    "merkle_standard": "RFC-6962",
                },
                "resolvedDependencies": [
                    {
                        "uri": f"file://{entry['path']}",
                        "digest": {"sha256": entry["sha256"]},
                        "name": entry["path"],
                    }
                    for entry in manifest["files"]
                ],
            },
            "runDetails": {
                "builder": {
                    "id": builder_id,
                    "version": {
                        "muhur": muhur.VERSION,
                        "muhur_slsa_sarif": SLSA_SARIF_VERSION,
                    },
                },
                "metadata": {
                    "invocationId": inv_id,
                    "startedOn": ts,
                    "finishedOn": ts,
                },
                "byproducts": [
                    {
                        "name": "muhur_manifest",
                        "digest": {"sha256": manifest["manifest_sha256"]},
                    },
                    {
                        "name": "rfc6962_merkle_root",
                        "digest": {"sha256": manifest["merkle_root_sha256"]},
                    },
                ],
            },
            "muhurEvidence": {
                "manifest": manifest,
                "inclusion_proofs": inclusion_proofs,
                "archive_audits": archive_audits,
            },
        },
    }

    stmt_jcs_sha = compute_statement_jcs_sha256(statement)
    statement["predicate"]["muhurEvidence"]["statement_jcs_sha256"] = stmt_jcs_sha
    return statement


def _add_finding(
    findings: list[dict[str, str]],
    rule_id: str,
    artifact: str,
    message: str,
    level: str = "error",
) -> None:
    findings.append(
        {
            "rule_id": rule_id,
            "level": level,
            "artifact": artifact,
            "message": message,
        }
    )


def _fail_result(
    findings: list[dict[str, str]],
    *,
    checked_subjects: int = 0,
    checked_proofs: int = 0,
    merkle_root_sha256: str = "",
    manifest_sha256: str = "",
    statement_jcs_sha256: str = "",
) -> dict[str, Any]:
    return {
        "ok": False,
        "checked_subjects": checked_subjects,
        "checked_proofs": checked_proofs,
        "merkle_root_sha256": merkle_root_sha256,
        "manifest_sha256": manifest_sha256,
        "statement_jcs_sha256": statement_jcs_sha256,
        "findings": findings,
        "cost_usd": "0.0000 USD",
    }


def verify_slsa_merkle_statement(
    statement_or_json: dict[str, Any] | str,
    *,
    base_dir: str | pathlib.Path | None = None,
    check_disk_files: bool = False,
    audit_disk_archives: bool = False,
    require_archive_audits: bool = True,
) -> dict[str, Any]:
    """Fail-closed verifier for Muhur in-toto SLSA v1.0 + RFC 6962 Merkle provenance statements."""
    findings: list[dict[str, str]] = []

    if isinstance(statement_or_json, str):
        if chr(36) in statement_or_json:
            _add_finding(findings, "MUH-SLSA-006", "statement.json", "Forbidden chr(36) found in JSON text.")
        try:
            statement = muhur.load_json_strict(statement_or_json)
        except Exception as exc:
            _add_finding(findings, "MUH-SLSA-002", "statement.json", f"Strict JSON parse failed: {exc}")
            return _fail_result(findings)
    elif isinstance(statement_or_json, dict):
        statement = statement_or_json
        try:
            raw_jcs = muhur.serialize_jcs_v060(statement)
        except (TypeError, ValueError) as exc:
            _add_finding(findings, "MUH-SLSA-002", "statement.json", f"JCS serialization failed: {exc}")
            return _fail_result(findings)
        if chr(36) in raw_jcs:
            _add_finding(findings, "MUH-SLSA-006", "statement.json", "Forbidden chr(36) found in statement object.")
    else:
        _add_finding(findings, "MUH-SLSA-001", "statement.json", "Statement must be a dict or JSON string.")
        return _fail_result(findings)

    if not isinstance(statement, dict):
        _add_finding(findings, "MUH-SLSA-001", "statement.json", "Top-level statement must be a JSON object.")
        return _fail_result(findings)

    if statement.get("_type") != IN_TOTO_STATEMENT_TYPE:
        _add_finding(findings, "MUH-SLSA-001", "statement.json", f"Invalid _type: {statement.get('_type')}")
    if statement.get("predicateType") != SLSA_PROVENANCE_V1_TYPE:
        _add_finding(
            findings,
            "MUH-SLSA-001",
            "statement.json",
            f"Invalid predicateType: {statement.get('predicateType')}",
        )

    predicate = statement.get("predicate")
    subjects = statement.get("subject")
    if not isinstance(predicate, dict) or not isinstance(subjects, list) or not subjects:
        _add_finding(findings, "MUH-SLSA-001", "statement.json", "Missing or malformed predicate/subject list.")
        return _fail_result(findings)

    build_def = predicate.get("buildDefinition")
    if not isinstance(build_def, dict) or build_def.get("buildType") != MUHUR_BUILD_TYPE:
        _add_finding(findings, "MUH-SLSA-001", "statement.json", "Invalid or missing buildDefinition.buildType.")

    evidence = predicate.get("muhurEvidence")
    if not isinstance(evidence, dict):
        _add_finding(findings, "MUH-SLSA-001", "statement.json", "Missing predicate.muhurEvidence.")
        return _fail_result(findings)

    recorded_jcs = evidence.get("statement_jcs_sha256", "")
    try:
        computed_jcs = compute_statement_jcs_sha256(statement)
    except (TypeError, ValueError) as exc:
        _add_finding(findings, "MUH-SLSA-002", "statement.json", f"Canonical statement digest failed: {exc}")
        return _fail_result(findings)
    if not isinstance(recorded_jcs, str) or recorded_jcs != computed_jcs:
        _add_finding(
            findings,
            "MUH-SLSA-002",
            "statement.json",
            f"statement_jcs_sha256 mismatch: recorded={recorded_jcs} computed={computed_jcs}",
        )

    manifest = evidence.get("manifest")
    if not isinstance(manifest, dict):
        _add_finding(findings, "MUH-SLSA-003", "statement.json", "Missing embedded muhur manifest.")
        return _fail_result(findings, statement_jcs_sha256=computed_jcs)

    resolved_base = pathlib.Path(base_dir).resolve() if base_dir is not None else pathlib.Path.cwd().resolve()
    manifest_check = muhur.verify_manifest(
        manifest,
        base_dir=resolved_base,
        verify_disk_files=check_disk_files,
    )
    if not manifest_check.get("ok"):
        _add_finding(
            findings,
            "MUH-SLSA-003",
            "muhur_manifest",
            f"Manifest verification failed: {manifest_check.get('errors')}",
        )

    # MUH-SEC-08: Fail closed on malformed runDetails / byproducts instead of raising AttributeError
    run_details = predicate.get("runDetails")
    if not isinstance(run_details, dict):
        _add_finding(findings, "MUH-SLSA-001", "statement.json", "Missing or malformed predicate.runDetails.")
        byproducts: list[Any] = []
    else:
        raw_bp = run_details.get("byproducts")
        if not isinstance(raw_bp, list):
            _add_finding(findings, "MUH-SLSA-003", "statement.json", "Missing or malformed runDetails.byproducts.")
            byproducts = []
        else:
            byproducts = raw_bp

    bp_map: dict[str, Any] = {}
    for bp in byproducts:
        if not isinstance(bp, dict) or not isinstance(bp.get("digest"), dict):
            _add_finding(findings, "MUH-SLSA-003", "runDetails.byproducts", "Malformed byproduct entry in runDetails.byproducts.")
            continue
        bp_name = bp.get("name")
        if not isinstance(bp_name, str) or not bp_name:
            _add_finding(findings, "MUH-SLSA-003", "runDetails.byproducts", "Byproduct name must be a non-empty string.")
            continue
        if bp_name in bp_map:
            _add_finding(findings, "MUH-SLSA-003", bp_name, f"Duplicate SLSA byproduct '{bp_name}'.")
            continue
        bp_map[bp_name] = bp["digest"].get("sha256")
    for extra_bp in sorted(set(bp_map.keys()) - {"muhur_manifest", "rfc6962_merkle_root"}):
        _add_finding(findings, "MUH-SLSA-003", extra_bp, f"Unexpected SLSA byproduct '{extra_bp}'.")
    if bp_map.get("muhur_manifest") != manifest.get("manifest_sha256"):
        _add_finding(findings, "MUH-SLSA-003", "muhur_manifest", "SLSA byproduct muhur_manifest digest mismatch.")
    if bp_map.get("rfc6962_merkle_root") != manifest.get("merkle_root_sha256"):
        _add_finding(
            findings,
            "MUH-SLSA-003",
            "rfc6962_merkle_root",
            "SLSA byproduct rfc6962_merkle_root digest mismatch.",
        )

    manifest_files = manifest.get("files", [])
    if not isinstance(manifest_files, list):
        _add_finding(findings, "MUH-SLSA-003", "muhur_manifest", "Malformed manifest.files list.")
        manifest_files = []

    manifest_by_path: dict[str, dict[str, Any]] = {}
    manifest_index_by_path: dict[str, int] = {}
    for idx, f_entry in enumerate(manifest_files):
        if isinstance(f_entry, dict) and isinstance(f_entry.get("path"), str):
            f_path = f_entry["path"]
            manifest_by_path[f_path] = f_entry
            manifest_index_by_path[f_path] = idx

    # MUH-RT-05: Validate buildDefinition.externalParameters against manifest & USD-only policy
    if isinstance(build_def, dict):
        ext_params = build_def.get("externalParameters")
        if not isinstance(ext_params, dict):
            _add_finding(findings, "MUH-SLSA-001", "externalParameters", "Missing or malformed buildDefinition.externalParameters.")
        else:
            if ext_params.get("is_id") != manifest.get("is_id"):
                _add_finding(findings, "MUH-SLSA-001", "externalParameters", "externalParameters.is_id mismatch with manifest.")
            art_cnt = ext_params.get("artifact_count")
            if isinstance(art_cnt, bool) or art_cnt != len(manifest_by_path):
                _add_finding(findings, "MUH-SLSA-001", "externalParameters", "externalParameters.artifact_count mismatch with manifest.")
            if ext_params.get("currency") != "USD":
                _add_finding(findings, "MUH-SLSA-006", "externalParameters", "externalParameters.currency must be 'USD'.")
            cost_val = ext_params.get("cost_usd")
            if not isinstance(cost_val, str) or not cost_val.endswith("USD") or chr(36) in cost_val:
                _add_finding(findings, "MUH-SLSA-006", "externalParameters", "externalParameters.cost_usd must be a USD-only string.")

    # MUH-SEC-07: Enforce 1-to-1 resolvedDependencies parity with manifest files
    if isinstance(build_def, dict):
        res_deps = build_def.get("resolvedDependencies")
        if not isinstance(res_deps, list) or len(res_deps) != len(manifest_by_path):
            _add_finding(
                findings,
                "MUH-SLSA-003",
                "resolvedDependencies",
                "buildDefinition.resolvedDependencies missing or count mismatch with manifest.",
            )
        else:
            seen_dep_names: set[str] = set()
            for dep in res_deps:
                if not isinstance(dep, dict):
                    _add_finding(findings, "MUH-SLSA-003", "resolvedDependencies", "Malformed resolvedDependency entry.")
                    continue
                d_name = dep.get("name")
                d_uri = dep.get("uri")
                d_sha = dep.get("digest", {}).get("sha256") if isinstance(dep.get("digest"), dict) else None
                if not isinstance(d_name, str) or d_name not in manifest_by_path:
                    _add_finding(findings, "MUH-SLSA-003", str(d_name), f"resolvedDependency '{d_name}' not in manifest.")
                    continue
                if d_name in seen_dep_names:
                    _add_finding(findings, "MUH-SLSA-003", d_name, f"Duplicate resolvedDependency for '{d_name}'.")
                    continue
                seen_dep_names.add(d_name)
                m_entry = manifest_by_path[d_name]
                if d_sha != m_entry.get("sha256"):
                    _add_finding(findings, "MUH-SLSA-003", d_name, f"resolvedDependency SHA-256 mismatch for '{d_name}'.")
                if d_uri != f"file://{d_name}":
                    _add_finding(findings, "MUH-SLSA-003", d_name, f"resolvedDependency URI mismatch for '{d_name}'.")
            for missing_dep in sorted(set(manifest_by_path.keys()) - seen_dep_names):
                _add_finding(
                    findings,
                    "MUH-SLSA-003",
                    missing_dep,
                    f"Manifest artifact '{missing_dep}' missing from resolvedDependencies.",
                )

    # MUH-SEC-06: Enforce unique 1-to-1 subjects + merkle_leaf_index + format_audit_ok annotations
    if len(subjects) != len(manifest_by_path):
        _add_finding(
            findings,
            "MUH-SLSA-004",
            "statement.json",
            f"Subject count ({len(subjects)}) != manifest file count ({len(manifest_by_path)}).",
        )

    checked_subjects = 0
    seen_subject_names: set[str] = set()
    for subj in subjects:
        if not isinstance(subj, dict):
            _add_finding(findings, "MUH-SLSA-004", "statement.json", "Malformed subject entry.")
            continue
        name = subj.get("name", "")
        digest_sha = subj.get("digest", {}).get("sha256", "") if isinstance(subj.get("digest"), dict) else ""
        ann = subj.get("annotations")
        if not isinstance(name, str) or name not in manifest_by_path:
            _add_finding(findings, "MUH-SLSA-004", str(name), f"Subject '{name}' missing from manifest.")
            continue
        if name in seen_subject_names:
            _add_finding(findings, "MUH-SLSA-004", name, f"Duplicate subject entry for '{name}'.")
            continue
        seen_subject_names.add(name)
        m_entry = manifest_by_path[name]
        if digest_sha != m_entry.get("sha256"):
            _add_finding(findings, "MUH-SLSA-004", name, f"Subject SHA-256 mismatch for '{name}'.")
        if not isinstance(ann, dict):
            _add_finding(findings, "MUH-SLSA-004", name, f"Subject annotations missing for '{name}'.")
        else:
            subj_size = ann.get("size_bytes")
            if isinstance(subj_size, bool) or subj_size != m_entry.get("size_bytes"):
                _add_finding(findings, "MUH-SLSA-004", name, f"Subject byte count mismatch for '{name}'.")
            expected_idx = manifest_index_by_path[name]
            leaf_idx = ann.get("merkle_leaf_index")
            if isinstance(leaf_idx, bool) or leaf_idx != expected_idx:
                _add_finding(
                    findings,
                    "MUH-SLSA-004",
                    name,
                    f"Subject merkle_leaf_index mismatch for '{name}': got {leaf_idx}, expected {expected_idx}.",
                )
            if ann.get("format_audit_ok") is not True:
                _add_finding(
                    findings,
                    "MUH-SLSA-005",
                    name,
                    f"Subject format_audit_ok is not True for '{name}'.",
                )
        checked_subjects += 1

    missing_subjects = set(manifest_by_path.keys()) - seen_subject_names
    for ms in sorted(missing_subjects):
        _add_finding(findings, "MUH-SLSA-004", ms, f"Manifest artifact '{ms}' missing from statement subjects.")

    proofs = evidence.get("inclusion_proofs", [])
    if not isinstance(proofs, list) or len(proofs) != len(manifest_by_path):
        _add_finding(
            findings,
            "MUH-SLSA-004",
            "inclusion_proofs",
            f"Inclusion proof count ({len(proofs) if isinstance(proofs, list) else -1}) != manifest file count ({len(manifest_by_path)}).",
        )
    checked_proofs = 0
    seen_proof_paths: set[str] = set()
    if isinstance(proofs, list):
        for proof in proofs:
            if not isinstance(proof, dict):
                _add_finding(findings, "MUH-SLSA-004", "inclusion_proofs", "Malformed inclusion proof object.")
                continue
            entry_obj = proof.get("entry")
            if not isinstance(entry_obj, dict) or not isinstance(entry_obj.get("path"), str):
                _add_finding(findings, "MUH-SLSA-004", "inclusion_proofs", "Malformed inclusion proof entry object.")
                continue
            target_name = entry_obj["path"]
            if target_name in seen_proof_paths:
                _add_finding(findings, "MUH-SLSA-004", target_name, f"Duplicate inclusion proof for '{target_name}'.")
                continue
            seen_proof_paths.add(target_name)
            if target_name in manifest_index_by_path:
                p_idx = proof.get("leaf_index", proof.get("index"))
                if p_idx is not None and (isinstance(p_idx, bool) or p_idx != manifest_index_by_path[target_name]):
                    _add_finding(
                        findings,
                        "MUH-SLSA-004",
                        target_name,
                        f"Inclusion proof leaf_index mismatch for '{target_name}'.",
                    )
            if (
                proof.get("merkle_root_sha256") != manifest.get("merkle_root_sha256")
                or proof.get("manifest_sha256") != manifest.get("manifest_sha256")
                or proof.get("prev_hash") != manifest.get("prev_hash")
                or proof.get("seal_sha256") != manifest.get("seal_sha256")
            ):
                _add_finding(
                    findings,
                    "MUH-SLSA-004",
                    target_name,
                    f"Inclusion proof root/manifest/seal mismatch for '{target_name}'.",
                )
            # MUH-SEC-08 + RED-01: Consistently bound disk checks to resolved_base
            disk_file_arg: pathlib.Path | None = None
            if check_disk_files:
                if not muhur.is_canonical_rel_posix(target_name):
                    _add_finding(
                        findings,
                        "MUH-SLSA-004",
                        target_name,
                        f"OUTSIDE_ANCHOR: non-canonical proof path '{target_name}'.",
                    )
                else:
                    cand = resolved_base / target_name
                    try:
                        cand.resolve().relative_to(resolved_base)
                        disk_file_arg = cand
                    except ValueError:
                        _add_finding(
                            findings,
                            "MUH-SLSA-004",
                            target_name,
                            f"OUTSIDE_ANCHOR: proof path escapes base_dir '{target_name}'.",
                        )
            p_res = muhur.verify_file_inclusion(
                proof,
                file_path=disk_file_arg,
                anchor=(resolved_base if disk_file_arg is not None else None),
            )
            if not p_res.get("ok"):
                _add_finding(
                    findings,
                    "MUH-SLSA-004",
                    target_name,
                    f"RFC 6962 inclusion proof failed for '{target_name}': {p_res.get('errors')}",
                )
            checked_proofs += 1

    missing_proofs = set(manifest_by_path.keys()) - seen_proof_paths
    for mp in sorted(missing_proofs):
        _add_finding(findings, "MUH-SLSA-004", mp, f"Missing RFC 6962 inclusion proof for '{mp}'.")

    # MUH-SEC-07: Fail closed on malformed, stripped, or partial archive_audits
    archive_audits = evidence.get("archive_audits")
    if not isinstance(archive_audits, dict):
        _add_finding(findings, "MUH-SLSA-005", "archive_audits", "predicate.muhurEvidence.archive_audits must be a dict.")
    else:
        if require_archive_audits or len(archive_audits) > 0:
            for rel_path in sorted(manifest_by_path.keys()):
                if rel_path not in archive_audits:
                    _add_finding(
                        findings,
                        "MUH-SLSA-005",
                        rel_path,
                        f"Missing recorded archive audit for '{rel_path}'.",
                    )
        for rel_path, a_res in archive_audits.items():
            if rel_path not in manifest_by_path:
                _add_finding(
                    findings,
                    "MUH-SLSA-005",
                    str(rel_path),
                    f"Unexpected archive audit entry '{rel_path}' not in manifest.",
                )
            if not isinstance(a_res, dict) or a_res.get("ok") is not True:
                _add_finding(
                    findings,
                    "MUH-SLSA-005",
                    str(rel_path),
                    f"Recorded archive audit failed for '{rel_path}': {a_res}",
                )
            else:
                # MUH-RT-05: Validate inner fields of recorded archive_audits entry
                if a_res.get("path") != rel_path:
                    _add_finding(
                        findings,
                        "MUH-SLSA-005",
                        str(rel_path),
                        f"Recorded archive audit path mismatch for '{rel_path}': got {a_res.get('path')}.",
                    )
                a_errs = a_res.get("errors")
                if not isinstance(a_errs, list) or len(a_errs) != 0:
                    _add_finding(
                        findings,
                        "MUH-SLSA-005",
                        str(rel_path),
                        f"Recorded archive audit has non-empty or malformed errors for '{rel_path}'.",
                    )
                a_cnt = a_res.get("member_count")
                if isinstance(a_cnt, bool) or not isinstance(a_cnt, int) or a_cnt < 0:
                    _add_finding(
                        findings,
                        "MUH-SLSA-005",
                        str(rel_path),
                        f"Recorded archive audit has invalid member_count for '{rel_path}'.",
                    )
                a_fmt = a_res.get("detected_format")
                if not isinstance(a_fmt, str) or not a_fmt:
                    _add_finding(
                        findings,
                        "MUH-SLSA-005",
                        str(rel_path),
                        f"Recorded archive audit missing detected_format for '{rel_path}'.",
                    )
                elif str(rel_path).lower().endswith(".zip") and a_fmt != "ZIP":
                    _add_finding(
                        findings,
                        "MUH-SLSA-005",
                        str(rel_path),
                        f"Recorded archive audit detected_format must be 'ZIP' for '{rel_path}'.",
                    )
                a_verdict = a_res.get("verdict")
                if a_verdict not in ("OK", "ZIP_VERIFIED_CLEAN"):
                    _add_finding(
                        findings,
                        "MUH-SLSA-005",
                        str(rel_path),
                        f"Recorded archive audit verdict is not clean for '{rel_path}': {a_verdict}.",
                    )

    if audit_disk_archives:
        for rel_path in sorted(manifest_by_path.keys()):
            if not muhur.is_canonical_rel_posix(rel_path):
                _add_finding(
                    findings,
                    "MUH-SLSA-005",
                    rel_path,
                    f"OUTSIDE_ANCHOR: non-canonical manifest path '{rel_path}'.",
                )
                continue
            cand_disk = resolved_base / rel_path
            try:
                cand_disk.resolve().relative_to(resolved_base)
            except ValueError:
                _add_finding(
                    findings,
                    "MUH-SLSA-005",
                    rel_path,
                    f"OUTSIDE_ANCHOR: manifest path escapes base_dir '{rel_path}'.",
                )
                continue
            live_audit = audit_release_artifact(
                cand_disk,
                rel_path=rel_path,
                anchor=resolved_base,
            )
            if not live_audit.get("ok"):
                _add_finding(
                    findings,
                    "MUH-SLSA-005",
                    rel_path,
                    f"Live disk archive audit failed for '{rel_path}': {live_audit.get('errors')}",
                )

    return {
        "ok": len(findings) == 0,
        "checked_subjects": checked_subjects,
        "checked_proofs": checked_proofs,
        "merkle_root_sha256": str(manifest.get("merkle_root_sha256", "")),
        "manifest_sha256": str(manifest.get("manifest_sha256", "")),
        "statement_jcs_sha256": computed_jcs,
        "findings": findings,
        "cost_usd": "0.0000 USD",
    }


def _sanitize_sarif_text(value: object) -> str:
    return str(value).replace(chr(36), "<CHR36>")


def _sanitize_sarif_uri(artifact: object) -> str:
    raw = str(artifact).replace("\x00", "").replace("\\", "/")
    segments = [seg for seg in raw.split("/") if seg not in ("", ".", "..")]
    cleaned = "/".join(segments) if segments else "invalid-artifact"
    return urllib.parse.quote(cleaned, safe="/._-~")


def build_sarif_v210_report(
    verification_result: dict[str, Any],
    *,
    tool_name: str = "Muhur-SLSA-Auditor",
    tool_version: str = SLSA_SARIF_VERSION,
) -> dict[str, Any]:
    """Export a verification result as an OASIS SARIF v2.1.0 report with 0 chr(36) characters."""
    results: list[dict[str, Any]] = []
    for finding in verification_result.get("findings", []):
        results.append(
            {
                "ruleId": _sanitize_sarif_text(finding["rule_id"]),
                "level": _sanitize_sarif_text(finding.get("level", "error")),
                "message": {"text": _sanitize_sarif_text(finding["message"])},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _sanitize_sarif_uri(finding["artifact"])}
                        }
                    }
                ],
            }
        )

    return {
        "version": SARIF_V210_VERSION,
        "properties": {
            "schema_uri": SARIF_V210_SCHEMA_URI,
            "zero_chr36_policy": True,
            "currency": "USD",
            "cost_usd": "0.0000 USD",
            "merkle_root_sha256": _sanitize_sarif_text(verification_result.get("merkle_root_sha256", "")),
            "statement_jcs_sha256": _sanitize_sarif_text(verification_result.get("statement_jcs_sha256", "")),
            "verification_ok": bool(verification_result.get("ok")),
            "checked_subjects": int(verification_result.get("checked_subjects", 0)),
            "checked_proofs": int(verification_result.get("checked_proofs", 0)),
        },
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": _sanitize_sarif_text(tool_name),
                        "version": _sanitize_sarif_text(tool_version),
                        "informationUri": DEFAULT_BUILDER_ID,
                        "rules": list(SARIF_RULES),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": bool(verification_result.get("ok")),
                    }
                ],
                "results": results,
            }
        ],
    }


def build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="muhur_slsa_sarif",
        description="Muhur SLSA v1.0 / in-toto Statement v1 & SARIF v2.1.0 auditor (0 chr(36), USD-only)",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_att = sub.add_parser("attest", help="Generate SLSA v1.0 + RFC 6962 provenance statement and optional SARIF report")
    p_att.add_argument("paths", nargs="+", help="Artifact paths relative to --base-dir")
    p_att.add_argument("--is-id", required=True, help="Work item identifier")
    p_att.add_argument("--base-dir", default=".", help="Base directory for relative artifact paths")
    p_att.add_argument("--timestamp", default=None, help="Fixed ISO-8601 UTC timestamp")
    p_att.add_argument("--out-statement", required=True, help="Output path for in-toto SLSA v1.0 JSON")
    p_att.add_argument("--out-sarif", default=None, help="Optional output path for SARIF v2.1.0 JSON")

    p_ver = sub.add_parser("verify", help="Verify an existing SLSA v1.0 + RFC 6962 provenance statement")
    p_ver.add_argument("statement", help="Path to statement JSON")
    p_ver.add_argument("--base-dir", default=".", help="Base directory for disk artifact verification")
    p_ver.add_argument("--check-disk", action="store_true", help="Re-hash and audit artifacts on disk")
    p_ver.add_argument("--out-sarif", default=None, help="Optional output path for SARIF v2.1.0 JSON")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_cli_parser().parse_args(argv)
    if args.cmd == "attest":
        base = pathlib.Path(args.base_dir).resolve()
        stmt = build_slsa_merkle_statement(
            args.paths,
            is_id=args.is_id,
            base_dir=base,
            timestamp=args.timestamp,
            audit_archives=True,
        )
        out_stmt = pathlib.Path(args.out_statement)
        out_stmt.parent.mkdir(parents=True, exist_ok=True)
        stmt_text = json.dumps(stmt, indent=2, ensure_ascii=False, sort_keys=False) + "\n"
        if chr(36) in stmt_text:
            raise ValueError("KURAL-3 chr(36) violation in generated statement")
        out_stmt.write_text(stmt_text, encoding="utf-8")

        ver = verify_slsa_merkle_statement(
            stmt_text,
            base_dir=base,
            check_disk_files=True,
            audit_disk_archives=True,
        )
        if args.out_sarif:
            sarif = build_sarif_v210_report(ver)
            sarif_text = json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"
            if chr(36) in sarif_text:
                raise ValueError("KURAL-3 chr(36) violation in generated SARIF")
            out_sarif = pathlib.Path(args.out_sarif)
            out_sarif.parent.mkdir(parents=True, exist_ok=True)
            out_sarif.write_text(sarif_text, encoding="utf-8")

        print(json.dumps(ver, indent=2, ensure_ascii=False))
        return 0 if ver["ok"] else 1

    if args.cmd == "verify":
        raw_text = pathlib.Path(args.statement).read_text(encoding="utf-8")
        ver = verify_slsa_merkle_statement(
            raw_text,
            base_dir=pathlib.Path(args.base_dir).resolve(),
            check_disk_files=bool(args.check_disk),
            audit_disk_archives=bool(args.check_disk),
        )
        if args.out_sarif:
            sarif = build_sarif_v210_report(ver)
            sarif_text = json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"
            if chr(36) in sarif_text:
                raise ValueError("KURAL-3 chr(36) violation in generated SARIF")
            out_sarif = pathlib.Path(args.out_sarif)
            out_sarif.parent.mkdir(parents=True, exist_ok=True)
            out_sarif.write_text(sarif_text, encoding="utf-8")
        print(json.dumps(ver, indent=2, ensure_ascii=False))
        return 0 if ver["ok"] else 1

    return 2


if __name__ == "__main__":
    sys.exit(main())

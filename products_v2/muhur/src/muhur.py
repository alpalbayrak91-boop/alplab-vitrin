"""Muhur v0.6.0: deterministic RFC 8785 JCS + RFC 6962 Merkle (inclusion & consistency) + SHA-256 file integrity sealer/verifier."""
from __future__ import annotations

import argparse
import datetime
import hashlib
import hmac
import json
import pathlib
import sys
import uuid
from typing import Any, Sequence

try:
    from .muhur_v060_hardening import (
        audit_file_format,
        audit_inclusion_proof_v060,
        format_jcs_number,
        has_any_symlink_component,
        is_canonical_rel_posix,
        load_json_file_strict,
        load_json_strict,
        serialize_jcs_v060,
        validate_canonical_leaf_entry_keys,
        validate_leaf_entry_strict,
        validate_proof_seal_triple,
    )
except ImportError:
    from muhur_v060_hardening import (  # type: ignore[no-redef]
        audit_file_format,
        audit_inclusion_proof_v060,
        format_jcs_number,
        has_any_symlink_component,
        is_canonical_rel_posix,
        load_json_file_strict,
        load_json_strict,
        serialize_jcs_v060,
        validate_canonical_leaf_entry_keys,
        validate_leaf_entry_strict,
        validate_proof_seal_triple,
    )

VERSION = "0.7.0"
SCHEMA_VERSION = "muhur.manifest.v1"
PROOF_SCHEMA_VERSION = "muhur.inclusion_proof.v1"
CONSISTENCY_SCHEMA_VERSION = "muhur.consistency_proof.v1"
ALGORITHM = "sha256"
ZERO_HASH = "0" * 64
HEX_CHARS = frozenset("0123456789abcdef")
CHUNK_SIZE = 65536
MAX_TREE_SIZE = 1 << 63


def _utf16_sort_key(text: str) -> bytes:
    """Sort key ordering strings by UTF-16BE code units per RFC 8785 Section 3.2.3."""
    return text.encode("utf-16-be")


def _serialize_jcs(obj: Any) -> str:
    """Serialize JSON value deterministically with RFC 8785 UTF-16 key ordering and ES6 floats (V6)."""
    return serialize_jcs_v060(obj)


def canonical_bytes(obj: object) -> bytes:
    """Return deterministic UTF-8 canonical JSON bytes (RFC 8785 JCS key order + ES6 numbers, no NaN/Inf)."""
    return _serialize_jcs(obj).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_iso8601_utc(value: object) -> datetime.datetime | None:
    if not isinstance(value, str) or not value.strip() or "\n" in value or "\r" in value:
        return None
    try:
        dt = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(datetime.timezone.utc)


def _is_valid_iso8601(value: object) -> bool:
    return _parse_iso8601_utc(value) is not None


def _is_nonneg_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_valid_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in HEX_CHARS for ch in value)


def seal_receipt(payload: dict, prev_hash: str = ZERO_HASH) -> dict:
    """Seal a JSON payload dictionary into a chained SHA-256 receipt."""
    if not _is_valid_hex64(prev_hash):
        raise ValueError("prev_hash must be a 64-character lowercase hex string.")
    body_hash = sha256_bytes(canonical_bytes(payload))
    chain_input = f"{prev_hash}:{body_hash}".encode("utf-8")
    receipt_hash = sha256_bytes(chain_input)
    return {
        "payload": payload,
        "prev_hash": prev_hash,
        "body_hash": body_hash,
        "receipt_hash": receipt_hash,
    }


def verify_receipt(receipt: dict) -> bool:
    """Verify a chained SHA-256 receipt dictionary."""
    if not isinstance(receipt, dict) or "payload" not in receipt:
        return False
    try:
        expected_body = sha256_bytes(canonical_bytes(receipt["payload"]))
    except (TypeError, ValueError):
        return False
    body_hash = receipt.get("body_hash")
    if not _is_valid_hex64(body_hash) or not hmac.compare_digest(expected_body, body_hash):
        return False
    prev_hash = receipt.get("prev_hash")
    receipt_hash = receipt.get("receipt_hash")
    if not _is_valid_hex64(prev_hash) or not _is_valid_hex64(receipt_hash):
        return False
    chain_input = f"{prev_hash}:{expected_body}".encode("utf-8")
    return hmac.compare_digest(sha256_bytes(chain_input), receipt_hash)


def _canonical_leaf_entry(entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "path": entry["path"],
        "sha256": entry["sha256"],
        "size_bytes": entry["size_bytes"],
    }


def merkle_leaf_hash(entry: dict[str, Any]) -> str:
    """Compute RFC 6962 domain-separated leaf hash: SHA-256(0x00 || canonical_bytes(entry))."""
    return sha256_bytes(b"\x00" + canonical_bytes(_canonical_leaf_entry(entry)))


def merkle_node_hash(left_hex: str, right_hex: str) -> str:
    """Compute RFC 6962 domain-separated internal node hash: SHA-256(0x01 || left || right)."""
    return sha256_bytes(b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex))


def _largest_power_of_two_less_than(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def _merkle_root_from_leaf_hashes(leaf_hashes: Sequence[str]) -> str:
    n = len(leaf_hashes)
    if n == 0:
        return sha256_bytes(b"")
    if n == 1:
        return leaf_hashes[0]
    k = _largest_power_of_two_less_than(n)
    left = _merkle_root_from_leaf_hashes(leaf_hashes[:k])
    right = _merkle_root_from_leaf_hashes(leaf_hashes[k:])
    return merkle_node_hash(left, right)


def compute_merkle_root(files: Sequence[dict[str, Any]]) -> str:
    """Compute RFC 6962 Merkle Tree Hash (MTH) over ordered file manifest entries."""
    return _merkle_root_from_leaf_hashes([merkle_leaf_hash(entry) for entry in files])


def _merkle_audit_path_from_hashes(leaf_hashes: Sequence[str], index: int) -> list[dict[str, str]]:
    """Build RFC 6962 Section 2.1.1 inclusion audit path from leaf to root."""
    n = len(leaf_hashes)
    if n <= 1:
        return []
    k = _largest_power_of_two_less_than(n)
    if index < k:
        sub_path = _merkle_audit_path_from_hashes(leaf_hashes[:k], index)
        right_hash = _merkle_root_from_leaf_hashes(leaf_hashes[k:])
        sub_path.append({"position": "right", "sha256": right_hash})
        return sub_path
    sub_path = _merkle_audit_path_from_hashes(leaf_hashes[k:], index - k)
    left_hash = _merkle_root_from_leaf_hashes(leaf_hashes[:k])
    sub_path.append({"position": "left", "sha256": left_hash})
    return sub_path


def _expected_audit_positions(index: int, tree_size: int) -> list[str]:
    """Return exact bottom-up sibling positions ('left' or 'right') mandated by RFC 6962 for (index, tree_size)."""
    if tree_size <= 1:
        return []
    k = _largest_power_of_two_less_than(tree_size)
    if index < k:
        positions = _expected_audit_positions(index, k)
        positions.append("right")
        return positions
    positions = _expected_audit_positions(index - k, tree_size - k)
    positions.append("left")
    return positions


def _merkle_subproof(m: int, leaf_hashes: Sequence[str], is_complete_subtree: bool) -> list[str]:
    """Compute RFC 6962 Section 2.1.2 SUBPROOF(m, D[n], b) consistency audit hashes."""
    n = len(leaf_hashes)
    if m == n:
        if is_complete_subtree:
            return []
        return [_merkle_root_from_leaf_hashes(leaf_hashes)]
    k = _largest_power_of_two_less_than(n)
    if m <= k:
        sub = _merkle_subproof(m, leaf_hashes[:k], is_complete_subtree)
        sub.append(_merkle_root_from_leaf_hashes(leaf_hashes[k:]))
        return sub
    sub = _merkle_subproof(m - k, leaf_hashes[k:], False)
    sub.append(_merkle_root_from_leaf_hashes(leaf_hashes[:k]))
    return sub


def _eval_consistency_subproof(
    m: int,
    n: int,
    is_complete_subtree: bool,
    old_root: str,
    consistency_path: Sequence[str],
    cursor: list[int],
) -> tuple[str, str]:
    """Reconstruct (old_root, new_root) from an RFC 6962 Section 2.1.2 consistency proof in O(log2 n)."""
    if m == n:
        if is_complete_subtree:
            return old_root, old_root
        if cursor[0] >= len(consistency_path):
            raise ValueError("CONSISTENCY_PATH_LENGTH_MISMATCH")
        node = consistency_path[cursor[0]]
        cursor[0] += 1
        return node, node
    k = _largest_power_of_two_less_than(n)
    if m <= k:
        old_left, new_left = _eval_consistency_subproof(
            m, k, is_complete_subtree, old_root, consistency_path, cursor
        )
        if cursor[0] >= len(consistency_path):
            raise ValueError("CONSISTENCY_PATH_LENGTH_MISMATCH")
        right_hash = consistency_path[cursor[0]]
        cursor[0] += 1
        return old_left, merkle_node_hash(new_left, right_hash)
    old_right, new_right = _eval_consistency_subproof(
        m - k, n - k, False, old_root, consistency_path, cursor
    )
    if cursor[0] >= len(consistency_path):
        raise ValueError("CONSISTENCY_PATH_LENGTH_MISMATCH")
    left_hash = consistency_path[cursor[0]]
    cursor[0] += 1
    return merkle_node_hash(left_hash, old_right), merkle_node_hash(left_hash, new_right)


def _has_symlink_within_base(base_resolved: pathlib.Path, rel_posix: str) -> bool:
    return has_any_symlink_component(base_resolved / rel_posix, anchor=base_resolved)


def _check_no_symlink_ancestors(unres: pathlib.Path, stop_resolved: pathlib.Path) -> None:
    if has_any_symlink_component(unres, anchor=stop_resolved):
        raise ValueError(f"Symlink rejected along path: {unres}")


def _resolve_input_files(
    paths: Sequence[str | pathlib.Path],
    base_dir: pathlib.Path,
    *,
    follow_symlinks: bool = False,
) -> list[dict[str, Any]]:
    base_resolved = base_dir.resolve()
    cwd_resolved = pathlib.Path.cwd().resolve()
    discovered: dict[str, pathlib.Path] = {}

    for raw in paths:
        raw_path = pathlib.Path(raw)
        if raw_path.is_absolute():
            candidate_unres = raw_path
            stop_anchor = base_resolved
        else:
            base_candidate = base_resolved / raw_path
            cwd_candidate = cwd_resolved / raw_path
            if base_candidate.exists() or base_candidate.is_symlink():
                candidate_unres = base_candidate
                stop_anchor = base_resolved
            else:
                candidate_unres = cwd_candidate
                stop_anchor = cwd_resolved

        if not follow_symlinks:
            if candidate_unres.is_symlink():
                raise ValueError(f"Symlink rejected: {raw}")
            _check_no_symlink_ancestors(candidate_unres, stop_anchor)

        candidate = candidate_unres.resolve()
        if not candidate.exists():
            raise FileNotFoundError(f"Input path does not exist: {raw}")

        if candidate.is_dir():
            targets: list[pathlib.Path] = []
            for p in sorted(candidate.rglob("*")):
                if p.is_symlink():
                    if not follow_symlinks:
                        raise ValueError(f"Symlink rejected inside directory: {p}")
                    if p.is_file():
                        targets.append(p)
                elif p.is_file():
                    targets.append(p)
        elif candidate.is_file():
            targets = [candidate_unres]
        else:
            raise ValueError(f"Unsupported path type: {raw}")

        for target in targets:
            if not follow_symlinks:
                _check_no_symlink_ancestors(target, base_resolved)
                resolved_target = target.resolve()
                try:
                    rel = resolved_target.relative_to(base_resolved)
                except ValueError as exc:
                    raise ValueError(f"File {resolved_target} is outside base_dir {base_resolved}") from exc
                rel_posix = rel.as_posix()
                if _has_symlink_within_base(base_resolved, rel_posix):
                    raise ValueError(f"Symlink rejected along path: {rel_posix}")
                discovered[rel_posix] = resolved_target
            else:
                resolved_target = target.resolve()
                try:
                    rel = resolved_target.relative_to(base_resolved)
                except ValueError as exc:
                    raise ValueError(f"File {resolved_target} is outside base_dir {base_resolved}") from exc
                rel_posix = rel.as_posix()
                discovered[rel_posix] = resolved_target

    if not discovered:
        raise ValueError("No files found to seal.")

    entries: list[dict[str, Any]] = []
    for rel_posix in sorted(discovered.keys()):
        fpath = discovered[rel_posix]
        entries.append({
            "path": rel_posix,
            "size_bytes": fpath.stat().st_size,
            "sha256": sha256_file(fpath),
        })
    return entries


def _manifest_core_record(manifest: dict[str, Any]) -> dict[str, Any]:
    record: dict[str, Any] = {
        "schema_version": manifest.get("schema_version"),
        "is_id": manifest.get("is_id"),
        "timestamp": manifest.get("timestamp"),
        "algorithm": manifest.get("algorithm"),
        "files": manifest.get("files"),
    }
    if "merkle_root_sha256" in manifest and manifest["merkle_root_sha256"] is not None:
        record["merkle_root_sha256"] = manifest["merkle_root_sha256"]
    if "metadata" in manifest and manifest["metadata"] is not None:
        record["metadata"] = manifest["metadata"]
    return record


def seal_files(
    paths: Sequence[str | pathlib.Path],
    *,
    is_id: str,
    base_dir: str | pathlib.Path | None = None,
    timestamp: str | None = None,
    prev_hash: str = ZERO_HASH,
    metadata: dict[str, Any] | None = None,
    follow_symlinks: bool = False,
) -> dict[str, Any]:
    """Create a SHA-256 + RFC 6962 Merkle sealed file manifest with Merkle root bound into manifest_sha256."""
    if not isinstance(is_id, str) or not is_id.strip():
        raise ValueError("is_id must be a non-empty string.")
    if not _is_valid_hex64(prev_hash):
        raise ValueError("prev_hash must be a 64-character lowercase hex string.")
    ts = timestamp if timestamp is not None else utc_now_iso()
    if not _is_valid_iso8601(ts):
        raise ValueError(f"Invalid timezone-aware ISO-8601 timestamp: {ts}")

    resolved_base = pathlib.Path(base_dir).resolve() if base_dir is not None else pathlib.Path.cwd().resolve()
    files = _resolve_input_files(paths, resolved_base, follow_symlinks=follow_symlinks)
    merkle_root_sha256 = compute_merkle_root(files)

    record: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "is_id": is_id.strip(),
        "timestamp": ts,
        "algorithm": ALGORITHM,
        "files": files,
        "merkle_root_sha256": merkle_root_sha256,
    }
    if metadata:
        record["metadata"] = metadata

    manifest_sha256 = sha256_bytes(canonical_bytes(record))
    seal_sha256 = sha256_bytes(f"{prev_hash}:{manifest_sha256}".encode("utf-8"))

    result = dict(record)
    result["prev_hash"] = prev_hash
    result["manifest_sha256"] = manifest_sha256
    result["seal_sha256"] = seal_sha256
    return result


def seal_file(
    file_path: str | pathlib.Path,
    *,
    is_id: str,
    timestamp: str | None = None,
    prev_hash: str = ZERO_HASH,
    metadata: dict[str, Any] | None = None,
    follow_symlinks: bool = False,
) -> dict[str, Any]:
    """Seal a single regular file relative to its parent directory."""
    raw_target = pathlib.Path(file_path)
    if not follow_symlinks and has_any_symlink_component(raw_target):
        raise ValueError(f"Symlink rejected: {file_path}")
    resolved = raw_target.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Input path does not exist: {file_path}")
    if not resolved.is_file():
        raise ValueError(f"Unsupported path type: {file_path}")
    return seal_files(
        [raw_target if not follow_symlinks else resolved],
        is_id=is_id,
        base_dir=resolved.parent,
        timestamp=timestamp,
        prev_hash=prev_hash,
        metadata=metadata,
        follow_symlinks=follow_symlinks,
    )


def verify_manifest(
    manifest: dict[str, Any],
    *,
    base_dir: str | pathlib.Path,
    override_file: str | pathlib.Path | None = None,
    strict_dir: bool = False,
    follow_symlinks: bool = False,
    ignore_paths: Sequence[str | pathlib.Path] | None = None,
    verify_disk_files: bool = True,
) -> dict[str, Any]:
    """Verify manifest cryptographic seal, optional RFC 6962 Merkle root, and on-disk file integrity."""
    errors: list[str] = []
    file_results: list[dict[str, Any]] = []

    if not isinstance(manifest, dict):
        return {
            "ok": False,
            "is_id": None,
            "timestamp": None,
            "manifest_sha256": None,
            "merkle_root_sha256": None,
            "seal_sha256": None,
            "checked_files": 0,
            "file_results": [],
            "errors": ["INVALID_MANIFEST_TYPE"],
        }

    is_id = manifest.get("is_id")
    timestamp = manifest.get("timestamp")
    schema_version = manifest.get("schema_version")
    algorithm = manifest.get("algorithm")
    prev_hash = manifest.get("prev_hash")
    recorded_manifest_sha256 = manifest.get("manifest_sha256")
    recorded_merkle_root = manifest.get("merkle_root_sha256")
    recorded_seal_sha256 = manifest.get("seal_sha256")
    files = manifest.get("files")

    if schema_version != SCHEMA_VERSION:
        errors.append(f"INVALID_SCHEMA_VERSION:{schema_version}")
    if not isinstance(is_id, str) or not is_id.strip():
        errors.append("MISSING_OR_INVALID_IS_ID")
    if not _is_valid_iso8601(timestamp):
        errors.append("MISSING_OR_INVALID_TIMESTAMP")
    if algorithm != ALGORITHM:
        errors.append(f"UNSUPPORTED_ALGORITHM:{algorithm}")
    if not _is_valid_hex64(prev_hash):
        errors.append("INVALID_PREV_HASH")
    if not _is_valid_hex64(recorded_manifest_sha256):
        errors.append("INVALID_MANIFEST_SHA256_FORMAT")
    if not _is_valid_hex64(recorded_seal_sha256):
        errors.append("INVALID_SEAL_SHA256_FORMAT")
    if "merkle_root_sha256" in manifest and not _is_valid_hex64(recorded_merkle_root):
        errors.append("INVALID_MERKLE_ROOT_FORMAT")
    if not isinstance(files, list) or len(files) == 0:
        errors.append("MISSING_OR_EMPTY_FILE_LIST")

    if override_file is not None and (not isinstance(files, list) or len(files) != 1):
        errors.append("OVERRIDE_FILE_REQUIRES_SINGLE_FILE_MANIFEST")

    expected_manifest_sha256: str | None = None
    try:
        expected_manifest_sha256 = sha256_bytes(canonical_bytes(_manifest_core_record(manifest)))
    except (TypeError, ValueError):
        errors.append("NON_CANONICAL_MANIFEST_PAYLOAD")

    if expected_manifest_sha256 is not None and isinstance(recorded_manifest_sha256, str):
        if not hmac.compare_digest(expected_manifest_sha256, recorded_manifest_sha256):
            # Legacy v0.4.0 compatibility check when merkle_root_sha256 was stored outside core record:
            legacy_ok = False
            if "merkle_root_sha256" in manifest and _is_valid_hex64(recorded_merkle_root):
                legacy_core = dict(_manifest_core_record(manifest))
                legacy_core.pop("merkle_root_sha256", None)
                legacy_digest = sha256_bytes(canonical_bytes(legacy_core))
                if hmac.compare_digest(legacy_digest, recorded_manifest_sha256):
                    expected_manifest_sha256 = legacy_digest
                    legacy_ok = True
            if not legacy_ok:
                errors.append("MANIFEST_SHA256_MISMATCH")

    if expected_manifest_sha256 is not None and isinstance(prev_hash, str) and isinstance(recorded_seal_sha256, str):
        expected_seal_sha256 = sha256_bytes(f"{prev_hash}:{expected_manifest_sha256}".encode("utf-8"))
        if not hmac.compare_digest(expected_seal_sha256, recorded_seal_sha256):
            errors.append("SEAL_SHA256_MISMATCH")

    base_resolved = pathlib.Path(base_dir).resolve()
    seen_paths: set[str] = set()
    valid_entries_for_merkle: list[dict[str, Any]] = []
    malformed_entries = False

    if isinstance(files, list):
        for idx, entry in enumerate(files):
            if not isinstance(entry, dict):
                errors.append(f"INVALID_FILE_ENTRY:{idx}")
                malformed_entries = True
                continue
            if not validate_canonical_leaf_entry_keys(entry):
                errors.append(f"NON_CANONICAL_ENTRY_KEYS:{idx}")
                malformed_entries = True
            rel_str = entry.get("path")
            expected_hash = entry.get("sha256")
            expected_size = entry.get("size_bytes")

            if isinstance(rel_str, str) and _is_valid_hex64(expected_hash) and _is_nonneg_int(expected_size):
                valid_entries_for_merkle.append(entry)
            else:
                malformed_entries = True

            if not is_canonical_rel_posix(rel_str):
                errors.append(f"INVALID_PATH:{rel_str}")
                file_results.append({"path": rel_str, "status": "INVALID_PATH"})
                continue
            if rel_str in seen_paths:
                errors.append(f"DUPLICATE_PATH:{rel_str}")
                file_results.append({"path": rel_str, "status": "DUPLICATE_PATH"})
                continue
            seen_paths.add(rel_str)

            if not verify_disk_files:
                if not _is_nonneg_int(expected_size):
                    errors.append(f"SIZE_MISMATCH:{rel_str}")
                if not _is_valid_hex64(expected_hash):
                    errors.append(f"HASH_MISMATCH:{rel_str}")
                file_results.append({"path": rel_str, "status": "HEADER_ONLY"})
                continue

            if override_file is not None and len(files) == 1:
                candidate_path = pathlib.Path(override_file)
                override_anchor: pathlib.Path | None = None
                try:
                    candidate_path.resolve().relative_to(base_resolved)
                    override_anchor = base_resolved
                except ValueError:
                    override_anchor = None
                if not follow_symlinks and has_any_symlink_component(candidate_path, anchor=override_anchor):
                    errors.append(f"SYMLINK_REJECTED:{candidate_path}")
                    file_results.append({"path": rel_str, "status": "SYMLINK_REJECTED"})
                    continue
                target = candidate_path.resolve()
            else:
                if not follow_symlinks and _has_symlink_within_base(base_resolved, rel_str):
                    errors.append(f"SYMLINK_REJECTED:{rel_str}")
                    file_results.append({"path": rel_str, "status": "SYMLINK_REJECTED"})
                    continue
                target = (base_resolved / rel_str).resolve()
                try:
                    target.relative_to(base_resolved)
                except ValueError:
                    errors.append(f"INVALID_PATH:{rel_str}")
                    file_results.append({"path": rel_str, "status": "INVALID_PATH"})
                    continue

            if not target.exists() or not target.is_file():
                errors.append(f"MISSING_FILE:{rel_str}")
                file_results.append({"path": rel_str, "status": "MISSING"})
                continue

            actual_size = target.stat().st_size
            actual_hash = sha256_file(target)
            entry_errors: list[str] = []

            if not _is_nonneg_int(expected_size) or actual_size != expected_size:
                entry_errors.append("SIZE_MISMATCH")
                errors.append(f"SIZE_MISMATCH:{rel_str}")
            if not _is_valid_hex64(expected_hash) or not hmac.compare_digest(actual_hash, expected_hash):
                entry_errors.append("HASH_MISMATCH")
                errors.append(f"HASH_MISMATCH:{rel_str}")

            file_results.append({
                "path": rel_str,
                "status": "OK" if not entry_errors else ",".join(entry_errors),
                "expected_sha256": expected_hash,
                "actual_sha256": actual_hash,
                "expected_size_bytes": expected_size,
                "actual_size_bytes": actual_size,
            })

    if recorded_merkle_root is not None and _is_valid_hex64(recorded_merkle_root):
        if malformed_entries or len(valid_entries_for_merkle) != (len(files) if isinstance(files, list) else 0):
            errors.append("MERKLE_ROOT_MISMATCH")
        else:
            expected_merkle_root = compute_merkle_root(valid_entries_for_merkle)
            if not hmac.compare_digest(expected_merkle_root, recorded_merkle_root):
                errors.append("MERKLE_ROOT_MISMATCH")

    if verify_disk_files and strict_dir and override_file is None and base_resolved.is_dir():
        ignored_resolved = {pathlib.Path(p).resolve() for p in (ignore_paths or [])}
        for disk_item in sorted(base_resolved.rglob("*")):
            if disk_item.is_symlink():
                if not follow_symlinks:
                    rel_sym = disk_item.relative_to(base_resolved).as_posix()
                    if rel_sym not in seen_paths:
                        errors.append(f"SYMLINK_REJECTED:{rel_sym}")
                continue
            if disk_item.is_file():
                if disk_item.resolve() in ignored_resolved:
                    continue
                rel_disk = disk_item.resolve().relative_to(base_resolved).as_posix()
                if rel_disk not in seen_paths:
                    errors.append(f"UNTRACKED_FILE:{rel_disk}")

    return {
        "ok": len(errors) == 0,
        "is_id": is_id,
        "timestamp": timestamp,
        "manifest_sha256": recorded_manifest_sha256,
        "merkle_root_sha256": recorded_merkle_root,
        "seal_sha256": recorded_seal_sha256,
        "checked_files": len(file_results),
        "file_results": file_results,
        "errors": errors,
    }


def verify_file(
    file_path: str | pathlib.Path,
    manifest: dict[str, Any],
    *,
    follow_symlinks: bool = False,
) -> dict[str, Any]:
    """Verify a single on-disk file against a single-file manifest."""
    raw_target = pathlib.Path(file_path)
    base_parent = raw_target.parent.resolve() if raw_target.parent.exists() else pathlib.Path.cwd().resolve()
    return verify_manifest(
        manifest,
        base_dir=base_parent,
        override_file=raw_target,
        follow_symlinks=follow_symlinks,
    )


def prove_file_inclusion(manifest: dict[str, Any], target_path: str) -> dict[str, Any]:
    """Generate a compact O(log2 N) RFC 6962 Merkle inclusion proof for target_path."""
    if not isinstance(manifest, dict):
        raise ValueError("Manifest must be a JSON object.")
    files = manifest.get("files")
    if not isinstance(files, list) or len(files) == 0:
        raise ValueError("Manifest contains no files.")
    norm_target = pathlib.PurePosixPath(target_path).as_posix()

    leaf_hashes: list[str] = []
    match_idx: int | None = None
    match_entry: dict[str, Any] | None = None

    for idx, entry in enumerate(files):
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise ValueError(f"Invalid manifest file entry at index {idx}.")
        if not _is_valid_hex64(entry.get("sha256")) or not _is_nonneg_int(entry.get("size_bytes")):
            raise ValueError(f"Invalid digest or size at index {idx}.")
        leaf_hashes.append(merkle_leaf_hash(entry))
        if entry["path"] == norm_target:
            match_idx = idx
            match_entry = _canonical_leaf_entry(entry)

    if match_idx is None or match_entry is None:
        raise KeyError(f"Path not found in manifest: {norm_target}")

    computed_root = _merkle_root_from_leaf_hashes(leaf_hashes)
    recorded_root = manifest.get("merkle_root_sha256")
    if recorded_root is not None:
        if not _is_valid_hex64(recorded_root) or not hmac.compare_digest(computed_root, recorded_root):
            raise ValueError("Manifest merkle_root_sha256 does not match file entries.")

    audit_path = _merkle_audit_path_from_hashes(leaf_hashes, match_idx)
    return {
        "schema_version": PROOF_SCHEMA_VERSION,
        "is_id": manifest.get("is_id"),
        "timestamp": manifest.get("timestamp"),
        "algorithm": ALGORITHM,
        "tree_size": len(files),
        "leaf_index": match_idx,
        "entry": match_entry,
        "leaf_sha256": leaf_hashes[match_idx],
        "audit_path": audit_path,
        "merkle_root_sha256": computed_root,
        "prev_hash": manifest.get("prev_hash"),
        "manifest_sha256": manifest.get("manifest_sha256"),
        "seal_sha256": manifest.get("seal_sha256"),
    }


def verify_file_inclusion(
    proof: dict[str, Any],
    *,
    file_path: str | pathlib.Path | None = None,
    follow_symlinks: bool = False,
    anchor: str | pathlib.Path | None = None,
) -> dict[str, Any]:
    """Verify an RFC 6962 single-file Merkle inclusion proof with v0.6.0 hardening (V1/V2/V4/V5)."""
    errors: list[str] = []
    if not isinstance(proof, dict):
        return {"ok": False, "errors": ["INVALID_PROOF_TYPE"]}

    if proof.get("schema_version") != PROOF_SCHEMA_VERSION:
        errors.append(f"INVALID_PROOF_SCHEMA:{proof.get('schema_version')}")
    if proof.get("algorithm") != ALGORITHM:
        errors.append(f"UNSUPPORTED_ALGORITHM:{proof.get('algorithm')}")

    tree_size = proof.get("tree_size")
    leaf_index = proof.get("leaf_index")
    entry = proof.get("entry")
    recorded_leaf_hash = proof.get("leaf_sha256")
    audit_path = proof.get("audit_path")
    expected_root = proof.get("merkle_root_sha256")

    if not _is_nonneg_int(tree_size) or tree_size < 1 or tree_size > MAX_TREE_SIZE:
        errors.append("INVALID_TREE_SIZE")
    if not _is_nonneg_int(leaf_index) or not _is_nonneg_int(tree_size) or leaf_index >= tree_size:
        errors.append("INVALID_LEAF_INDEX")
    if not isinstance(entry, dict):
        errors.append("INVALID_ENTRY")
    if not _is_valid_hex64(recorded_leaf_hash):
        errors.append("INVALID_LEAF_HASH_FORMAT")
    if not _is_valid_hex64(expected_root):
        errors.append("INVALID_MERKLE_ROOT_FORMAT")
    if not isinstance(audit_path, list):
        errors.append("INVALID_AUDIT_PATH")

    # V1: All-or-nothing seal-chain triple verification (blocks prev_hash=None + forged seal_sha256)
    errors.extend(
        validate_proof_seal_triple(
            proof.get("prev_hash"),
            proof.get("manifest_sha256"),
            proof.get("seal_sha256"),
            is_valid_hex64=_is_valid_hex64,
            sha256_bytes=sha256_bytes,
        )
    )

    # V2 + V5: Strict canonical POSIX path & exact canonical leaf entry keys
    if isinstance(entry, dict):
        entry_hardening_errors = validate_leaf_entry_strict(entry)
        if entry_hardening_errors:
            errors.extend(entry_hardening_errors)

    computed_root: str | None = None
    if not errors and isinstance(entry, dict) and isinstance(audit_path, list):
        actual_leaf_hash = merkle_leaf_hash(entry)
        if not hmac.compare_digest(actual_leaf_hash, recorded_leaf_hash):
            errors.append("LEAF_HASH_MISMATCH")

        expected_positions = _expected_audit_positions(leaf_index, tree_size)
        if len(audit_path) != len(expected_positions):
            errors.append("AUDIT_PATH_LENGTH_MISMATCH")
        else:
            running = actual_leaf_hash
            for step_idx, (step, req_pos) in enumerate(zip(audit_path, expected_positions)):
                if not isinstance(step, dict):
                    errors.append(f"INVALID_AUDIT_STEP:{step_idx}")
                    break
                pos = step.get("position")
                sib = step.get("sha256")
                if pos != req_pos or not _is_valid_hex64(sib):
                    errors.append(f"INVALID_AUDIT_STEP:{step_idx}")
                    break
                if pos == "left":
                    running = merkle_node_hash(sib, running)
                else:
                    running = merkle_node_hash(running, sib)
            else:
                computed_root = running
                if not hmac.compare_digest(computed_root, expected_root):
                    errors.append("MERKLE_PROOF_MISMATCH")

    file_status: str | None = None
    if file_path is not None and isinstance(entry, dict):
        fpath = pathlib.Path(file_path)
        outside_anchor = False
        if anchor is not None:
            anchor_resolved = pathlib.Path(anchor).resolve()
            try:
                fpath.resolve().relative_to(anchor_resolved)
            except ValueError:
                outside_anchor = True
        if outside_anchor:
            errors.append(f"OUTSIDE_ANCHOR:{fpath}")
            file_status = "OUTSIDE_ANCHOR"
        elif not follow_symlinks and has_any_symlink_component(fpath, anchor=anchor):
            errors.append(f"SYMLINK_REJECTED:{fpath}")
            file_status = "SYMLINK_REJECTED"
        else:
            resolved = fpath.resolve()
            if not resolved.exists() or not resolved.is_file():
                errors.append(f"MISSING_FILE:{fpath}")
                file_status = "MISSING"
            else:
                actual_size = resolved.stat().st_size
                actual_sha = sha256_file(resolved)
                f_errs: list[str] = []
                if actual_size != entry.get("size_bytes"):
                    f_errs.append("SIZE_MISMATCH")
                    errors.append(f"SIZE_MISMATCH:{entry.get('path')}")
                if not _is_valid_hex64(entry.get("sha256")) or not hmac.compare_digest(actual_sha, entry["sha256"]):
                    f_errs.append("HASH_MISMATCH")
                    errors.append(f"HASH_MISMATCH:{entry.get('path')}")
                file_status = "OK" if not f_errs else ",".join(f_errs)

    return {
        "ok": len(errors) == 0,
        "is_id": proof.get("is_id"),
        "path": entry.get("path") if isinstance(entry, dict) else None,
        "leaf_index": leaf_index,
        "tree_size": tree_size,
        "merkle_root_sha256": expected_root,
        "computed_root_sha256": computed_root,
        "file_status": file_status,
        "errors": errors,
    }


build_inclusion_proof = prove_file_inclusion
verify_inclusion_proof = verify_file_inclusion


def prove_consistency(old_manifest: dict[str, Any], new_manifest: dict[str, Any]) -> dict[str, Any]:
    """Generate an O(log2 N) RFC 6962 Section 2.1.2 consistency proof between two append-only manifests."""
    if not isinstance(old_manifest, dict) or not isinstance(new_manifest, dict):
        raise ValueError("Both old_manifest and new_manifest must be JSON objects.")
    old_files = old_manifest.get("files")
    new_files = new_manifest.get("files")
    if not isinstance(old_files, list) or not old_files or not isinstance(new_files, list) or not new_files:
        raise ValueError("Both manifests must contain non-empty file lists.")
    m = len(old_files)
    n = len(new_files)
    if m > n:
        raise ValueError(f"Old manifest size ({m}) exceeds new manifest size ({n}).")

    old_leaves: list[str] = []
    for idx, entry in enumerate(old_files):
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str) or not _is_nonneg_int(entry.get("size_bytes")) or not _is_valid_hex64(entry.get("sha256")):
            raise ValueError(f"Malformed file entry at old_manifest[{idx}].")
        old_leaves.append(merkle_leaf_hash(entry))

    new_leaves: list[str] = []
    for idx, entry in enumerate(new_files):
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str) or not _is_nonneg_int(entry.get("size_bytes")) or not _is_valid_hex64(entry.get("sha256")):
            raise ValueError(f"Malformed file entry at new_manifest[{idx}].")
        if idx < m and _canonical_leaf_entry(entry) != _canonical_leaf_entry(old_files[idx]):
            raise ValueError(
                f"Prefix mismatch at index {idx}: new manifest is not an append-only extension of old manifest."
            )
        new_leaves.append(merkle_leaf_hash(entry))

    old_root = _merkle_root_from_leaf_hashes(old_leaves)
    new_root = _merkle_root_from_leaf_hashes(new_leaves)
    if old_manifest.get("merkle_root_sha256") is not None and not hmac.compare_digest(old_root, old_manifest["merkle_root_sha256"]):
        raise ValueError("old_manifest merkle_root_sha256 mismatch.")
    if new_manifest.get("merkle_root_sha256") is not None and not hmac.compare_digest(new_root, new_manifest["merkle_root_sha256"]):
        raise ValueError("new_manifest merkle_root_sha256 mismatch.")

    consistency_path = _merkle_subproof(m, new_leaves, True)
    return {
        "schema_version": CONSISTENCY_SCHEMA_VERSION,
        "algorithm": ALGORITHM,
        "old_is_id": old_manifest.get("is_id"),
        "new_is_id": new_manifest.get("is_id"),
        "old_tree_size": m,
        "new_tree_size": n,
        "old_merkle_root_sha256": old_root,
        "new_merkle_root_sha256": new_root,
        "consistency_path": consistency_path,
        "old_seal_sha256": old_manifest.get("seal_sha256"),
        "new_seal_sha256": new_manifest.get("seal_sha256"),
    }


def verify_consistency(proof: dict[str, Any]) -> dict[str, Any]:
    """Verify an RFC 6962 Section 2.1.2 append-only Merkle consistency proof in O(log2 N) without leaves."""
    if not isinstance(proof, dict):
        return {"ok": False, "errors": ["INVALID_CONSISTENCY_PROOF_TYPE"]}

    errors: list[str] = []
    if proof.get("schema_version") != CONSISTENCY_SCHEMA_VERSION:
        errors.append(f"INVALID_CONSISTENCY_SCHEMA:{proof.get('schema_version')}")
    if proof.get("algorithm") != ALGORITHM:
        errors.append(f"UNSUPPORTED_ALGORITHM:{proof.get('algorithm')}")

    m = proof.get("old_tree_size")
    n = proof.get("new_tree_size")
    old_root = proof.get("old_merkle_root_sha256")
    new_root = proof.get("new_merkle_root_sha256")
    consistency_path = proof.get("consistency_path")

    if not _is_nonneg_int(m) or m < 1 or m > MAX_TREE_SIZE:
        errors.append("INVALID_OLD_TREE_SIZE")
    if not _is_nonneg_int(n) or n < 1 or n > MAX_TREE_SIZE or (_is_nonneg_int(m) and m > n):
        errors.append("INVALID_NEW_TREE_SIZE")
    if not _is_valid_hex64(old_root):
        errors.append("INVALID_OLD_MERKLE_ROOT")
    if not _is_valid_hex64(new_root):
        errors.append("INVALID_NEW_MERKLE_ROOT")
    if not isinstance(consistency_path, list) or len(consistency_path) > 64 or not all(_is_valid_hex64(h) for h in consistency_path):
        errors.append("INVALID_CONSISTENCY_PATH")

    for key, err_code in (
        ("old_seal_sha256", "INVALID_OLD_SEAL_FORMAT"),
        ("new_seal_sha256", "INVALID_NEW_SEAL_FORMAT"),
    ):
        val = proof.get(key)
        if val is not None and not _is_valid_hex64(val):
            errors.append(err_code)

    computed_old: str | None = None
    computed_new: str | None = None
    if not errors:
        cursor = [0]
        try:
            rec_old, rec_new = _eval_consistency_subproof(m, n, True, old_root, consistency_path, cursor)
            if cursor[0] != len(consistency_path):
                errors.append("CONSISTENCY_PATH_LENGTH_MISMATCH")
            else:
                computed_old = rec_old
                computed_new = rec_new
                if not hmac.compare_digest(computed_old, old_root):
                    errors.append("OLD_MERKLE_ROOT_MISMATCH")
                if not hmac.compare_digest(computed_new, new_root):
                    errors.append("NEW_MERKLE_ROOT_MISMATCH")
        except ValueError as exc:
            errors.append(str(exc))

    return {
        "ok": len(errors) == 0,
        "old_is_id": proof.get("old_is_id"),
        "new_is_id": proof.get("new_is_id"),
        "old_tree_size": m,
        "new_tree_size": n,
        "old_merkle_root_sha256": old_root,
        "new_merkle_root_sha256": new_root,
        "computed_old_root_sha256": computed_old,
        "computed_new_root_sha256": computed_new,
        "errors": errors,
    }


def verify_manifest_chain(
    manifests: Sequence[dict[str, Any]],
    *,
    base_dirs: Sequence[str | pathlib.Path] | None = None,
    verify_disk_files: bool = True,
    require_genesis: bool = False,
    follow_symlinks: bool = False,
) -> dict[str, Any]:
    """Verify an ordered chain of prev_hash-linked manifests for seal continuity and non-decreasing UTC timestamps."""
    if not manifests:
        return {"ok": False, "chain_length": 0, "step_results": [], "errors": ["EMPTY_MANIFEST_CHAIN"]}
    if base_dirs is not None and len(base_dirs) != len(manifests):
        raise ValueError("base_dirs length must match manifests length.")

    errors: list[str] = []
    step_results: list[dict[str, Any]] = []
    prev_seal: str | None = None
    prev_dt: datetime.datetime | None = None

    for idx, manifest in enumerate(manifests):
        bdir = pathlib.Path(base_dirs[idx]) if base_dirs is not None else pathlib.Path.cwd()
        rep = verify_manifest(
            manifest,
            base_dir=bdir,
            follow_symlinks=follow_symlinks,
            verify_disk_files=verify_disk_files,
        )
        step_errors = list(rep["errors"])
        if idx == 0 and require_genesis:
            if not isinstance(manifest, dict) or manifest.get("prev_hash") != ZERO_HASH:
                step_errors.append("NON_ZERO_GENESIS_PREV_HASH")
                errors.append("NON_ZERO_GENESIS_PREV_HASH:0")
        if idx > 0 and isinstance(manifest, dict):
            cur_prev = manifest.get("prev_hash")
            if not isinstance(cur_prev, str) or prev_seal is None or not hmac.compare_digest(cur_prev, prev_seal):
                step_errors.append("CHAIN_LINK_MISMATCH")
                errors.append(f"CHAIN_LINK_MISMATCH:{idx}")
            cur_dt = _parse_iso8601_utc(manifest.get("timestamp"))
            if prev_dt is not None and cur_dt is not None and cur_dt < prev_dt:
                step_errors.append("TIMESTAMP_REGRESSION")
                errors.append(f"TIMESTAMP_REGRESSION:{idx}")

        for e in rep["errors"]:
            errors.append(f"STEP_{idx}:{e}")

        step_results.append({
            "index": idx,
            "is_id": rep["is_id"],
            "ok": len(step_errors) == 0,
            "seal_sha256": rep["seal_sha256"],
            "errors": step_errors,
        })
        prev_seal = rep["seal_sha256"] if isinstance(rep["seal_sha256"], str) else None
        if isinstance(manifest, dict):
            parsed_dt = _parse_iso8601_utc(manifest.get("timestamp"))
            if parsed_dt is not None:
                prev_dt = parsed_dt

    return {
        "ok": len(errors) == 0,
        "chain_length": len(manifests),
        "head_seal_sha256": prev_seal,
        "step_results": step_results,
        "errors": errors,
    }


def _parse_meta(items: Sequence[str] | None) -> dict[str, str]:
    meta: dict[str, str] = {}
    for item in items or []:
        if "=" not in item:
            raise ValueError(f"Invalid --meta entry (expected KEY=VALUE): {item}")
        k, v = item.split("=", 1)
        k = k.strip()
        if not k:
            raise ValueError(f"Empty key in --meta entry: {item}")
        meta[k] = v
    return meta


def _default_is_id() -> str:
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"IS-MUHUR-{stamp}-{uuid.uuid4().hex[:8].upper()}"


def _infer_base_dir(paths: Sequence[str], output: pathlib.Path | None) -> pathlib.Path:
    if len(paths) == 1:
        single = pathlib.Path(paths[0])
        if single.exists() and single.is_file() and output is not None:
            out_parent = output.resolve().parent
            try:
                single.resolve().relative_to(out_parent)
                return out_parent
            except ValueError:
                return single.resolve().parent
    if output is not None:
        out_parent = output.resolve().parent
        all_inside = True
        for raw in paths:
            p = pathlib.Path(raw).resolve()
            try:
                p.relative_to(out_parent)
            except ValueError:
                all_inside = False
                break
        if all_inside:
            return out_parent
    return pathlib.Path.cwd().resolve()


def _load_json_file(
    path: pathlib.Path,
    label: str,
    *,
    follow_symlinks: bool = False,
    anchor: str | pathlib.Path | None = None,
) -> tuple[Any | None, int]:
    try:
        return load_json_file_strict(path, follow_symlinks=follow_symlinks, anchor=anchor), 0
    except FileNotFoundError:
        print(
            json.dumps({"ok": False, "error": f"{label} not found: {path}"}, ensure_ascii=False),
            file=sys.stderr,
        )
        return None, 2
    except ValueError as exc:
        print(
            json.dumps({"ok": False, "error": f"{label} rejected: {exc}"}, ensure_ascii=False),
            file=sys.stderr,
        )
        return None, 2
    except (json.JSONDecodeError, OSError) as exc:
        print(json.dumps({"ok": False, "error": f"Invalid {label} JSON: {exc}"}, ensure_ascii=False), file=sys.stderr)
        return None, 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="muhur",
        description="Muhur CLI: RFC 8785 JCS + RFC 6962 Merkle + SHA-256 file integrity sealer and verifier.",
    )
    parser.add_argument("--version", action="version", version=f"muhur {VERSION}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_seal = subparsers.add_parser("seal", help="Seal one or more files/directories into a SHA-256 + Merkle manifest.")
    p_seal.add_argument("paths", nargs="+", help="Files or directories to include in the manifest.")
    p_seal.add_argument("--is-id", dest="is_id", default=None, help="Unique work/evidence ID (is_id).")
    p_seal.add_argument("--output", "-o", type=pathlib.Path, default=None, help="Output manifest JSON file path.")
    p_seal.add_argument("--base-dir", type=pathlib.Path, default=None, help="Base directory for relative paths.")
    p_seal.add_argument("--prev-hash", default=ZERO_HASH, help="Optional previous 64-hex seal hash for chaining.")
    p_seal.add_argument("--timestamp", default=None, help="Optional ISO-8601 UTC timestamp override.")
    p_seal.add_argument("--meta", action="append", default=[], help="Optional metadata KEY=VALUE pair (repeatable).")
    p_seal.add_argument("--follow-symlinks", action="store_true", help="Allow following symbolic links.")

    p_verify = subparsers.add_parser("verify", help="Verify a sealed manifest and its listed files on disk.")
    p_verify.add_argument("manifest", type=pathlib.Path, help="Path to the sealed manifest JSON file.")
    p_verify.add_argument(
        "--base-dir",
        type=pathlib.Path,
        default=None,
        help="Base directory for relative file paths (defaults to manifest directory).",
    )
    p_verify.add_argument(
        "--file",
        dest="override_file",
        type=pathlib.Path,
        default=None,
        help="Optional candidate file path when verifying a single-file manifest.",
    )
    p_verify.add_argument(
        "--strict-dir",
        action="store_true",
        help="Fail if base_dir contains untracked files not listed in the manifest.",
    )
    p_verify.add_argument("--follow-symlinks", action="store_true", help="Allow following symbolic links.")

    p_sfile = subparsers.add_parser("seal-file", help="Seal a single file relative to its parent directory.")
    p_sfile.add_argument("file", type=pathlib.Path, help="Target file to seal.")
    p_sfile.add_argument("--is-id", dest="is_id", default=None, help="Unique work/evidence ID (is_id).")
    p_sfile.add_argument("--output", "-o", type=pathlib.Path, default=None, help="Output manifest JSON file path.")
    p_sfile.add_argument("--prev-hash", default=ZERO_HASH, help="Optional previous 64-hex seal hash for chaining.")
    p_sfile.add_argument("--timestamp", default=None, help="Optional ISO-8601 UTC timestamp override.")
    p_sfile.add_argument("--meta", action="append", default=[], help="Optional metadata KEY=VALUE pair (repeatable).")
    p_sfile.add_argument("--follow-symlinks", action="store_true", help="Allow following symbolic links.")

    p_vfile = subparsers.add_parser("verify-file", help="Verify a single file on disk against a single-file manifest.")
    p_vfile.add_argument("file", type=pathlib.Path, help="Target file on disk to verify.")
    p_vfile.add_argument(
        "--manifest",
        "-m",
        type=pathlib.Path,
        default=None,
        help="Path to single-file manifest JSON (defaults to <file>.muhur.json or <stem>.muhur.json).",
    )
    p_vfile.add_argument("--follow-symlinks", action="store_true", help="Allow following symbolic links.")

    p_prove = subparsers.add_parser("prove", help="Generate an O(log2 N) RFC 6962 Merkle inclusion proof for one file.")
    p_prove.add_argument("manifest", type=pathlib.Path, help="Path to the sealed manifest JSON file.")
    p_prove.add_argument("target_path", help="Normalized relative POSIX path inside the manifest.")
    p_prove.add_argument("--output", "-o", type=pathlib.Path, default=None, help="Output proof JSON file path.")

    p_vproof = subparsers.add_parser(
        "verify-proof",
        help="Verify an RFC 6962 Merkle inclusion proof and optional candidate file on disk.",
    )
    p_vproof.add_argument("proof", type=pathlib.Path, help="Path to the inclusion proof JSON file.")
    p_vproof.add_argument(
        "--file",
        dest="file_path",
        type=pathlib.Path,
        default=None,
        help="Optional path to the actual file on disk to verify bytes and SHA-256 against the proof.",
    )
    p_vproof.add_argument("--follow-symlinks", action="store_true", help="Allow following symbolic links.")

    p_pcons = subparsers.add_parser(
        "prove-consistency",
        help="Generate an O(log2 N) RFC 6962 Section 2.1.2 append-only consistency proof between two manifests.",
    )
    p_pcons.add_argument("old_manifest", type=pathlib.Path, help="Earlier (smaller/equal) sealed manifest JSON.")
    p_pcons.add_argument("new_manifest", type=pathlib.Path, help="Later (append-only superset) sealed manifest JSON.")
    p_pcons.add_argument("--output", "-o", type=pathlib.Path, default=None, help="Output consistency proof JSON path.")

    p_vcons = subparsers.add_parser(
        "verify-consistency",
        help="Verify an RFC 6962 Section 2.1.2 consistency proof in O(log2 N).",
    )
    p_vcons.add_argument("proof", type=pathlib.Path, help="Path to the consistency proof JSON file.")

    p_vchain = subparsers.add_parser(
        "verify-chain",
        help="Verify an ordered sequence of prev_hash-linked manifests.",
    )
    p_vchain.add_argument("manifests", nargs="+", type=pathlib.Path, help="Ordered manifest JSON files from oldest to newest.")
    p_vchain.add_argument("--base-dir", type=pathlib.Path, default=None, help="Optional shared base_dir override.")
    p_vchain.add_argument("--headers-only", action="store_true", help="Verify seals and chain links without reading tracked files.")
    p_vchain.add_argument("--require-genesis", action="store_true", help="Require first manifest prev_hash to equal 0^64.")
    p_vchain.add_argument("--follow-symlinks", action="store_true", help="Allow following symbolic links.")

    p_afmt = subparsers.add_parser(
        "audit-format",
        help="Audit a file against DR-KONU-MUH-18 magic-byte / PRONOM / MIME / extension rules.",
    )
    p_afmt.add_argument("file", type=pathlib.Path, help="Target file to audit.")
    p_afmt.add_argument("--mime", default=None, help="Optional declared MIME type.")
    p_afmt.add_argument("--follow-symlinks", action="store_true", help="Allow following symbolic links.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "seal":
        try:
            is_id = args.is_id or _default_is_id()
            base_dir = args.base_dir.resolve() if args.base_dir is not None else _infer_base_dir(args.paths, args.output)
            metadata = _parse_meta(args.meta) or None
            manifest = seal_files(
                args.paths,
                is_id=is_id,
                base_dir=base_dir,
                timestamp=args.timestamp,
                prev_hash=args.prev_hash,
                metadata=metadata,
                follow_symlinks=args.follow_symlinks,
            )
        except (FileNotFoundError, ValueError, TypeError, OSError) as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
            return 2

        rendered = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
        print(rendered, end="")
        return 0

    if args.command == "seal-file":
        try:
            is_id = args.is_id or _default_is_id()
            metadata = _parse_meta(args.meta) or None
            manifest = seal_file(
                args.file,
                is_id=is_id,
                timestamp=args.timestamp,
                prev_hash=args.prev_hash,
                metadata=metadata,
                follow_symlinks=args.follow_symlinks,
            )
        except (FileNotFoundError, ValueError, TypeError, OSError) as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
            return 2

        rendered = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
        print(rendered, end="")
        return 0

    if args.command == "verify":
        manifest, rc = _load_json_file(args.manifest, "Manifest", follow_symlinks=args.follow_symlinks)
        if rc != 0:
            return rc
        base_dir = args.base_dir.resolve() if args.base_dir is not None else args.manifest.resolve().parent
        report = verify_manifest(
            manifest,
            base_dir=base_dir,
            override_file=args.override_file,
            strict_dir=args.strict_dir,
            follow_symlinks=args.follow_symlinks,
            ignore_paths=[args.manifest],
        )
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ok"] else 1

    if args.command == "verify-file":
        if args.manifest is not None:
            mpath = args.manifest
        else:
            cand_exact = pathlib.Path(str(args.file) + ".muhur.json")
            cand_stem = args.file.with_suffix(".muhur.json")
            mpath = cand_exact if cand_exact.exists() else cand_stem
        manifest, rc = _load_json_file(mpath, "Manifest", follow_symlinks=args.follow_symlinks)
        if rc != 0:
            return rc
        report = verify_file(args.file, manifest, follow_symlinks=args.follow_symlinks)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ok"] else 1

    if args.command == "prove":
        manifest, rc = _load_json_file(args.manifest, "Manifest")
        if rc != 0:
            return rc
        try:
            proof = prove_file_inclusion(manifest, args.target_path)
        except (KeyError, ValueError) as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
            return 2
        rendered = json.dumps(proof, indent=2, ensure_ascii=False) + "\n"
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
        print(rendered, end="")
        return 0

    if args.command == "verify-proof":
        proof, rc = _load_json_file(args.proof, "Proof", follow_symlinks=args.follow_symlinks)
        if rc != 0:
            return rc
        report = verify_file_inclusion(
            proof,
            file_path=args.file_path,
            follow_symlinks=args.follow_symlinks,
        )
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ok"] else 1

    if args.command == "prove-consistency":
        old_m, rc1 = _load_json_file(args.old_manifest, "Old manifest")
        if rc1 != 0:
            return rc1
        new_m, rc2 = _load_json_file(args.new_manifest, "New manifest")
        if rc2 != 0:
            return rc2
        try:
            cproof = prove_consistency(old_m, new_m)
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
            return 2
        rendered = json.dumps(cproof, indent=2, ensure_ascii=False) + "\n"
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
        print(rendered, end="")
        return 0

    if args.command == "verify-consistency":
        cproof, rc = _load_json_file(args.proof, "Consistency proof")
        if rc != 0:
            return rc
        report = verify_consistency(cproof)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ok"] else 1

    if args.command == "verify-chain":
        loaded: list[Any] = []
        bdirs: list[pathlib.Path] = []
        for mp in args.manifests:
            m_obj, rc = _load_json_file(mp, "Manifest", follow_symlinks=args.follow_symlinks)
            if rc != 0:
                return rc
            loaded.append(m_obj)
            bdirs.append(args.base_dir.resolve() if args.base_dir is not None else mp.resolve().parent)
        report = verify_manifest_chain(
            loaded,
            base_dirs=bdirs,
            verify_disk_files=not args.headers_only,
            require_genesis=args.require_genesis,
            follow_symlinks=args.follow_symlinks,
        )
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ok"] else 1

    if args.command == "audit-format":
        report = audit_file_format(
            args.file,
            declared_mime=args.mime,
            follow_symlinks=args.follow_symlinks,
        )
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ok"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())

"""Muhur v0.6.1 security hardening helpers (V1-V8 + MUH-SEC-01..04) and DR-KONU-MUH-18 PRONOM/MIME format gate.

Zero external runtime dependencies. USD-only. Zero ASCII-36 characters.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import pathlib
import re
from dataclasses import dataclass
from typing import Any, Callable, Mapping

VERSION = "0.7.0"
CANONICAL_LEAF_KEYS = frozenset({"path", "sha256", "size_bytes"})

_POLYGLOT_BINARY_MARKERS: tuple[tuple[str, bytes], ...] = (
    ("ZIP_LOCAL_HEADER_PK0304", b"PK\x03\x04"),
    ("ELF_BINARY_7F454C46", b"\x7fELF"),
    ("PE_MZ_EXECUTABLE", b"MZ\x90\x00"),
)
_POLYGLOT_CI_REGEXES: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("HTML_SCRIPT_TAG", re.compile(rb"<\s*script\b", re.IGNORECASE)),
    ("HTML_SVG_ONLOAD", re.compile(rb"<\s*svg\b[^>]*on[a-z]+\s*=", re.IGNORECASE)),
    ("JAVASCRIPT_URI_SCHEME", re.compile(rb"javascript\s*:", re.IGNORECASE)),
)
_PDF_NAME_TOKEN_RE = re.compile(rb"/([^\s/<>\[\]\(\)\{\}%]{1,128})")
_PDF_HEX_ESCAPE_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
_PDF_ACTIVE_CONTENT_NAMES: frozenset[bytes] = frozenset(
    {
        b"JavaScript",
        b"JS",
        b"OpenAction",
        b"Launch",
        b"AA",
        b"EmbeddedFile",
        b"RichMedia",
        b"SubmitForm",
        b"ImportData",
        b"GoToR",
        b"GoToE",
        b"XFA",
    }
)
_PNG_IEND_CRC = b"\xae\x42\x60\x82"


def _is_valid_hex64(value: object) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def decode_pdf_name_hex(token: bytes) -> bytes:
    """Decode ISO 32000-1 Section 7.3.5 #XX hex escapes inside a PDF Name token."""
    return _PDF_HEX_ESCAPE_RE.sub(lambda m: bytes([int(m.group(1), 16)]), token)


def _find_png_iend_end(raw_bytes: bytes) -> tuple[int | None, str | None]:
    """Walk ISO/IEC 15948 PNG chunks from offset 8 to find the true first structural IEND chunk."""
    pos = 8
    total = len(raw_bytes)
    while pos + 12 <= total:
        chunk_len = int.from_bytes(raw_bytes[pos : pos + 4], "big")
        chunk_type = raw_bytes[pos + 4 : pos + 8]
        if not all((65 <= b <= 90) or (97 <= b <= 122) for b in chunk_type):
            return None, None
        next_pos = pos + 12 + chunk_len
        if next_pos > total:
            return None, None
        if chunk_type == b"IEND":
            if chunk_len != 0:
                return next_pos, "CORRUPT_PNG_IEND_CHUNK"
            crc = raw_bytes[pos + 8 : pos + 12]
            if crc != _PNG_IEND_CRC:
                return next_pos, "CORRUPT_PNG_IEND_CHUNK"
            return next_pos, None
        pos = next_pos
    return None, None


def _find_jpeg_eoi_end(raw_bytes: bytes) -> int | None:
    """Walk ITU-T T.81 JPEG marker segments from offset 2 to find the true structural EOI marker."""
    pos = 2
    total = len(raw_bytes)
    while pos + 1 < total:
        if raw_bytes[pos] != 0xFF:
            return None
        while pos < total and raw_bytes[pos] == 0xFF:
            pos += 1
        if pos >= total:
            return None
        marker = raw_bytes[pos]
        pos += 1
        if marker == 0xD9:
            return pos
        if marker == 0x00:
            return None
        if marker == 0x01 or (0xD0 <= marker <= 0xD8):
            continue
        if pos + 2 > total:
            return None
        seg_len = int.from_bytes(raw_bytes[pos : pos + 2], "big")
        if seg_len < 2 or pos + seg_len > total:
            return None
        pos += seg_len
        if marker == 0xDA:
            while pos < total:
                idx = raw_bytes.find(b"\xff", pos)
                if idx == -1:
                    return None
                j = idx + 1
                while j < total and raw_bytes[j] == 0xFF:
                    j += 1
                if j >= total:
                    return None
                nxt = raw_bytes[j]
                if nxt == 0x00 or (0xD0 <= nxt <= 0xD7):
                    pos = j + 1
                    continue
                pos = idx
                break
    return None


# --- V6: Exact RFC 8785 Section 3.2.2.3 (ECMAScript Number::toString) formatter ---
def format_jcs_number(value: int | float) -> str:
    """Format finite IEEE-754 binary64 float (or int) per RFC 8785 Section 3.2.2.3 (ES6)."""
    if isinstance(value, bool):
        raise TypeError("Boolean is not a JSON number")
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    if not isinstance(value, float):
        raise TypeError(f"Unsupported numeric type for JCS: {type(value).__name__}")
    if not math.isfinite(value):
        raise ValueError(f"Non-finite float is not permitted in canonical JSON: {value!r}")
    if value == 0.0:
        return "0"
    sign = "-" if value < 0.0 else ""
    text = repr(abs(value))
    if "e" in text or "E" in text:
        mantissa, exp_str = text.lower().split("e", 1)
        exp10 = int(exp_str)
    else:
        mantissa, exp10 = text, 0

    if "." in mantissa:
        int_part, frac_part = mantissa.split(".", 1)
    else:
        int_part, frac_part = mantissa, ""

    raw_digits = int_part + frac_part
    stripped_lead = raw_digits.lstrip("0")
    lead_zeros = len(raw_digits) - len(stripped_lead)
    digits = stripped_lead.rstrip("0")
    k = len(digits)
    # n satisfies: abs(value) = 0.<digits> * 10^n
    n = len(int_part) - lead_zeros + exp10

    if k <= n <= 21:
        return f"{sign}{digits}{'0' * (n - k)}"
    if 0 < n <= 21:
        return f"{sign}{digits[:n]}.{digits[n:]}"
    if -6 < n <= 0:
        return f"{sign}0.{'0' * (-n)}{digits}"
    exp_out = n - 1
    exp_sign = "+" if exp_out >= 0 else "-"
    if k == 1:
        return f"{sign}{digits}e{exp_sign}{abs(exp_out)}"
    return f"{sign}{digits[0]}.{digits[1:]}e{exp_sign}{abs(exp_out)}"


def serialize_jcs_v060(obj: Any) -> str:
    """Serialize JSON value deterministically per RFC 8785 (UTF-16BE key sort + ES6 numbers)."""
    if obj is None:
        return "null"
    if obj is True:
        return "true"
    if obj is False:
        return "false"
    if isinstance(obj, int):
        return str(obj)
    if isinstance(obj, float):
        return format_jcs_number(obj)
    if isinstance(obj, str):
        return json.dumps(obj, ensure_ascii=False, allow_nan=False)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(serialize_jcs_v060(item) for item in obj) + "]"
    if isinstance(obj, dict):
        for k in obj.keys():
            if not isinstance(k, str):
                raise TypeError(f"JSON object keys must be str, got {type(k).__name__}")
        ordered_keys = sorted(obj.keys(), key=lambda s: s.encode("utf-16-be"))
        return "{" + ",".join(
            f"{json.dumps(k, ensure_ascii=False, allow_nan=False)}:{serialize_jcs_v060(obj[k])}"
            for k in ordered_keys
        ) + "}"
    raise TypeError(f"Unsupported type for canonical JSON: {type(obj).__name__}")


# --- V3: Strict JSON loader rejecting duplicate keys at every nesting depth ---
def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError(f"INVALID_DUPLICATE_JSON_KEY:{key}")
        out[key] = val
    return out


def load_json_strict(text: str) -> Any:
    """Parse JSON while failing closed on duplicate object keys and NaN/Infinity constants."""
    def _bad_constant(token: str) -> Any:
        raise ValueError(f"NON_FINITE_JSON_CONSTANT:{token}")

    return json.loads(
        text,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_bad_constant,
    )


# --- V2 & V5: Strict canonical POSIX relative path validation ---
def is_canonical_rel_posix(rel_str: object) -> bool:
    """Accept only canonical relative POSIX paths without NUL, backslashes, '//', '.', or '..'."""
    if not isinstance(rel_str, str) or not rel_str:
        return False
    if "\x00" in rel_str or "\\" in rel_str:
        return False
    if rel_str.startswith("/") or rel_str.endswith("/") or "//" in rel_str:
        return False
    pure = pathlib.PurePosixPath(rel_str)
    if "." in pure.parts or ".." in pure.parts:
        return False
    return pure.as_posix() == rel_str


def validate_canonical_leaf_entry_keys(entry: Mapping[str, Any]) -> bool:
    """Reject unhashed extra or missing fields in Merkle inclusion proof leaf entries (V5)."""
    return frozenset(entry.keys()) == CANONICAL_LEAF_KEYS


def validate_leaf_entry_strict(entry: object) -> list[str]:
    """Enforce V2 + V5 strict leaf entry schema and canonical POSIX path invariants."""
    if not isinstance(entry, Mapping):
        return ["INVALID_ENTRY_TYPE"]
    errors: list[str] = []
    if not validate_canonical_leaf_entry_keys(entry):
        errors.append("NON_CANONICAL_ENTRY_KEYS")
    path_val = entry.get("path")
    if not is_canonical_rel_posix(path_val):
        errors.append(f"INVALID_PATH:{path_val}")
    sha_val = entry.get("sha256")
    if not _is_valid_hex64(sha_val):
        errors.append("INVALID_ENTRY_SHA256")
    size_val = entry.get("size_bytes")
    if isinstance(size_val, bool) or not isinstance(size_val, int) or size_val < 0:
        errors.append("INVALID_ENTRY_SIZE_BYTES")
    return errors


# --- V4: Anchor-bounded symlink inspection ---
def has_any_symlink_component(
    path: str | pathlib.Path,
    anchor: str | pathlib.Path | None = None,
) -> bool:
    """Return True if path itself is a symlink or has a symlink component within anchor."""
    raw = pathlib.Path(path)
    if raw.is_symlink():
        return True

    if anchor is not None:
        anchor_path = pathlib.Path(anchor)
        anchor_resolved = anchor_path.resolve()
        candidate = raw if raw.is_absolute() else (anchor_path / raw)
        if candidate.is_symlink():
            return True

        try:
            rel = candidate.relative_to(anchor_path)
            current = anchor_path
            for part in rel.parts:
                current = current / part
                if current.is_symlink():
                    return True
            return False
        except ValueError:
            pass

        try:
            rel = candidate.relative_to(anchor_resolved)
            current = anchor_resolved
            for part in rel.parts:
                current = current / part
                if current.is_symlink():
                    return True
            return False
        except ValueError:
            pass

        cur = candidate
        while True:
            if cur == anchor_path or cur == anchor_resolved:
                break
            try:
                if cur.resolve() == anchor_resolved:
                    parent_res = cur.parent.resolve()
                    try:
                        parent_res.relative_to(anchor_resolved)
                    except ValueError:
                        break
            except OSError:
                pass
            if cur.is_symlink():
                return True
            parent = cur.parent
            if parent == cur:
                break
            cur = parent
        return False

    if not raw.is_absolute():
        current = pathlib.Path.cwd()
        for part in raw.parts:
            current = current / part
            if current.is_symlink():
                return True
        return False
    parent = raw.parent
    if parent != raw and parent.is_symlink():
        if len(parent.parts) == 2 and str(parent) in {"/var", "/tmp", "/etc"}:
            try:
                if str(parent.resolve()) == f"/private{parent}":
                    return False
            except OSError:
                pass
        return True
    return False


def load_json_file_strict(
    path: str | pathlib.Path,
    *,
    follow_symlinks: bool = False,
    anchor: str | pathlib.Path | None = None,
) -> Any:
    """Load a JSON file while enforcing V3 (no duplicate keys) and V4 (anchor-bounded symlinks)."""
    p = pathlib.Path(path)
    if not follow_symlinks and has_any_symlink_component(p, anchor=anchor):
        raise ValueError(f"SYMLINK_REJECTED:{p}")
    if anchor is not None:
        try:
            p.resolve().relative_to(pathlib.Path(anchor).resolve())
        except ValueError as exc:
            raise ValueError(f"OUTSIDE_ANCHOR:{p}") from exc
    if not p.exists() or not p.is_file():
        raise FileNotFoundError(f"MISSING_FILE:{p}")
    return load_json_strict(p.read_text(encoding="utf-8"))


# --- V1: All-or-nothing seal-chain triple validator for inclusion proofs ---
def validate_proof_seal_triple(
    prev_hash: object,
    manifest_sha256: object,
    seal_sha256: object,
    *,
    is_valid_hex64: Callable[[object], bool] = _is_valid_hex64,
    sha256_bytes: Callable[[bytes], str] = _sha256_bytes,
) -> list[str]:
    """Enforce all-or-nothing presence and cryptographic binding of (prev_hash, manifest_sha256, seal_sha256)."""
    present = [v is not None for v in (prev_hash, manifest_sha256, seal_sha256)]
    if not any(present):
        return []
    errors: list[str] = []
    if not all(present):
        errors.append("INCOMPLETE_SEAL_TRIPLE")
    if prev_hash is not None and not is_valid_hex64(prev_hash):
        errors.append("INVALID_PREV_HASH")
    if manifest_sha256 is not None and not is_valid_hex64(manifest_sha256):
        errors.append("INVALID_MANIFEST_SHA256_FORMAT")
    if seal_sha256 is not None and not is_valid_hex64(seal_sha256):
        errors.append("INVALID_SEAL_SHA256_FORMAT")
    if not errors:
        expected_seal = sha256_bytes(f"{prev_hash}:{manifest_sha256}".encode("utf-8"))
        if not hmac.compare_digest(expected_seal, str(seal_sha256)):
            errors.append("SEAL_SHA256_MISMATCH")
    return errors


def audit_inclusion_proof_v060(
    proof: Mapping[str, Any],
    *,
    file_path: str | pathlib.Path | None = None,
    follow_symlinks: bool = False,
    anchor: str | pathlib.Path | None = None,
) -> list[str]:
    """Run V1 + V2 + V4 + V5 pre-verification hardening checks on an inclusion proof dict."""
    errors: list[str] = []
    errors.extend(
        validate_proof_seal_triple(
            proof.get("prev_hash"),
            proof.get("manifest_sha256"),
            proof.get("seal_sha256"),
        )
    )
    errors.extend(validate_leaf_entry_strict(proof.get("entry")))
    if file_path is not None and not follow_symlinks and has_any_symlink_component(file_path, anchor=anchor):
        errors.append(f"SYMLINK_REJECTED:{file_path}")
    return errors


# --- DR-KONU-MUH-18 (Hardened V7-V8 + MUH-SEC-01..04): Digital Archive Format / PRONOM-PUID / MIME Gate ---
@dataclass(frozen=True)
class FormatProfile:
    format_id: str
    pronom_puid: str
    canonical_mime: str
    allowed_extensions: frozenset[str]


SUPPORTED_PROFILES: dict[str, FormatProfile] = {
    "pdf": FormatProfile("pdf", "fmt/18", "application/pdf", frozenset({".pdf"})),
    "png": FormatProfile("png", "fmt/11", "image/png", frozenset({".png"})),
    "jpeg": FormatProfile("jpeg", "fmt/43", "image/jpeg", frozenset({".jpg", ".jpeg"})),
    "gif": FormatProfile("gif", "fmt/4", "image/gif", frozenset({".gif"})),
    "tiff": FormatProfile("tiff", "fmt/353", "image/tiff", frozenset({".tif", ".tiff"})),
    "webp": FormatProfile("webp", "fmt/568", "image/webp", frozenset({".webp"})),
    "bmp": FormatProfile("bmp", "fmt/116", "image/bmp", frozenset({".bmp"})),
}


def detect_magic_format(data: bytes) -> tuple[str | None, str | None]:
    """Detect archive format from magic bytes; return (format_id, anomaly_code)."""
    if len(data) < 4:
        return None, "TRUNCATED_OR_CORRUPT"
    if data.startswith(b"%PDF-"):
        if len(data) < 8 or data[5:6] not in b"12" or data[6:7] != b".":
            return "pdf", "CORRUPT_HEADER"
        return "pdf", None
    if b"%PDF-" in data[:1024]:
        return "pdf", "POLYGLOT_HEADER_OFFSET"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        if len(data) < 24 or data[12:16] != b"IHDR":
            return "png", "CORRUPT_HEADER"
        return "png", None
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg", None
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif", None
    if data.startswith((b"II\x2a\x00", b"MM\x00\x2a")):
        return "tiff", None
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp", None
    if data.startswith(b"BM") and len(data) >= 14:
        return "bmp", None
    return None, "UNSUPPORTED_FORMAT"


def scan_archive_payload_anomalies(
    detected_id: str,
    raw_bytes: bytes,
    *,
    strict_trailer: bool = False,
) -> list[str]:
    """V7-V8 + MUH-SEC-01..03 full-file polyglot, hex-decoded PDF active-content, and structural trailer scanner."""
    anomalies: list[str] = []
    for marker_name, marker_bytes in _POLYGLOT_BINARY_MARKERS:
        if marker_bytes in raw_bytes:
            anomalies.append(f"POLYGLOT_PAYLOAD_DETECTED:{marker_name}")
    for marker_name, pattern in _POLYGLOT_CI_REGEXES:
        if pattern.search(raw_bytes):
            anomalies.append(f"POLYGLOT_PAYLOAD_DETECTED:{marker_name}")
    if detected_id != "pdf" and b"%PDF-" in raw_bytes:
        anomalies.append("POLYGLOT_EMBEDDED_PDF_IN_IMAGE")

    if detected_id == "pdf":
        # MUH-SEC-01: Decode ISO 32000-1 Section 7.3.5 #XX escapes in PDF Name tokens
        for m in _PDF_NAME_TOKEN_RE.finditer(raw_bytes):
            raw_tok = m.group(1)
            decoded_tok = decode_pdf_name_hex(raw_tok) if b"#" in raw_tok else raw_tok
            if decoded_tok in _PDF_ACTIVE_CONTENT_NAMES:
                tok_str = decoded_tok.decode("ascii", errors="ignore")
                code = f"PDF_ACTIVE_CONTENT_DETECTED:{tok_str}"
                if code not in anomalies:
                    anomalies.append(code)
        # MUH-SEC-03: Scan full buffer for %%EOF (prevents >1024-byte post-EOF smuggling)
        idx = raw_bytes.rfind(b"%%EOF")
        if idx == -1:
            if strict_trailer:
                anomalies.append("MISSING_EOF_TRAILER")
        elif raw_bytes[idx + 5 :].strip(b" \t\r\n\x00"):
            anomalies.append("TRAILING_PAYLOAD_AFTER_EOF")

    elif detected_id == "png":
        # MUH-SEC-02: Walk true PNG chunks to defeat spoofed trailing IEND chunks
        iend_end, iend_err = _find_png_iend_end(raw_bytes)
        if iend_end is not None:
            if iend_err is not None:
                anomalies.append(iend_err)
            if iend_end < len(raw_bytes):
                anomalies.append("TRAILING_PAYLOAD_AFTER_IEND")
        else:
            first_idx = raw_bytes.find(b"IEND")
            if first_idx == -1:
                if strict_trailer:
                    anomalies.append("MISSING_EOF_TRAILER")
            elif len(raw_bytes[first_idx + 4 :]) > 4:
                anomalies.append("TRAILING_PAYLOAD_AFTER_IEND")

    elif detected_id == "jpeg":
        # MUH-SEC-02b: Walk true JPEG marker segments to defeat spoofed trailing EOI markers
        eoi_end = _find_jpeg_eoi_end(raw_bytes)
        if eoi_end is not None:
            if eoi_end < len(raw_bytes):
                anomalies.append("TRAILING_PAYLOAD_AFTER_EOI")
        else:
            first_idx = raw_bytes.find(b"\xff\xd9")
            if first_idx == -1:
                if strict_trailer:
                    anomalies.append("MISSING_EOF_TRAILER")
            elif raw_bytes[first_idx + 2 :]:
                anomalies.append("TRAILING_PAYLOAD_AFTER_EOI")

    return anomalies


def audit_file_format(
    path: str | pathlib.Path,
    *,
    declared_mime: str | None = None,
    follow_symlinks: bool = False,
    anchor: str | pathlib.Path | None = None,
    strict_trailer: bool = False,
    max_scan_bytes: int = 16 * 1024 * 1024,
) -> dict[str, Any]:
    """Classify archival file into disjoint DR-KONU-MUH-18 verdicts separating unsupported formats from mislabels."""
    p = pathlib.Path(path)
    if not follow_symlinks and has_any_symlink_component(p, anchor=anchor):
        return {
            "ok": False,
            "path": str(p),
            "detected_format": None,
            "pronom_puid": None,
            "expected_mime": None,
            "declared_mime": None,
            "extension": p.suffix.lower(),
            "verdict": "SYMLINK_REJECTED",
            "errors": ["SYMLINK_REJECTED"],
        }
    if anchor is not None:
        try:
            p.resolve().relative_to(pathlib.Path(anchor).resolve())
        except ValueError:
            return {
                "ok": False,
                "path": str(p),
                "detected_format": None,
                "pronom_puid": None,
                "expected_mime": None,
                "declared_mime": None,
                "extension": p.suffix.lower(),
                "verdict": "OUTSIDE_ANCHOR",
                "errors": ["OUTSIDE_ANCHOR"],
            }
    if not p.exists() or not p.is_file():
        return {
            "ok": False,
            "path": str(p),
            "detected_format": None,
            "pronom_puid": None,
            "expected_mime": None,
            "declared_mime": None,
            "extension": p.suffix.lower(),
            "verdict": "MISSING_FILE",
            "errors": ["MISSING_FILE"],
        }

    with p.open("rb") as fh:
        raw_bytes = fh.read(max_scan_bytes + 1)

    exceeded_scan_limit = len(raw_bytes) > max_scan_bytes
    if exceeded_scan_limit:
        raw_bytes = raw_bytes[:max_scan_bytes]

    detected_id, anomaly = detect_magic_format(raw_bytes[:2048])
    ext = p.suffix.lower()
    norm_mime = declared_mime.split(";", 1)[0].strip().lower() if isinstance(declared_mime, str) else None

    if detected_id is None:
        code = anomaly or "UNSUPPORTED_FORMAT"
        errs = [code]
        if exceeded_scan_limit:
            errs.append("FILE_EXCEEDS_MAX_SCAN_BYTES")
        return {
            "ok": False,
            "path": p.name,
            "detected_format": None,
            "pronom_puid": None,
            "expected_mime": None,
            "declared_mime": norm_mime,
            "extension": ext,
            "verdict": code,
            "errors": errs,
        }

    profile = SUPPORTED_PROFILES[detected_id]
    errors: list[str] = []
    if anomaly is not None:
        errors.append(anomaly)
    # MUH-SEC-04: Fail closed when file exceeds max_scan_bytes (no silent tail truncation)
    if exceeded_scan_limit:
        errors.append("FILE_EXCEEDS_MAX_SCAN_BYTES")
    payload_anomalies = scan_archive_payload_anomalies(
        detected_id, raw_bytes, strict_trailer=strict_trailer
    )
    errors.extend(payload_anomalies)
    if ext not in profile.allowed_extensions:
        errors.append("EXTENSION_MISMATCH")
    if norm_mime is not None and norm_mime != profile.canonical_mime:
        errors.append("MIME_MISMATCH")

    if not errors:
        verdict = "OK"
    elif anomaly is not None:
        verdict = anomaly
    elif exceeded_scan_limit:
        verdict = "FILE_EXCEEDS_MAX_SCAN_BYTES"
    elif payload_anomalies:
        verdict = payload_anomalies[0]
    elif "EXTENSION_MISMATCH" in errors and "MIME_MISMATCH" in errors:
        verdict = "DUAL_LABEL_MISMATCH"
    else:
        verdict = errors[0]

    return {
        "ok": len(errors) == 0,
        "path": p.name,
        "detected_format": profile.format_id,
        "pronom_puid": profile.pronom_puid,
        "expected_mime": profile.canonical_mime,
        "declared_mime": norm_mime,
        "extension": ext,
        "verdict": verdict,
        "errors": errors,
    }

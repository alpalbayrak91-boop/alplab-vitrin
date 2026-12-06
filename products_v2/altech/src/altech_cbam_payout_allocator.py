"""AlTech EU CBAM 2026 Exact-Decimal Payout & Liability Split Allocator (v1.2.3 hardened).

Verifier-First, 0 ast.Assert (python3 -O safe), 0 chr(36), USD-only.
Allocates EU CBAM 2026 settlement liabilities (Art. 21(1a) quarterly-weighted liability,
Art. 23 repurchase recovery, Art. 24 forfeiture loss, Art. 26 non-surrender shortfall)
across internal cost centers, business units, or pass-through suppliers using exact
Fraction-based Hamilton Largest-Remainder apportionment with lexicographic tie-breaking,
cryptographic settlement SHA-256 tamper-chain verification, exact high-precision Decimal
context scaling (CE-1/CE-4), mantissa/tuple-exponent DoS guards (CE-2), early chr(36)
error sanitization (CE-3), exact exponent coarsening without Rounded false traps (CE-5),
lone UTF-16 surrogate fail-closed rejection (CE-PAY-1), fixed-point format(d, 'f')
serialization on quantum_usd & weights (CE-PAY-2), and strict non-bool reporting_year &
full-string control-char-free EORI/header validation (CE-PAY-3).
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, Inexact, InvalidOperation, Overflow, Rounded, localcontext
from fractions import Fraction
import hashlib
import json
import re
from typing import Any, Dict, Mapping, Sequence

from altech_cbam_xml_exporter import CbamExportValidationError  # type: ignore

ALLOCATOR_SCHEMA_VERSION = "ALTECH-CBAM26-ALLOC-V1.1.0"
EXPECTED_SETTLEMENT_SCHEMA = "ALTECH-CBAM26-SETTLEMENT-V1.3.1"
TOOL_VERSION = "1.2.3"
MAX_DECIMAL_ABS_EXPONENT = 18
MAX_DECIMAL_TUPLE_EXPONENT = 18
MAX_DECIMAL_DIGITS = 40
_HEX_CHARS = frozenset("0123456789abcdef")
_UNICODE_LINE_SEPS = frozenset({"\u0085", "\u2028", "\u2029"})
_EORI_STRICT_RE = re.compile(r"\A[A-Z]{2}[A-Z0-9]{1,15}\Z")
_CLEAN_SINGLE_LINE_RE = re.compile(r"\A[^\x00-\x1f\x7f\u0085\u2028\u2029\ud800-\udfff]*\Z")

_SETTLEMENT_FIELD_PATHS: Dict[str, tuple[str, str]] = {
    "art21_quarterly_weighted_liability_usd": (
        "pricing_reconciliation",
        "art21_quarterly_weighted_liability_usd",
    ),
    "flat_mean_price_liability_usd": (
        "pricing_reconciliation",
        "flat_mean_price_liability_usd",
    ),
    "naive_crossing_quarter_liability_usd": (
        "pricing_reconciliation",
        "naive_crossing_quarter_liability_usd",
    ),
    "repurchase_recovery_usd": (
        "art23_repurchase_and_art24_cancellation",
        "repurchase_recovery_usd",
    ),
    "forfeiture_loss_usd": (
        "art23_repurchase_and_art24_cancellation",
        "forfeiture_loss_usd",
    ),
    "art26_penalty_usd": (
        "art26_non_surrender_risk",
        "art26_penalty_usd",
    ),
    "mandatory_catchup_surrender_usd": (
        "art26_non_surrender_risk",
        "mandatory_catchup_surrender_usd",
    ),
    "total_shortfall_exposure_usd": (
        "art26_non_surrender_risk",
        "total_shortfall_exposure_usd",
    ),
}


@dataclass(frozen=True)
class AllocationAuditResult:
    passed: bool
    reason: str
    total_units: int
    allocated_units: int
    max_quota_error: Fraction


def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _contains_surrogate_obj(obj: Any) -> bool:
    if isinstance(obj, str):
        return _has_surrogate(obj)
    if isinstance(obj, Mapping):
        return any(_contains_surrogate_obj(k) or _contains_surrogate_obj(v) for k, v in obj.items())
    if isinstance(obj, Sequence) and not isinstance(obj, (bytes, bytearray)):
        return any(_contains_surrogate_obj(item) for item in obj)
    return False


def _sanitize_err(value: Any, max_len: int = 64) -> str:
    raw = str(value)
    cleaned_chars = []
    for ch in raw:
        code = ord(ch)
        if ch == chr(36):
            cleaned_chars.append("<CHR36_REDACTED>")
        elif code < 32 or code == 127 or (0xD800 <= code <= 0xDFFF) or ch in _UNICODE_LINE_SEPS:
            cleaned_chars.append("?")
        else:
            cleaned_chars.append(ch)
    cleaned = "".join(cleaned_chars)
    if len(cleaned) > max_len:
        return cleaned[:max_len] + "..."
    return cleaned


def _to_fraction(value: Decimal) -> Fraction:
    if not isinstance(value, Decimal):
        raise TypeError("Expected Decimal value")
    if not value.is_finite():
        raise ValueError("Non-finite Decimal is not allowed")
    tup = value.as_tuple()
    exp = tup.exponent
    if not isinstance(exp, int) or abs(exp) > MAX_DECIMAL_TUPLE_EXPONENT:
        raise ValueError(
            f"Decimal tuple exponent out of safe bounds (|{exp}| > {MAX_DECIMAL_TUPLE_EXPONENT})"
        )
    if len(tup.digits) > MAX_DECIMAL_DIGITS:
        raise ValueError(
            f"Decimal digit count out of safe bounds ({len(tup.digits)} > {MAX_DECIMAL_DIGITS})"
        )
    if value != 0 and abs(value.adjusted()) > MAX_DECIMAL_ABS_EXPONENT:
        raise ValueError(
            f"Decimal exponent out of safe bounds (|{value.adjusted()}| > {MAX_DECIMAL_ABS_EXPONENT})"
        )
    return Fraction(value)


def _units_to_decimal(units: int, quantum: Decimal) -> Decimal:
    q_digits = len(quantum.as_tuple().digits)
    needed_prec = max(64, len(str(abs(units))) + q_digits + 16)
    try:
        with localcontext() as ctx:
            ctx.prec = needed_prec
            ctx.traps[Inexact] = True
            ctx.traps[Rounded] = True
            ctx.traps[InvalidOperation] = True
            ctx.traps[Overflow] = True
            return Decimal(units) * quantum
    except (Inexact, Rounded, InvalidOperation, Overflow) as exc:
        raise ValueError(f"Exact decimal scaling failed: {_sanitize_err(exc)}") from exc


def _format_decimal_plain(value: Decimal) -> str:
    """Format any finite verified Decimal in fixed-point notation (never scientific E notation)."""
    if not isinstance(value, Decimal) or not value.is_finite():
        raise ValueError("Expected finite Decimal for plain formatting")
    tup = value.as_tuple()
    exp = tup.exponent if isinstance(tup.exponent, int) else 0
    if value == 0:
        if exp < 0:
            needed_prec = max(64, abs(exp) + 16)
            with localcontext() as ctx:
                ctx.prec = needed_prec
                return format(Decimal(0).quantize(Decimal(1).scaleb(exp)), "f")
        return "0"
    unsigned = value.copy_abs() if value.is_signed() else value
    rendered = format(unsigned, "f")
    return f"-{rendered}" if value < 0 else rendered


def _format_exact_decimal(value: Decimal, quantum: Decimal) -> str:
    if value == 0:
        value = Decimal(0)
    v_tup = value.as_tuple()
    q_tup = quantum.as_tuple()
    v_exp = v_tup.exponent if isinstance(v_tup.exponent, int) else 0
    q_exp = q_tup.exponent if isinstance(q_tup.exponent, int) else 0
    needed_prec = max(64, len(v_tup.digits) + abs(v_exp) + abs(q_exp) + 16)
    try:
        with localcontext() as ctx:
            ctx.prec = needed_prec
            ctx.traps[Inexact] = True
            ctx.traps[Rounded] = False
            ctx.traps[InvalidOperation] = True
            ctx.traps[Overflow] = True
            quantized = value.quantize(quantum)
    except (Inexact, InvalidOperation, Overflow) as exc:
        raise CbamExportValidationError(
            f"EXACT_DECIMAL_FORMAT_FAILED:{_sanitize_err(exc)}"
        ) from exc
    return format(quantized, "f")


def _validate_recipient_id(recipient_id: object) -> str:
    if not isinstance(recipient_id, str) or not recipient_id.strip():
        raise ValueError("recipient_id must be a non-empty string")
    if _has_surrogate(recipient_id):
        raise ValueError("recipient_id must not contain UTF-16 surrogate code points")
    if recipient_id != recipient_id.strip():
        raise ValueError("recipient_id must not have leading or trailing whitespace")
    if not _CLEAN_SINGLE_LINE_RE.match(recipient_id):
        raise ValueError("recipient_id must not contain ASCII or Unicode control characters")
    if chr(36) in recipient_id:
        raise ValueError("recipient_id must not contain forbidden chr(36)")
    return recipient_id


Tuple_EoriYear = tuple[str, int]


def _validate_settlement_header_fields(settlement_result: Mapping[str, Any]) -> Tuple_EoriYear:
    if _contains_surrogate_obj(settlement_result):
        raise CbamExportValidationError("FORBIDDEN_UTF16_SURROGATE_IN_SETTLEMENT_INPUT")

    if "schema" in settlement_result:
        raw_schema = settlement_result.get("schema")
        if not isinstance(raw_schema, str) or not _CLEAN_SINGLE_LINE_RE.match(raw_schema):
            raise CbamExportValidationError("INVALID_SETTLEMENT_SCHEMA_HEADER")
        if raw_schema != EXPECTED_SETTLEMENT_SCHEMA:
            raise CbamExportValidationError(
                f"UNSUPPORTED_SETTLEMENT_SCHEMA:{_sanitize_err(raw_schema)}"
            )

    raw_eori = settlement_result.get("importer_eori")
    if not isinstance(raw_eori, str) or not raw_eori:
        raise CbamExportValidationError("INVALID_SETTLEMENT_IMPORTER_EORI")
    if chr(36) in raw_eori:
        raise CbamExportValidationError("FORBIDDEN_CHR36_IN_IMPORTER_EORI")
    if not _CLEAN_SINGLE_LINE_RE.match(raw_eori) or not _EORI_STRICT_RE.match(raw_eori):
        raise CbamExportValidationError(
            f"INVALID_SETTLEMENT_IMPORTER_EORI:{_sanitize_err(raw_eori)}"
        )

    raw_year = settlement_result.get("reporting_year")
    if isinstance(raw_year, bool) or not isinstance(raw_year, int) or raw_year < 2026 or raw_year > 2100:
        raise CbamExportValidationError(
            f"INVALID_SETTLEMENT_REPORTING_YEAR:{_sanitize_err(raw_year)}"
        )

    for str_key in ("declarant_name", "legal_basis", "currency_policy", "settlement_receipt_id"):
        if str_key in settlement_result and settlement_result[str_key] is not None:
            sval = settlement_result[str_key]
            if not isinstance(sval, str) or not _CLEAN_SINGLE_LINE_RE.match(sval):
                raise CbamExportValidationError(f"INVALID_SETTLEMENT_HEADER_STRING:{str_key}")
            if chr(36) in sval:
                raise CbamExportValidationError(f"FORBIDDEN_CHR36_IN_SETTLEMENT_HEADER:{str_key}")

    return raw_eori, raw_year


def verify_settlement_receipt_integrity(settlement_result: Mapping[str, Any]) -> bool:
    """Verify canonical SHA-256, header invariants, and ALTECHS receipt ID of a 2026 settlement."""
    if not isinstance(settlement_result, Mapping):
        raise CbamExportValidationError("SETTLEMENT_RESULT_MUST_BE_MAPPING")

    claimed_sha = settlement_result.get("settlement_sha256")
    if not isinstance(claimed_sha, str) or not claimed_sha:
        raise CbamExportValidationError("MISSING_SETTLEMENT_SHA256")
    if len(claimed_sha) != 64 or not all(ch in _HEX_CHARS for ch in claimed_sha):
        raise CbamExportValidationError("INVALID_SETTLEMENT_SHA256_FORMAT")

    _validate_settlement_header_fields(settlement_result)

    body = {
        k: v
        for k, v in settlement_result.items()
        if k not in ("settlement_sha256", "settlement_receipt_id")
    }
    try:
        canonical = json.dumps(
            body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        )
    except (TypeError, ValueError) as exc:
        raise CbamExportValidationError(
            f"SETTLEMENT_CANONICALIZATION_FAILED:{_sanitize_err(exc)}"
        ) from exc
    if chr(36) in canonical:
        raise CbamExportValidationError("FORBIDDEN_CHR36_IN_SETTLEMENT_INPUT")

    expected_sha = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    if claimed_sha != expected_sha:
        raise CbamExportValidationError("SETTLEMENT_SHA256_MISMATCH")

    expected_id = f"ALTECHS-{expected_sha[:12].upper()}"
    claimed_id = settlement_result.get("settlement_receipt_id")
    if claimed_id != expected_id:
        raise CbamExportValidationError("SETTLEMENT_RECEIPT_ID_MISMATCH")

    return True


def allocate_exact_shares(
    total: Decimal,
    weights: Mapping[str, Decimal],
    quantum: Decimal = Decimal("0.01"),
) -> Dict[str, Decimal]:
    """Allocate total across weighted recipients using exact Hamilton Largest-Remainder."""
    if not isinstance(weights, Mapping) or not weights:
        raise ValueError("weights must not be empty")

    q_frac = _to_fraction(quantum)
    if q_frac <= 0:
        raise ValueError("quantum must be positive")

    t_frac = _to_fraction(total)
    if t_frac < 0:
        raise ValueError("total must be non-negative")

    units_frac = t_frac / q_frac
    if units_frac.denominator != 1:
        raise ValueError("total must be an exact integer multiple of quantum")
    total_units = units_frac.numerator

    parsed_weights: Dict[str, Fraction] = {}
    weight_sum = Fraction(0)
    for recipient_id, w in weights.items():
        clean_id = _validate_recipient_id(recipient_id)
        w_frac = _to_fraction(w)
        if w_frac <= 0:
            raise ValueError(f"weight for {clean_id} must be positive")
        parsed_weights[clean_id] = w_frac
        weight_sum += w_frac

    floors: Dict[str, int] = {}
    remainders: Dict[str, Fraction] = {}
    floor_sum = 0

    for recipient_id, w_frac in parsed_weights.items():
        quota = Fraction(total_units) * w_frac / weight_sum
        floored = quota.numerator // quota.denominator
        floors[recipient_id] = floored
        remainders[recipient_id] = quota - floored
        floor_sum += floored

    deficit = total_units - floor_sum
    ranked = sorted(
        parsed_weights.keys(),
        key=lambda rid: (-remainders[rid], rid),
    )
    for rid in ranked[:deficit]:
        floors[rid] += 1

    return {
        rid: _units_to_decimal(floors[rid], quantum)
        for rid in sorted(floors.keys())
    }


def verify_conservation_and_bounds(
    total: Decimal,
    weights: Mapping[str, Decimal],
    shares: Mapping[str, Decimal],
    quantum: Decimal = Decimal("0.01"),
) -> AllocationAuditResult:
    """Independently verify exact conservation and <1-quantum Hamilton error bound."""
    if not isinstance(weights, Mapping) or not weights:
        return AllocationAuditResult(False, "EMPTY_WEIGHTS", 0, 0, Fraction(0))
    if not isinstance(shares, Mapping) or set(weights.keys()) != set(shares.keys()):
        return AllocationAuditResult(False, "RECIPIENT_MISMATCH", 0, 0, Fraction(0))

    try:
        q_frac = _to_fraction(quantum)
    except (TypeError, ValueError) as exc:
        return AllocationAuditResult(False, f"INVALID_INPUT:{_sanitize_err(exc)}", 0, 0, Fraction(0))
    if q_frac <= 0:
        return AllocationAuditResult(False, "NON_POSITIVE_QUANTUM", 0, 0, Fraction(0))

    try:
        t_frac = _to_fraction(total)
    except (TypeError, ValueError) as exc:
        return AllocationAuditResult(False, f"INVALID_INPUT:{_sanitize_err(exc)}", 0, 0, Fraction(0))
    if t_frac < 0:
        return AllocationAuditResult(False, "NEGATIVE_TOTAL", 0, 0, Fraction(0))

    total_units_frac = t_frac / q_frac
    if total_units_frac.denominator != 1:
        return AllocationAuditResult(False, "UNQUANTIZED_TOTAL", 0, 0, Fraction(0))
    total_units = total_units_frac.numerator

    parsed_weights: Dict[str, Fraction] = {}
    weight_sum = Fraction(0)
    for rid, w in weights.items():
        try:
            clean_rid = _validate_recipient_id(rid)
            w_frac = _to_fraction(w)
        except (TypeError, ValueError) as exc:
            return AllocationAuditResult(False, f"INVALID_INPUT:{_sanitize_err(exc)}", total_units, 0, Fraction(0))
        if w_frac <= 0:
            return AllocationAuditResult(False, f"NON_POSITIVE_WEIGHT:{clean_rid}", total_units, 0, Fraction(0))
        parsed_weights[clean_rid] = w_frac
        weight_sum += w_frac

    allocated_units = 0
    max_error = Fraction(0)

    for rid, share in shares.items():
        try:
            s_frac = _to_fraction(share)
        except (TypeError, ValueError) as exc:
            return AllocationAuditResult(False, f"INVALID_INPUT:{_sanitize_err(exc)}", total_units, 0, Fraction(0))
        if s_frac < 0:
            return AllocationAuditResult(False, f"NEGATIVE_SHARE:{_sanitize_err(rid)}", total_units, 0, Fraction(0))
        u_frac = s_frac / q_frac
        if u_frac.denominator != 1:
            return AllocationAuditResult(False, f"UNQUANTIZED_SHARE:{_sanitize_err(rid)}", total_units, 0, Fraction(0))
        u_int = u_frac.numerator
        allocated_units += u_int
        exact_quota = Fraction(total_units) * parsed_weights[rid] / weight_sum
        err = abs(Fraction(u_int) - exact_quota)
        if err > max_error:
            max_error = err

    if allocated_units != total_units:
        return AllocationAuditResult(False, "CONSERVATION_VIOLATION", total_units, allocated_units, max_error)

    if max_error >= 1:
        return AllocationAuditResult(False, "QUOTA_BOUND_VIOLATION", total_units, allocated_units, max_error)

    return AllocationAuditResult(True, "OK", total_units, allocated_units, max_error)


def _parse_usd_string(raw: Any, field: str) -> Decimal:
    if isinstance(field, str) and _has_surrogate(field):
        raise CbamExportValidationError("FORBIDDEN_UTF16_SURROGATE_IN_FIELD")
    safe_field = _sanitize_err(field)
    if not isinstance(raw, str):
        raise CbamExportValidationError(f"INVALID_USD_FIELD_TYPE:{safe_field}")
    if _has_surrogate(raw):
        raise CbamExportValidationError(f"FORBIDDEN_UTF16_SURROGATE:{safe_field}")
    if chr(36) in raw:
        raise CbamExportValidationError(f"FORBIDDEN_CHR36:{safe_field}")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch in _UNICODE_LINE_SEPS for ch in raw):
        raise CbamExportValidationError(f"FORBIDDEN_CONTROL_CHAR:{safe_field}")
    parts = raw.strip().split()
    if len(parts) != 2 or parts[1] != "USD":
        raise CbamExportValidationError(f"USD_SUFFIX_REQUIRED:{safe_field}:{_sanitize_err(raw)}")
    try:
        val = Decimal(parts[0])
    except InvalidOperation as exc:
        raise CbamExportValidationError(f"INVALID_USD_DECIMAL:{safe_field}:{_sanitize_err(raw)}") from exc
    if not val.is_finite() or val < Decimal("0"):
        raise CbamExportValidationError(f"NEGATIVE_OR_NONFINITE_USD:{safe_field}:{_sanitize_err(raw)}")
    try:
        _to_fraction(val)
    except (TypeError, ValueError) as exc:
        raise CbamExportValidationError(f"USD_DECIMAL_BOUNDS_EXCEEDED:{safe_field}:{_sanitize_err(exc)}") from exc
    return val


def allocate_cbam_settlement_liability_usd(
    settlement_result: Mapping[str, Any],
    cost_center_weights: Mapping[str, Decimal],
    *,
    liability_field: str = "art21_quarterly_weighted_liability_usd",
    quantum: Decimal = Decimal("0.01"),
) -> Dict[str, Any]:
    """Split a cryptographically verified CBAM 2026 settlement USD liability across cost centers."""
    if not isinstance(liability_field, str) or _has_surrogate(liability_field):
        raise CbamExportValidationError("INVALID_LIABILITY_FIELD")
    if liability_field not in _SETTLEMENT_FIELD_PATHS:
        raise CbamExportValidationError(
            f"UNSUPPORTED_LIABILITY_FIELD:{_sanitize_err(liability_field)}"
        )
    if not isinstance(settlement_result, Mapping):
        raise CbamExportValidationError("SETTLEMENT_RESULT_MUST_BE_MAPPING")
    if _contains_surrogate_obj(settlement_result) or _contains_surrogate_obj(cost_center_weights):
        raise CbamExportValidationError("FORBIDDEN_UTF16_SURROGATE_IN_INPUT")

    section_key, leaf_key = _SETTLEMENT_FIELD_PATHS[liability_field]
    section = settlement_result.get(section_key)
    if not isinstance(section, Mapping) or leaf_key not in section:
        raise CbamExportValidationError(f"MISSING_SETTLEMENT_FIELD:{section_key}.{leaf_key}")

    total_dec = _parse_usd_string(section[leaf_key], liability_field)
    verify_settlement_receipt_integrity(settlement_result)
    clean_eori, clean_year = _validate_settlement_header_fields(settlement_result)
    if (
        settlement_result.get("de_minimis_exempt_full_year") is True
        and liability_field == "art21_quarterly_weighted_liability_usd"
        and total_dec > Decimal("0")
    ):
        raise CbamExportValidationError("CONTRADICTORY_EXEMPT_SETTLEMENT_LIABILITY")

    try:
        shares = allocate_exact_shares(total_dec, cost_center_weights, quantum=quantum)
    except (TypeError, ValueError) as exc:
        raise CbamExportValidationError(f"ALLOCATION_INPUT_INVALID:{_sanitize_err(exc)}") from exc

    audit = verify_conservation_and_bounds(total_dec, cost_center_weights, shares, quantum=quantum)
    if not audit.passed:
        raise CbamExportValidationError(f"ALLOCATION_AUDIT_FAILED:{_sanitize_err(audit.reason)}")

    formatted_shares = {
        rid: f"{_format_exact_decimal(shares[rid], quantum)} USD"
        for rid in sorted(shares.keys())
    }
    normalized_weights = {
        rid: _format_decimal_plain(cost_center_weights[rid])
        for rid in sorted(cost_center_weights.keys())
    }

    payload: Dict[str, Any] = {
        "schema": ALLOCATOR_SCHEMA_VERSION,
        "currency_policy": "USD_ONLY_ZERO_CHR36",
        "importer_eori": clean_eori,
        "reporting_year": clean_year,
        "settlement_receipt_id": settlement_result.get("settlement_receipt_id", ""),
        "settlement_sha256": settlement_result.get("settlement_sha256", ""),
        "settlement_receipt_verified": True,
        "liability_field": liability_field,
        "quantum_usd": f"{_format_decimal_plain(quantum)} USD",
        "total_usd": f"{_format_exact_decimal(total_dec, quantum)} USD",
        "cost_center_weights": normalized_weights,
        "allocations_usd": formatted_shares,
        "conservation_audit": {
            "passed": audit.passed,
            "reason": audit.reason,
            "total_units": audit.total_units,
            "allocated_units": audit.allocated_units,
            "max_quota_error_fraction": f"{audit.max_quota_error.numerator}/{audit.max_quota_error.denominator}",
        },
    }

    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    if chr(36) in canonical.decode("utf-8"):
        raise CbamExportValidationError("FORBIDDEN_CHR36_IN_ALLOCATION_OUTPUT")
    sha = hashlib.sha256(canonical).hexdigest()
    payload["allocation_receipt_id"] = f"ALTECHALLOC-{sha[:12].upper()}"
    payload["allocation_sha256"] = sha
    return payload

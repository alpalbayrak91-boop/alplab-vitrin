"""AlTech EU CBAM 2026 Exact-Decimal Payout & Liability Split Allocator (v1.1.0).

Verifier-First, 0 ast.Assert (python3 -O safe), 0 chr(36), USD-only.
Allocates EU CBAM 2026 settlement liabilities (Art. 21(1a) quarterly-weighted liability,
Art. 23 repurchase recovery, Art. 24 forfeiture loss, Art. 26 non-surrender shortfall)
across internal cost centers, business units, or pass-through suppliers using exact
Fraction-based Hamilton Largest-Remainder apportionment with lexicographic tie-breaking,
cryptographic settlement SHA-256 tamper-chain verification, and independent conservation
& quota-bound verification.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from fractions import Fraction
import hashlib
import json
from typing import Any, Dict, Mapping

from altech_cbam_xml_exporter import CbamExportValidationError  # type: ignore

ALLOCATOR_SCHEMA_VERSION = "ALTECH-CBAM26-ALLOC-V1.1.0"
_HEX_CHARS = frozenset("0123456789abcdef")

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


def _to_fraction(value: Decimal) -> Fraction:
    if not isinstance(value, Decimal):
        raise TypeError("Expected Decimal value")
    if not value.is_finite():
        raise ValueError("Non-finite Decimal is not allowed")
    return Fraction(value)


def verify_settlement_receipt_integrity(settlement_result: Mapping[str, Any]) -> bool:
    """Verify canonical SHA-256 and ALTECHS receipt ID of an upstream 2026 settlement result."""
    if not isinstance(settlement_result, Mapping):
        raise CbamExportValidationError("SETTLEMENT_RESULT_MUST_BE_MAPPING")

    claimed_sha = settlement_result.get("settlement_sha256")
    if not isinstance(claimed_sha, str) or not claimed_sha:
        raise CbamExportValidationError("MISSING_SETTLEMENT_SHA256")
    if len(claimed_sha) != 64 or not all(ch in _HEX_CHARS for ch in claimed_sha):
        raise CbamExportValidationError("INVALID_SETTLEMENT_SHA256_FORMAT")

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
        raise CbamExportValidationError(f"SETTLEMENT_CANONICALIZATION_FAILED:{exc}") from exc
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
        if not isinstance(recipient_id, str) or not recipient_id.strip():
            raise ValueError("recipient_id must be a non-empty string")
        if recipient_id != recipient_id.strip():
            raise ValueError("recipient_id must not have leading or trailing whitespace")
        if chr(36) in recipient_id:
            raise ValueError("recipient_id must not contain forbidden chr(36)")
        w_frac = _to_fraction(w)
        if w_frac <= 0:
            raise ValueError(f"weight for {recipient_id} must be positive")
        parsed_weights[recipient_id] = w_frac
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
        rid: Decimal(floors[rid]) * quantum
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

    q_frac = _to_fraction(quantum)
    if q_frac <= 0:
        return AllocationAuditResult(False, "NON_POSITIVE_QUANTUM", 0, 0, Fraction(0))

    t_frac = _to_fraction(total)
    if t_frac < 0:
        return AllocationAuditResult(False, "NEGATIVE_TOTAL", 0, 0, Fraction(0))

    total_units_frac = t_frac / q_frac
    if total_units_frac.denominator != 1:
        return AllocationAuditResult(False, "UNQUANTIZED_TOTAL", 0, 0, Fraction(0))
    total_units = total_units_frac.numerator

    parsed_weights: Dict[str, Fraction] = {}
    weight_sum = Fraction(0)
    for rid, w in weights.items():
        w_frac = _to_fraction(w)
        if w_frac <= 0:
            return AllocationAuditResult(False, f"NON_POSITIVE_WEIGHT:{rid}", total_units, 0, Fraction(0))
        parsed_weights[rid] = w_frac
        weight_sum += w_frac

    allocated_units = 0
    max_error = Fraction(0)

    for rid, share in shares.items():
        s_frac = _to_fraction(share)
        if s_frac < 0:
            return AllocationAuditResult(False, f"NEGATIVE_SHARE:{rid}", total_units, 0, Fraction(0))
        u_frac = s_frac / q_frac
        if u_frac.denominator != 1:
            return AllocationAuditResult(False, f"UNQUANTIZED_SHARE:{rid}", total_units, 0, Fraction(0))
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
    if not isinstance(raw, str):
        raise CbamExportValidationError(f"INVALID_USD_FIELD_TYPE:{field}")
    parts = raw.strip().split()
    if len(parts) != 2 or parts[1] != "USD":
        raise CbamExportValidationError(f"USD_SUFFIX_REQUIRED:{field}:{raw}")
    if chr(36) in raw:
        raise CbamExportValidationError(f"FORBIDDEN_CHR36:{field}")
    try:
        val = Decimal(parts[0])
    except InvalidOperation as exc:
        raise CbamExportValidationError(f"INVALID_USD_DECIMAL:{field}:{raw}") from exc
    if not val.is_finite() or val < Decimal("0"):
        raise CbamExportValidationError(f"NEGATIVE_OR_NONFINITE_USD:{field}:{raw}")
    return val


def allocate_cbam_settlement_liability_usd(
    settlement_result: Mapping[str, Any],
    cost_center_weights: Mapping[str, Decimal],
    *,
    liability_field: str = "art21_quarterly_weighted_liability_usd",
    quantum: Decimal = Decimal("0.01"),
) -> Dict[str, Any]:
    """Split a cryptographically verified CBAM 2026 settlement USD liability across cost centers."""
    if liability_field not in _SETTLEMENT_FIELD_PATHS:
        raise CbamExportValidationError(f"UNSUPPORTED_LIABILITY_FIELD:{liability_field}")
    if not isinstance(settlement_result, Mapping):
        raise CbamExportValidationError("SETTLEMENT_RESULT_MUST_BE_MAPPING")

    section_key, leaf_key = _SETTLEMENT_FIELD_PATHS[liability_field]
    section = settlement_result.get(section_key)
    if not isinstance(section, Mapping) or leaf_key not in section:
        raise CbamExportValidationError(f"MISSING_SETTLEMENT_FIELD:{section_key}.{leaf_key}")

    # Parse target field before receipt check so format errors remain explicit, then verify SHA-256 chain.
    total_dec = _parse_usd_string(section[leaf_key], liability_field)
    verify_settlement_receipt_integrity(settlement_result)

    try:
        shares = allocate_exact_shares(total_dec, cost_center_weights, quantum=quantum)
    except (TypeError, ValueError) as exc:
        raise CbamExportValidationError(f"ALLOCATION_INPUT_INVALID:{exc}") from exc

    audit = verify_conservation_and_bounds(total_dec, cost_center_weights, shares, quantum=quantum)
    if not audit.passed:
        raise CbamExportValidationError(f"ALLOCATION_AUDIT_FAILED:{audit.reason}")

    formatted_shares = {
        rid: f"{shares[rid].quantize(quantum)} USD"
        for rid in sorted(shares.keys())
    }
    normalized_weights = {
        rid: str(cost_center_weights[rid])
        for rid in sorted(cost_center_weights.keys())
    }

    payload: Dict[str, Any] = {
        "schema": ALLOCATOR_SCHEMA_VERSION,
        "currency_policy": "USD_ONLY_ZERO_CHR36",
        "importer_eori": settlement_result.get("importer_eori", ""),
        "reporting_year": settlement_result.get("reporting_year", 0),
        "settlement_receipt_id": settlement_result.get("settlement_receipt_id", ""),
        "settlement_sha256": settlement_result.get("settlement_sha256", ""),
        "settlement_receipt_verified": True,
        "liability_field": liability_field,
        "quantum_usd": f"{quantum} USD",
        "total_usd": f"{total_dec.quantize(quantum)} USD",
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

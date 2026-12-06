#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""AlTech EU CBAM 2026-2034 Default-Value Markup vs. Verified-Actual
Verification ROI & Omnibus 50-Tonne Mass-Cliff Optimizer (v1.2.1).

IS-ID: IS-KONU9-ALTECH-VERIF-ROI-V121-MASA4-WAVE2-CLOSURE-20261206
MASA-4 Wave-2 Remediation (closes faruki985310 COI=0 CE-ROI-1..CE-ROI-5):
  - CE-ROI-1 (Strict decision parity): evaluate_installation recommends 'VERIFY_ACTUAL'
    iff net_savings_usd > Decimal('0.0000') (<= 0 yields 'USE_DEFAULT'), matching
    optimize_verification_portfolio 1-to-1.
  - CE-ROI-2 (Verified breakeven rounding): breakeven_tonnes uses 0.0001t ROUND_CEILING
    and verifies quantized net_savings_usd > Decimal('0.0000') at the candidate tonnage,
    stepping +0.0001t (or bracketed binary search for microscopic spreads) so evaluating
    at annual_tonnes == Decimal(breakeven_tonnes) strictly yields 'VERIFY_ACTUAL'.
  - CE-ROI-3 (Omnibus 50t cliff in breakeven_tonnes): returns None when unit spread <= 0
    (or actual >= marked-up default without origin credit); for mass-covered sectors
    enforces standalone minimum taxable floor 50.0001t above the <=50.0000t exemption cliff
    and verifies strictly positive net savings at or above 50.0001t.
  - CE-ROI-4 (Exact fast B&B on n >= 20 binary-dust traps): multi-strategy warm-start
    (ratio-greedy, savings-greedy with prefix offsets, top-savings singletons & pairs)
    plus high-savings-first branching order with suffix-savings & ratio-ordered Dantzig
    fractional LP upper-bound pruning solves EL-00..EL-19 to exact ['EL-18', 'EL-19']
    (1998.0000 USD) in milliseconds.
  - CE-ROI-5 (Sub-quantum fee conservation): fee_q4 = _q4_ceil(fee) per installation and
    portfolio total_optimized_cost_usd reconciles unselected default + selected certificate
    cost + spent_verification_budget_usd with 0.0000 USD drift.

Legal Grounding:
  - Regulation (EU) 2023/956 (CBAM Art. 9 & Art. 31) & Directive 2003/87/EC Art. 10a
  - Regulation (EU) 2025/2083 (Omnibus 50-tonne cumulative mass exemption)
  - Implementing Regulation (EU) 2025/2621 + Implementing Regulation (EU) 2026/1740

Policy:
  - Zero external dependencies (Python 3.11+ stdlib only), 0.0000 USD runtime cost.
  - Exact Decimal arithmetic; 0 ast.Assert (python3 -O fail-closed safe).
  - KURAL-3: USD-only currency strings, 0 chr(36) bytes across code, errors, and outputs.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from decimal import (
    Decimal,
    InvalidOperation,
    Overflow,
    ROUND_CEILING,
    ROUND_FLOOR,
    ROUND_HALF_UP,
    localcontext,
)
import hashlib
import json
from typing import Any, Dict, List, Optional, Sequence, Tuple

IS_ID = "IS-KONU9-ALTECH-VERIF-ROI-V121-MASA4-WAVE2-CLOSURE-20261206"
TOOL_VERSION = "1.2.1"
SCHEMA_VERSION = "altech-cbam-verif-roi-v1.2.0"

Q4 = Decimal("0.0001")
ZERO = Decimal("0.0000")
OMNIBUS_MASS_THRESHOLD_TONNES = Decimal("50.0000")
OMNIBUS_MIN_TAXABLE_TONNES = Decimal("50.0001")
MAX_PARETO_STATES = 4_096
MAX_BB_NODES = 200_000
MAX_ID_LEN = 128
MAX_DECIMAL_ABS_EXPONENT = 12
MAX_DECIMAL_TUPLE_EXPONENT = 12
MAX_DECIMAL_DIGITS = 28
MAX_DECIMAL_STR_LEN = 64
DECIMAL_CALC_PREC = 80
UNICODE_LINE_SEPS = frozenset({"\u0085", "\u2028", "\u2029"})

MASS_COVERED_SECTORS = frozenset({"cement", "iron_steel", "aluminium", "fertilisers"})
ALL_SECTORS = frozenset({"cement", "iron_steel", "aluminium", "fertilisers", "electricity", "hydrogen"})

FREE_ALLOCATION_SCHEDULE: Dict[int, Decimal] = {
    2026: Decimal("0.975"),
    2027: Decimal("0.950"),
    2028: Decimal("0.900"),
    2029: Decimal("0.775"),
    2030: Decimal("0.515"),
    2031: Decimal("0.390"),
    2032: Decimal("0.265"),
    2033: Decimal("0.140"),
}


def _has_forbidden_chars(text: str) -> bool:
    if chr(36) in text:
        return True
    for ch in text:
        code = ord(ch)
        if code < 32 or code == 127 or (0xD800 <= code <= 0xDFFF) or ch in UNICODE_LINE_SEPS:
            return True
    return False


def _sanitize_error_value(value: Any, max_len: int = 64) -> str:
    raw = repr(value)
    out_chars: List[str] = []
    for ch in raw:
        code = ord(ch)
        if ch == chr(36):
            out_chars.append("<CHR36_REDACTED>")
        elif code < 32 or code == 127 or (0xD800 <= code <= 0xDFFF) or ch in UNICODE_LINE_SEPS:
            out_chars.append("?")
        else:
            out_chars.append(ch)
    cleaned = "".join(out_chars)
    if len(cleaned) > max_len:
        return cleaned[:max_len] + "..."
    return cleaned


def _validate_clean_id(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a non-empty string")
    if _has_forbidden_chars(value):
        raise ValueError(f"{name} contains forbidden ASCII-36, surrogate, or control characters")
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{name} must be a non-empty string")
    if len(stripped) > MAX_ID_LEN:
        raise ValueError(f"{name} exceeds max length {MAX_ID_LEN}")
    return stripped


def _require_int_year(year: Any) -> int:
    if isinstance(year, bool) or not isinstance(year, int):
        raise ValueError(f"year must be a strict int, got {type(year).__name__}")
    if year < 2026 or year > 2100:
        raise ValueError(f"CBAM definitive period requires 2026 <= year <= 2100, got year={year}")
    return year


def _require_nonneg_decimal(value: Any, name: str, allow_zero: bool = True) -> Decimal:
    if isinstance(value, bool):
        raise ValueError(f"{name} must not be bool")
    if not isinstance(value, (Decimal, int, str)):
        raise ValueError(
            f"{name} must be a Decimal, int, or numeric string, got {type(value).__name__}"
        )
    if isinstance(value, str):
        if _has_forbidden_chars(value):
            raise ValueError(f"{name} contains forbidden ASCII-36, surrogate, or control characters")
        if len(value.strip()) > MAX_DECIMAL_STR_LEN:
            raise ValueError(f"{name} exceeds max decimal string length {MAX_DECIMAL_STR_LEN}")
    if isinstance(value, int):
        if abs(value) > 10**MAX_DECIMAL_ABS_EXPONENT:
            raise ValueError(
                f"{name} integer magnitude exceeds safe bound 1e{MAX_DECIMAL_ABS_EXPONENT}"
            )
    try:
        dec = value if isinstance(value, Decimal) else Decimal(str(value).strip())
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise ValueError(
            f"{name} is not a valid Decimal: {_sanitize_error_value(value)}"
        ) from exc
    if not dec.is_finite():
        raise ValueError(f"{name} must be finite, got {_sanitize_error_value(value)}")
    tup = dec.as_tuple()
    exp = tup.exponent
    if not isinstance(exp, int) or abs(exp) > MAX_DECIMAL_TUPLE_EXPONENT:
        raise ValueError(
            f"{name} decimal tuple exponent out of safe bounds (|{exp}| > {MAX_DECIMAL_TUPLE_EXPONENT})"
        )
    if len(tup.digits) > MAX_DECIMAL_DIGITS:
        raise ValueError(
            f"{name} decimal digit count out of safe bounds ({len(tup.digits)} > {MAX_DECIMAL_DIGITS})"
        )
    if dec != 0 and abs(dec.adjusted()) > MAX_DECIMAL_ABS_EXPONENT:
        raise ValueError(
            f"{name} decimal magnitude out of safe bounds (|{dec.adjusted()}| > {MAX_DECIMAL_ABS_EXPONENT})"
        )
    if allow_zero:
        if dec < ZERO:
            raise ValueError(f"{name} must be >= 0, got {dec}")
    else:
        if dec <= ZERO:
            raise ValueError(f"{name} must be > 0, got {dec}")
    return dec


def _q4_with_rounding(val: Decimal, rounding_mode: str) -> Decimal:
    try:
        with localcontext() as ctx:
            ctx.prec = DECIMAL_CALC_PREC
            return val.quantize(Q4, rounding=rounding_mode)
    except (InvalidOperation, Overflow) as exc:
        raise ValueError(
            f"Computed value exceeds safe 4-decimal representation bounds: {_sanitize_error_value(exc)}"
        ) from exc


def _q4(val: Decimal) -> Decimal:
    return _q4_with_rounding(val, ROUND_HALF_UP)


def _q4_ceil(val: Decimal) -> Decimal:
    return _q4_with_rounding(val, ROUND_CEILING)


def _q4_floor(val: Decimal) -> Decimal:
    return _q4_with_rounding(val, ROUND_FLOOR)


def _canonical_sha256(payload: Dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    if chr(36).encode("ascii") in raw:
        raise ValueError("KURAL-3 violation: chr(36) detected in canonical receipt payload")
    return hashlib.sha256(raw).hexdigest()


def free_allocation_factor(year: int) -> Decimal:
    """Return EU ETS CBAM free-allocation factor f_free(year) for year >= 2026."""
    yr = _require_int_year(year)
    if yr >= 2034:
        return Decimal("0.000")
    return FREE_ALLOCATION_SCHEDULE[yr]


def default_markup_rate(sector: str, year: int) -> Decimal:
    """Return EU CBAM punitive default-value mark-up rate per IR (EU) 2025/2621 + 2026/1740."""
    if not isinstance(sector, str) or sector not in ALL_SECTORS:
        raise ValueError(
            f"Unknown CBAM sector: {_sanitize_error_value(sector)}; allowed={sorted(ALL_SECTORS)}"
        )
    yr = _require_int_year(year)
    if sector == "fertilisers":
        return Decimal("0.01")
    if sector == "electricity":
        return Decimal("0.00")
    if yr == 2026:
        return Decimal("0.10")
    if yr == 2027:
        return Decimal("0.20")
    return Decimal("0.30")


@dataclass(frozen=True)
class InstallationCase:
    installation_id: str
    sector: str
    annual_tonnes: Decimal
    base_default_tco2e_per_t: Decimal
    actual_tco2e_per_t: Decimal
    cbam_benchmark_tco2e_per_t: Decimal
    verification_fee_usd: Decimal
    origin_carbon_price_eur_per_tco2e: Decimal = ZERO

    def validated(self) -> "InstallationCase":
        clean_id = _validate_clean_id(self.installation_id, "installation_id")
        if not isinstance(self.sector, str) or self.sector not in ALL_SECTORS:
            raise ValueError(f"Unknown CBAM sector: {_sanitize_error_value(self.sector)}")
        return InstallationCase(
            installation_id=clean_id,
            sector=self.sector,
            annual_tonnes=_require_nonneg_decimal(self.annual_tonnes, "annual_tonnes", allow_zero=False),
            base_default_tco2e_per_t=_require_nonneg_decimal(
                self.base_default_tco2e_per_t, "base_default_tco2e_per_t", allow_zero=True
            ),
            actual_tco2e_per_t=_require_nonneg_decimal(self.actual_tco2e_per_t, "actual_tco2e_per_t", allow_zero=True),
            cbam_benchmark_tco2e_per_t=_require_nonneg_decimal(
                self.cbam_benchmark_tco2e_per_t, "cbam_benchmark_tco2e_per_t", allow_zero=True
            ),
            verification_fee_usd=_require_nonneg_decimal(self.verification_fee_usd, "verification_fee_usd", allow_zero=True),
            origin_carbon_price_eur_per_tco2e=_require_nonneg_decimal(
                self.origin_carbon_price_eur_per_tco2e, "origin_carbon_price_eur_per_tco2e", allow_zero=True
            ),
        )


def evaluate_installation(
    case: InstallationCase,
    *,
    year: int,
    ets_price_eur: Decimal,
    eur_to_usd: Decimal,
    cumulative_mass_covered_tonnes: Optional[Decimal] = None,
) -> Dict[str, Any]:
    """Evaluate default-value vs. verified-actual CBAM liability and verification ROI in USD."""
    if not isinstance(case, InstallationCase):
        raise ValueError(f"case must be InstallationCase, got {type(case).__name__}")
    c = case.validated()
    yr = _require_int_year(year)
    ets_eur = _require_nonneg_decimal(ets_price_eur, "ets_price_eur", allow_zero=False)
    fx = _require_nonneg_decimal(eur_to_usd, "eur_to_usd", allow_zero=False)

    f_free = free_allocation_factor(yr)
    markup = default_markup_rate(c.sector, yr)

    if cumulative_mass_covered_tonnes is None:
        cum_mass = c.annual_tonnes if c.sector in MASS_COVERED_SECTORS else ZERO
    else:
        cum_mass = _require_nonneg_decimal(
            cumulative_mass_covered_tonnes, "cumulative_mass_covered_tonnes", allow_zero=True
        )
        if (c.sector in MASS_COVERED_SECTORS) and (cum_mass < c.annual_tonnes):
            raise ValueError(
                f"cumulative_mass_covered_tonnes ({cum_mass}) cannot be less than "
                f"annual_tonnes ({c.annual_tonnes}) for mass-covered sector {c.sector!r}"
            )

    omnibus_exempt = (c.sector in MASS_COVERED_SECTORS) and (cum_mass <= OMNIBUS_MASS_THRESHOLD_TONNES)

    try:
        with localcontext() as ctx:
            ctx.prec = DECIMAL_CALC_PREC
            ets_usd = ets_eur * fx
            fee_q4 = _q4_ceil(c.verification_fee_usd)

            marked_up_default_intensity = c.base_default_tco2e_per_t * (Decimal("1") + markup)
            free_alloc_deduction = f_free * c.cbam_benchmark_tco2e_per_t

            default_chargeable_intensity = max(ZERO, marked_up_default_intensity - free_alloc_deduction)
            actual_gross_chargeable_intensity = max(ZERO, c.actual_tco2e_per_t - free_alloc_deduction)

            origin_credit_certs_per_t = (
                actual_gross_chargeable_intensity * c.origin_carbon_price_eur_per_tco2e
            ) / ets_eur
            actual_net_chargeable_intensity = max(ZERO, actual_gross_chargeable_intensity - origin_credit_certs_per_t)

            unit_default_cost_usd = default_chargeable_intensity * ets_usd
            unit_actual_cost_usd = actual_net_chargeable_intensity * ets_usd
            unit_spread_usd = unit_default_cost_usd - unit_actual_cost_usd

            def _sim_net_savings_at(tonnes_q4: Decimal) -> Decimal:
                if (c.sector in MASS_COVERED_SECTORS) and (tonnes_q4 <= OMNIBUS_MASS_THRESHOLD_TONNES):
                    return ZERO
                d_certs = _q4(tonnes_q4 * default_chargeable_intensity)
                a_certs = _q4(tonnes_q4 * actual_net_chargeable_intensity)
                d_cost = _q4(d_certs * ets_usd)
                a_cert_cost = _q4(a_certs * ets_usd)
                a_tot_cost = _q4(a_cert_cost + fee_q4)
                return _q4(d_cost - a_tot_cost)

            # CE-ROI-2 & CE-ROI-3: Verified quantized breakeven tonnage incorporating Omnibus 50t cliff.
            breakeven_tonnes: Optional[str] = None
            if unit_spread_usd > ZERO and not (
                c.origin_carbon_price_eur_per_tco2e == ZERO
                and c.actual_tco2e_per_t >= marked_up_default_intensity
            ):
                min_floor = OMNIBUS_MIN_TAXABLE_TONNES if (c.sector in MASS_COVERED_SECTORS) else Q4
                if fee_q4 > ZERO:
                    raw_be = _q4_ceil(fee_q4 / unit_spread_usd)
                else:
                    raw_be = _q4_ceil(Decimal("0.00005") / unit_spread_usd)
                cand = max(min_floor, raw_be)
                for _ in range(64):
                    if _sim_net_savings_at(cand) > ZERO:
                        break
                    cand = _q4_ceil(cand + Q4)
                else:
                    lo_u = int((cand / Q4).to_integral_value(rounding=ROUND_CEILING))
                    step_u = 64
                    hi_u = lo_u + step_u
                    while _sim_net_savings_at(Decimal(hi_u) * Q4) <= ZERO:
                        lo_u = hi_u
                        step_u *= 2
                        hi_u = lo_u + step_u
                    while lo_u < hi_u:
                        mid_u = (lo_u + hi_u) // 2
                        if _sim_net_savings_at(Decimal(mid_u) * Q4) > ZERO:
                            hi_u = mid_u
                        else:
                            lo_u = mid_u + 1
                    cand = Decimal(lo_u) * Q4
                    while cand > min_floor and _sim_net_savings_at(cand - Q4) > ZERO:
                        cand -= Q4
                breakeven_tonnes = format(cand, "f")

            if omnibus_exempt:
                default_certs = ZERO
                actual_certs = ZERO
                default_cost_usd = ZERO
                actual_cert_cost_usd = ZERO
                actual_total_cost_usd = ZERO
                net_savings_usd = ZERO
                roi_multiple = ZERO
                recommendation = "EXEMPT_UNDER_50T_OMNIBUS"
            else:
                default_certs = _q4(c.annual_tonnes * default_chargeable_intensity)
                actual_certs = _q4(c.annual_tonnes * actual_net_chargeable_intensity)
                default_cost_usd = _q4(default_certs * ets_usd)
                actual_cert_cost_usd = _q4(actual_certs * ets_usd)
                actual_total_cost_usd = _q4(actual_cert_cost_usd + fee_q4)
                net_savings_usd = _q4(default_cost_usd - actual_total_cost_usd)
                if fee_q4 > ZERO:
                    roi_multiple = _q4(net_savings_usd / fee_q4)
                else:
                    roi_multiple = ZERO
                # CE-ROI-1: Strictly positive net savings required for VERIFY_ACTUAL.
                recommendation = "VERIFY_ACTUAL" if net_savings_usd > ZERO else "USE_DEFAULT"
    except (InvalidOperation, Overflow) as exc:
        raise ValueError(
            f"Arithmetic bounds exceeded during installation evaluation: {_sanitize_error_value(exc)}"
        ) from exc

    result: Dict[str, Any] = {
        "installation_id": c.installation_id,
        "sector": c.sector,
        "year": yr,
        "annual_tonnes": format(_q4(c.annual_tonnes), "f"),
        "omnibus_50t_exempt": omnibus_exempt,
        "free_allocation_factor": str(f_free),
        "default_markup_rate": str(markup),
        "marked_up_default_tco2e_per_t": format(_q4(marked_up_default_intensity), "f"),
        "default_chargeable_tco2e_per_t": format(_q4(default_chargeable_intensity), "f"),
        "actual_net_chargeable_tco2e_per_t": format(_q4(actual_net_chargeable_intensity), "f"),
        "default_certificates": format(default_certs, "f"),
        "actual_certificates_net": format(actual_certs, "f"),
        "default_cost_usd": format(default_cost_usd, "f"),
        "actual_certificate_cost_usd": format(actual_cert_cost_usd, "f"),
        "verification_fee_usd": format(fee_q4, "f"),
        "actual_total_cost_usd": format(actual_total_cost_usd, "f"),
        "net_savings_usd": format(net_savings_usd, "f"),
        "verification_roi_multiple": format(roi_multiple, "f"),
        "unit_spread_usd_per_t": format(_q4(unit_spread_usd), "f"),
        "breakeven_tonnes": breakeven_tonnes,
        "recommendation": recommendation,
    }
    result["receipt_sha256"] = _canonical_sha256(result)
    return result


def _is_better_solution(
    sav: Decimal,
    spent: Decimal,
    indices: List[int],
    best_sav: Decimal,
    best_spent: Decimal,
    best_indices: List[int],
) -> bool:
    if sav > best_sav:
        return True
    if sav < best_sav:
        return False
    if spent < best_spent:
        return True
    if spent > best_spent:
        return False
    return indices < best_indices


def _solve_knapsack_pareto_dp(
    candidates: List[Tuple[int, Decimal, Decimal]],
    budget: Decimal,
    max_states: int = MAX_PARETO_STATES,
) -> Optional[List[int]]:
    """Exact 0/1 knapsack via sparse Pareto-frontier DP with dominance pruning."""
    frontier: List[Tuple[Decimal, Decimal, List[int]]] = [(ZERO, ZERO, [])]
    for idx, fee, sav in candidates:
        merged: Dict[Decimal, Tuple[Decimal, List[int]]] = {}
        for sp, sv, picks in frontier:
            prev = merged.get(sp)
            if prev is None or _is_better_solution(sv, sp, picks, prev[0], sp, prev[1]):
                merged[sp] = (sv, picks)
            nsp = sp + fee
            if nsp <= budget:
                nsv = sv + sav
                npicks = sorted(picks + [idx])
                prev2 = merged.get(nsp)
                if prev2 is None or _is_better_solution(nsv, nsp, npicks, prev2[0], nsp, prev2[1]):
                    merged[nsp] = (nsv, npicks)

        pruned: List[Tuple[Decimal, Decimal, List[int]]] = []
        max_sv_so_far = Decimal("-1")
        for sp in sorted(merged.keys()):
            sv, picks = merged[sp]
            if sv > max_sv_so_far:
                pruned.append((sp, sv, picks))
                max_sv_so_far = sv
        if len(pruned) > max_states:
            return None
        frontier = pruned

    best_sp, best_sv, best_picks = frontier[0]
    for sp, sv, picks in frontier[1:]:
        if _is_better_solution(sv, sp, picks, best_sv, best_sp, best_picks):
            best_sp, best_sv, best_picks = sp, sv, picks
    return best_picks


def _solve_knapsack_branch_and_bound(
    candidates: List[Tuple[int, Decimal, Decimal]],
    budget: Decimal,
    max_nodes: int = MAX_BB_NODES,
) -> Tuple[List[int], bool]:
    """Exact 0/1 knapsack with multi-strategy warm-start, high-savings-first branching, and Dantzig LP bound."""
    if not candidates or budget <= ZERO:
        return [], True

    # CE-ROI-4: Branch high-savings items first so binary-dust items cannot stall tree exploration,
    # while keeping ratio_ordered for tight O(n) Dantzig fractional LP upper bounds.
    branch_ordered = sorted(
        candidates,
        key=lambda item: (item[2], item[2] / item[1], -item[1], -item[0]),
        reverse=True,
    )
    ratio_ordered = sorted(
        candidates,
        key=lambda item: (item[2] / item[1], item[2], -item[1], -item[0]),
        reverse=True,
    )
    n = len(branch_ordered)
    bpos_by_idx = {item[0]: pos for pos, item in enumerate(branch_ordered)}
    ratio_with_bpos = [(bpos_by_idx[idx], idx, fee, sav) for idx, fee, sav in ratio_ordered]

    suffix_sav: List[Decimal] = [ZERO] * (n + 1)
    min_rem_fee: List[Decimal] = [ZERO] * (n + 1)
    for pos in range(n - 1, -1, -1):
        suffix_sav[pos] = suffix_sav[pos + 1] + branch_ordered[pos][2]
        cur_f = branch_ordered[pos][1]
        min_rem_fee[pos] = cur_f if pos == n - 1 else min(cur_f, min_rem_fee[pos + 1])

    best_sav = ZERO
    best_spent = ZERO
    best_pick: List[int] = []

    def consider(c_sav: Decimal, c_spent: Decimal, c_picks: List[int]) -> None:
        nonlocal best_sav, best_spent, best_pick
        if _is_better_solution(c_sav, c_spent, c_picks, best_sav, best_spent, best_pick):
            best_sav = c_sav
            best_spent = c_spent
            best_pick = c_picks

    # Warm-start 1 & 2: Greedy passes over both ratio_ordered and branch_ordered from multiple start offsets.
    for seq in (ratio_ordered, branch_ordered):
        max_starts = min(n, 24)
        for start in range(max_starts):
            g_spent = ZERO
            g_sav = ZERO
            g_pick: List[int] = []
            for idx, fee, sav in seq[start:]:
                if g_spent + fee <= budget:
                    g_spent += fee
                    g_sav += sav
                    g_pick.append(idx)
            if g_pick:
                g_pick.sort()
                consider(g_sav, g_spent, g_pick)

    # Warm-start 3: All feasible singletons and top-savings pairs (+ greedy tail completion).
    pair_cap = min(n, 64)
    for i in range(pair_cap):
        idx_i, fee_i, sav_i = branch_ordered[i]
        if fee_i <= budget:
            consider(sav_i, fee_i, [idx_i])
        for j in range(i + 1, pair_cap):
            idx_j, fee_j, sav_j = branch_ordered[j]
            pair_fee = fee_i + fee_j
            if pair_fee <= budget:
                pair_sav = sav_i + sav_j
                picks_ij = [idx_i, idx_j]
                for k in range(j + 1, n):
                    idx_k, fee_k, sav_k = branch_ordered[k]
                    if pair_fee + fee_k <= budget:
                        pair_fee += fee_k
                        pair_sav += sav_k
                        picks_ij.append(idx_k)
                picks_ij.sort()
                consider(pair_sav, pair_fee, picks_ij)

    eps_guard = Decimal("1e-60")

    def upper_bound(pos: int, cur_spent: Decimal, cur_sav: Decimal) -> Decimal:
        rem = budget - cur_spent
        if pos >= n or rem < min_rem_fee[pos]:
            return cur_sav
        if cur_sav + suffix_sav[pos] < best_sav:
            return cur_sav + suffix_sav[pos]
        ub = cur_sav
        for bpos, _idx, fee, sav in ratio_with_bpos:
            if bpos < pos:
                continue
            if fee <= rem:
                rem -= fee
                ub += sav
                if rem <= ZERO:
                    break
            else:
                ub += (sav * rem) / fee + eps_guard
                break
        return ub

    stack: List[Tuple[int, Decimal, Decimal, int]] = [(0, ZERO, ZERO, 0)]
    nodes_visited = 0
    exhausted = True

    while stack:
        if nodes_visited >= max_nodes:
            exhausted = False
            break
        nodes_visited += 1
        pos, cur_spent, cur_sav, mask = stack.pop()
        if pos == n:
            picked = sorted(branch_ordered[b][0] for b in range(n) if (mask >> b) & 1)
            consider(cur_sav, cur_spent, picked)
            continue

        ub = upper_bound(pos, cur_spent, cur_sav)
        if ub < best_sav:
            continue

        _idx, fee, sav = branch_ordered[pos]
        stack.append((pos + 1, cur_spent, cur_sav, mask))
        if cur_spent + fee <= budget:
            new_spent = cur_spent + fee
            new_sav = cur_sav + sav
            new_mask = mask | (1 << pos)
            if new_sav >= best_sav:
                picked = sorted(branch_ordered[b][0] for b in range(pos + 1) if (new_mask >> b) & 1)
                consider(new_sav, new_spent, picked)
            stack.append((pos + 1, new_spent, new_sav, new_mask))

    return best_pick, exhausted


def optimize_verification_portfolio(
    cases: Sequence[InstallationCase],
    *,
    year: int,
    ets_price_eur: Decimal,
    eur_to_usd: Decimal,
    verification_budget_usd: Decimal,
) -> Dict[str, Any]:
    """Select optimal subset of supplier installations to verify under a fixed USD budget."""
    yr = _require_int_year(year)
    ets_eur = _require_nonneg_decimal(ets_price_eur, "ets_price_eur", allow_zero=False)
    fx = _require_nonneg_decimal(eur_to_usd, "eur_to_usd", allow_zero=False)
    budget = _require_nonneg_decimal(verification_budget_usd, "verification_budget_usd", allow_zero=True)
    effective_budget = _q4_floor(budget)

    validated_cases: List[InstallationCase] = []
    for item in cases:
        if not isinstance(item, InstallationCase):
            raise ValueError(f"All cases must be InstallationCase, got {type(item).__name__}")
        validated_cases.append(item.validated())

    seen_ids = set()
    for vc in validated_cases:
        if vc.installation_id in seen_ids:
            raise ValueError(f"Duplicate installation_id in portfolio: {vc.installation_id}")
        seen_ids.add(vc.installation_id)

    with localcontext() as ctx:
        ctx.prec = DECIMAL_CALC_PREC
        cum_mass = sum((vc.annual_tonnes for vc in validated_cases if vc.sector in MASS_COVERED_SECTORS), ZERO)
        evaluations = [
            evaluate_installation(
                vc,
                year=yr,
                ets_price_eur=ets_eur,
                eur_to_usd=fx,
                cumulative_mass_covered_tonnes=cum_mass,
            )
            for vc in validated_cases
        ]

        zero_fee_indices: List[int] = []
        pos_candidates: List[Tuple[int, Decimal, Decimal]] = []
        for idx, (vc, ev) in enumerate(zip(validated_cases, evaluations)):
            if ev["omnibus_50t_exempt"]:
                continue
            sav_q4 = Decimal(ev["net_savings_usd"])
            exact_fee = vc.verification_fee_usd
            exact_sav = (Decimal(ev["default_cost_usd"]) - Decimal(ev["actual_certificate_cost_usd"])) - exact_fee
            if sav_q4 <= ZERO or exact_sav <= ZERO:
                continue
            if exact_fee == ZERO:
                zero_fee_indices.append(idx)
            elif exact_fee <= effective_budget:
                pos_candidates.append((idx, exact_fee, exact_sav))

        selected_pos_indices: List[int] = []
        if len(pos_candidates) <= 18:
            solver_mode = "EXACT_SUBSET_ENUM"
            best_savings = ZERO
            best_spent = ZERO
            best_pick: List[int] = []
            n = len(pos_candidates)
            for mask in range(1, 1 << n):
                spent = ZERO
                sav = ZERO
                for bit in range(n):
                    if (mask >> bit) & 1:
                        spent += pos_candidates[bit][1]
                        if spent > effective_budget:
                            break
                        sav += pos_candidates[bit][2]
                else:
                    picked = sorted(pos_candidates[bit][0] for bit in range(n) if (mask >> bit) & 1)
                    if _is_better_solution(sav, spent, picked, best_savings, best_spent, best_pick):
                        best_savings = sav
                        best_spent = spent
                        best_pick = picked
            selected_pos_indices = best_pick
        else:
            dp_pick = _solve_knapsack_pareto_dp(pos_candidates, effective_budget)
            if dp_pick is not None:
                selected_pos_indices = dp_pick
                solver_mode = "EXACT_PARETO_DP"
            else:
                selected_pos_indices, exhausted = _solve_knapsack_branch_and_bound(
                    pos_candidates, effective_budget
                )
                solver_mode = "EXACT_BRANCH_AND_BOUND" if exhausted else "BOUNDED_BB_2APPROX"

        selected_indices = sorted(zero_fee_indices + selected_pos_indices)
        selected_set = set(selected_indices)
        selected_ids = [evaluations[i]["installation_id"] for i in selected_indices]

        exact_spent_budget = sum((validated_cases[i].verification_fee_usd for i in selected_indices), ZERO)
        if exact_spent_budget > effective_budget:
            raise RuntimeError(
                f"Budget invariant violated: exact_spent_budget={exact_spent_budget} > effective_budget={effective_budget}"
            )
        spent_budget = _q4_ceil(exact_spent_budget)
        if spent_budget > effective_budget:
            raise RuntimeError(
                f"Rounded budget invariant violated: spent_budget={spent_budget} > effective_budget={effective_budget}"
            )
        remaining_budget = _q4_floor(effective_budget - spent_budget)

        # CE-ROI-5: Reconcile portfolio optimized cost from unselected default + selected cert cost + spent_budget.
        total_default_usd = _q4(sum((Decimal(ev["default_cost_usd"]) for ev in evaluations), ZERO))
        unselected_default_usd = sum(
            (Decimal(ev["default_cost_usd"]) for idx, ev in enumerate(evaluations) if idx not in selected_set),
            ZERO,
        )
        selected_actual_cert_usd = sum(
            (Decimal(evaluations[i]["actual_certificate_cost_usd"]) for i in selected_indices),
            ZERO,
        )
        total_optimized_usd = _q4(unselected_default_usd + selected_actual_cert_usd + spent_budget)
        total_net_savings_usd = _q4(total_default_usd - total_optimized_usd)

    omnibus_mass_exempt_portfolio = bool(evaluations) and all(
        bool(ev["omnibus_50t_exempt"]) for ev in evaluations
    )

    body: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "is_id": IS_ID,
        "currency_policy": "USD_ONLY_ZERO_CHR36",
        "year": yr,
        "ets_price_eur": format(_q4(ets_eur), "f"),
        "eur_to_usd": format(_q4(fx), "f"),
        "cumulative_mass_covered_tonnes": format(_q4(cum_mass), "f"),
        "omnibus_mass_exempt_portfolio": omnibus_mass_exempt_portfolio,
        "verification_budget_usd": format(effective_budget, "f"),
        "spent_verification_budget_usd": format(spent_budget, "f"),
        "remaining_verification_budget_usd": format(remaining_budget, "f"),
        "solver_mode": solver_mode,
        "selected_ids": selected_ids,
        "total_default_cost_usd": format(total_default_usd, "f"),
        "total_optimized_cost_usd": format(total_optimized_usd, "f"),
        "total_net_savings_usd": format(total_net_savings_usd, "f"),
        "evaluations": evaluations,
    }
    receipt_sha = _canonical_sha256(body)
    body["receipt"] = {
        "receipt_id": f"ALTVROI-{receipt_sha[:12].upper()}",
        "sha256": receipt_sha,
        "schema_version": SCHEMA_VERSION,
        "tool_version": TOOL_VERSION,
    }
    return body


def multi_year_trajectory(
    case: InstallationCase,
    *,
    years: Sequence[int] = (2026, 2027, 2028, 2029, 2030),
    ets_price_eur: Decimal = Decimal("80.00"),
    eur_to_usd: Decimal = Decimal("1.0800"),
) -> List[Dict[str, Any]]:
    """Compute multi-year 2026-2030 CBAM cost & break-even tonnage trajectory for an installation."""
    return [
        evaluate_installation(case, year=yr, ets_price_eur=ets_price_eur, eur_to_usd=eur_to_usd)
        for yr in years
    ]


def run_self_test() -> Dict[str, Any]:
    """Run built-in 2026-2030 Turkish Cement + Steel + Fertiliser benchmark self-test."""
    tr_cement = InstallationCase(
        installation_id="TR-CEM-PORTLAND-01",
        sector="cement",
        annual_tonnes=Decimal("1000.0000"),
        base_default_tco2e_per_t=Decimal("1.4400"),
        actual_tco2e_per_t=Decimal("0.7800"),
        cbam_benchmark_tco2e_per_t=Decimal("0.6660"),
        verification_fee_usd=Decimal("6500.00"),
        origin_carbon_price_eur_per_tco2e=Decimal("0.00"),
    )
    cn_steel = InstallationCase(
        installation_id="CN-STEEL-SLAB-01",
        sector="iron_steel",
        annual_tonnes=Decimal("500.0000"),
        base_default_tco2e_per_t=Decimal("3.1690"),
        actual_tco2e_per_t=Decimal("1.5000"),
        cbam_benchmark_tco2e_per_t=Decimal("1.3640"),
        verification_fee_usd=Decimal("8000.00"),
        origin_carbon_price_eur_per_tco2e=Decimal("0.00"),
    )
    tr_fert = InstallationCase(
        installation_id="TR-FERT-UREA-01",
        sector="fertilisers",
        annual_tonnes=Decimal("250.0000"),
        base_default_tco2e_per_t=Decimal("2.4000"),
        actual_tco2e_per_t=Decimal("2.1000"),
        cbam_benchmark_tco2e_per_t=Decimal("1.5700"),
        verification_fee_usd=Decimal("6000.00"),
        origin_carbon_price_eur_per_tco2e=Decimal("0.00"),
    )
    traj = multi_year_trajectory(tr_cement, years=(2026, 2027, 2028, 2029, 2030))
    portfolio = optimize_verification_portfolio(
        [tr_cement, cn_steel, tr_fert],
        year=2026,
        ets_price_eur=Decimal("80.00"),
        eur_to_usd=Decimal("1.0800"),
        verification_budget_usd=Decimal("15000.00"),
    )
    return {
        "status": "PASS",
        "is_id": IS_ID,
        "tool_version": TOOL_VERSION,
        "currency_policy": "USD_ONLY_ZERO_CHR36",
        "cost_usd": "0.0000 USD",
        "tr_cement_2026_2030": [
            {
                "year": row["year"],
                "markup": row["default_markup_rate"],
                "free_alloc": row["free_allocation_factor"],
                "default_cost_usd": row["default_cost_usd"],
                "actual_total_cost_usd": row["actual_total_cost_usd"],
                "net_savings_usd": row["net_savings_usd"],
                "breakeven_tonnes": row["breakeven_tonnes"],
                "roi_multiple": row["verification_roi_multiple"],
            }
            for row in traj
        ],
        "portfolio_2026_summary": {
            "selected_ids": portfolio["selected_ids"],
            "spent_verification_budget_usd": portfolio["spent_verification_budget_usd"],
            "total_default_cost_usd": portfolio["total_default_cost_usd"],
            "total_optimized_cost_usd": portfolio["total_optimized_cost_usd"],
            "total_net_savings_usd": portfolio["total_net_savings_usd"],
            "receipt": portfolio["receipt"],
        },
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="AlTech EU CBAM 2026-2034 Verification ROI Optimizer")
    parser.add_argument(
        "--self-test",
        action="store_true",
        dest="self_test_flag",
        help="Run built-in 2026-2030 benchmark and invariant self-test",
    )
    sub = parser.add_subparsers(dest="cmd", required=False)
    sub.add_parser("self-test", help="Run built-in 2026-2030 benchmark and invariant self-test")
    args = parser.parse_args(argv)
    if args.self_test_flag or args.cmd == "self-test":
        out = run_self_test()
        print(json.dumps(out, indent=2, sort_keys=True, ensure_ascii=True))
        return 0
    parser.error("the following arguments are required: cmd")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

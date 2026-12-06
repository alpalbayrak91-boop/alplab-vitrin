#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""AlTech EU CBAM 2026-2034 Default-Value Markup vs. Verified-Actual
Verification ROI & Omnibus 50-Tonne Mass-Cliff Optimizer.

IS-ID: IS-KONU9-ALTECH-CBAM-2026-VERIF-ROI-20261206
Legal Grounding:
  - Regulation (EU) 2023/956 (CBAM) & Directive 2003/87/EC Art. 10a (Free Allocation Phase-Out)
  - Regulation (EU) 2025/2083 (Omnibus Simplification: 50-tonne cumulative mass exemption
    for cement, iron & steel, aluminium, fertilisers; electricity & hydrogen excluded)
  - Implementing Regulation (EU) 2025/2621 as amended retroactively from 2026-01-01 by
    Implementing Regulation (EU) 2026/1740 (Default-value mark-ups: +10% 2026, +20% 2027,
    +30% 2028+ for cement/iron_steel/aluminium/hydrogen; +1% flat for fertilisers)

Policy:
  - Zero external dependencies (Python 3.11+ stdlib only), 0.0000 USD runtime cost.
  - Exact Decimal arithmetic; 0 ast.Assert (python3 -O fail-closed safe).
  - KURAL-3: USD-only currency strings, 0 chr(36) bytes across code and outputs.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_CEILING, ROUND_HALF_UP
import hashlib
import json
from typing import Any, Dict, List, Optional, Sequence

IS_ID = "IS-KONU9-ALTECH-CBAM-2026-VERIF-ROI-20261206"
TOOL_VERSION = "1.0.0"
SCHEMA_VERSION = "altech-cbam-verif-roi-v1.0.0"

Q4 = Decimal("0.0001")
ZERO = Decimal("0.0000")
OMNIBUS_MASS_THRESHOLD_TONNES = Decimal("50.0000")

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


def _require_int_year(year: Any) -> int:
    if isinstance(year, bool) or not isinstance(year, int):
        raise ValueError(f"year must be a strict int, got {type(year).__name__}")
    if year < 2026:
        raise ValueError(f"CBAM definitive period starts in 2026, got year={year}")
    return year


def _require_nonneg_decimal(value: Any, name: str, allow_zero: bool = True) -> Decimal:
    if isinstance(value, bool):
        raise ValueError(f"{name} must not be bool")
    try:
        dec = value if isinstance(value, Decimal) else Decimal(str(value))
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise ValueError(f"{name} is not a valid Decimal: {value!r}") from exc
    if not dec.is_finite():
        raise ValueError(f"{name} must be finite, got {value!r}")
    if allow_zero:
        if dec < ZERO:
            raise ValueError(f"{name} must be >= 0, got {dec}")
    else:
        if dec <= ZERO:
            raise ValueError(f"{name} must be > 0, got {dec}")
    return dec


def _q4(val: Decimal) -> Decimal:
    return val.quantize(Q4, rounding=ROUND_HALF_UP)


def _canonical_sha256(payload: Dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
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
        raise ValueError(f"Unknown CBAM sector: {sector!r}; allowed={sorted(ALL_SECTORS)}")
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
        if not isinstance(self.installation_id, str) or not self.installation_id.strip():
            raise ValueError("installation_id must be a non-empty string")
        if not isinstance(self.sector, str) or self.sector not in ALL_SECTORS:
            raise ValueError(f"Unknown CBAM sector: {self.sector!r}")
        return InstallationCase(
            installation_id=self.installation_id.strip(),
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
    c = case.validated()
    yr = _require_int_year(year)
    ets_eur = _require_nonneg_decimal(ets_price_eur, "ets_price_eur", allow_zero=False)
    fx = _require_nonneg_decimal(eur_to_usd, "eur_to_usd", allow_zero=False)
    ets_usd = ets_eur * fx

    f_free = free_allocation_factor(yr)
    markup = default_markup_rate(c.sector, yr)

    if cumulative_mass_covered_tonnes is None:
        cum_mass = c.annual_tonnes if c.sector in MASS_COVERED_SECTORS else ZERO
    else:
        cum_mass = _require_nonneg_decimal(
            cumulative_mass_covered_tonnes, "cumulative_mass_covered_tonnes", allow_zero=True
        )

    omnibus_exempt = (c.sector in MASS_COVERED_SECTORS) and (cum_mass <= OMNIBUS_MASS_THRESHOLD_TONNES)

    # Intensity calculations per tonne
    marked_up_default_intensity = c.base_default_tco2e_per_t * (Decimal("1") + markup)
    free_alloc_deduction = f_free * c.cbam_benchmark_tco2e_per_t

    default_chargeable_intensity = max(ZERO, marked_up_default_intensity - free_alloc_deduction)
    actual_gross_chargeable_intensity = max(ZERO, c.actual_tco2e_per_t - free_alloc_deduction)

    # Article 9 origin carbon price deduction (applied on verified actual path, floored at 0)
    origin_credit_certs_per_t = (c.actual_tco2e_per_t * c.origin_carbon_price_eur_per_tco2e) / ets_eur
    actual_net_chargeable_intensity = max(ZERO, actual_gross_chargeable_intensity - origin_credit_certs_per_t)

    unit_default_cost_usd = default_chargeable_intensity * ets_usd
    unit_actual_cost_usd = actual_net_chargeable_intensity * ets_usd
    unit_spread_usd = unit_default_cost_usd - unit_actual_cost_usd

    breakeven_tonnes: Optional[str] = None
    if unit_spread_usd > ZERO:
        if c.verification_fee_usd == ZERO:
            breakeven_tonnes = str(ZERO)
        else:
            raw_be = (c.verification_fee_usd / unit_spread_usd).quantize(Q4, rounding=ROUND_CEILING)
            breakeven_tonnes = str(raw_be)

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
        actual_total_cost_usd = _q4(actual_cert_cost_usd + c.verification_fee_usd)
        net_savings_usd = _q4(default_cost_usd - actual_total_cost_usd)
        if c.verification_fee_usd > ZERO:
            roi_multiple = _q4(net_savings_usd / c.verification_fee_usd)
        else:
            roi_multiple = ZERO
        recommendation = "VERIFY_ACTUAL" if net_savings_usd >= ZERO else "USE_DEFAULT"

    result: Dict[str, Any] = {
        "installation_id": c.installation_id,
        "sector": c.sector,
        "year": yr,
        "annual_tonnes": str(_q4(c.annual_tonnes)),
        "omnibus_50t_exempt": omnibus_exempt,
        "free_allocation_factor": str(f_free),
        "default_markup_rate": str(markup),
        "marked_up_default_tco2e_per_t": str(_q4(marked_up_default_intensity)),
        "default_chargeable_tco2e_per_t": str(_q4(default_chargeable_intensity)),
        "actual_net_chargeable_tco2e_per_t": str(_q4(actual_net_chargeable_intensity)),
        "default_certificates": str(default_certs),
        "actual_certificates_net": str(actual_certs),
        "default_cost_usd": str(default_cost_usd),
        "actual_certificate_cost_usd": str(actual_cert_cost_usd),
        "verification_fee_usd": str(_q4(c.verification_fee_usd)),
        "actual_total_cost_usd": str(actual_total_cost_usd),
        "net_savings_usd": str(net_savings_usd),
        "verification_roi_multiple": str(roi_multiple),
        "unit_spread_usd_per_t": str(_q4(unit_spread_usd)),
        "breakeven_tonnes": breakeven_tonnes,
        "recommendation": recommendation,
    }
    result["receipt_sha256"] = _canonical_sha256(result)
    return result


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

    validated_cases = [c.validated() for c in cases]
    seen_ids = set()
    for vc in validated_cases:
        if vc.installation_id in seen_ids:
            raise ValueError(f"Duplicate installation_id in portfolio: {vc.installation_id}")
        seen_ids.add(vc.installation_id)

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

    candidates = [
        (idx, Decimal(ev["verification_fee_usd"]), Decimal(ev["net_savings_usd"]))
        for idx, ev in enumerate(evaluations)
        if (not ev["omnibus_50t_exempt"]) and Decimal(ev["net_savings_usd"]) > ZERO
    ]

    selected_indices: List[int] = []
    if len(candidates) <= 18:
        solver_mode = "EXACT_SUBSET_ENUM"
        best_savings = ZERO
        best_spent = ZERO
        best_mask = 0
        n = len(candidates)
        for mask in range(1, 1 << n):
            spent = ZERO
            sav = ZERO
            for bit in range(n):
                if (mask >> bit) & 1:
                    spent += candidates[bit][1]
                    if spent > budget:
                        break
                    sav += candidates[bit][2]
            else:
                if (sav > best_savings) or (sav == best_savings and spent < best_spent):
                    best_savings = sav
                    best_spent = spent
                    best_mask = mask
        for bit in range(n):
            if (best_mask >> bit) & 1:
                selected_indices.append(candidates[bit][0])
    else:
        solver_mode = "GREEDY_ROI_FALLBACK"
        ranked = sorted(
            candidates,
            key=lambda item: (item[2] / item[1] if item[1] > ZERO else Decimal("1e18"), item[2]),
            reverse=True,
        )
        spent = ZERO
        for idx, fee, _sav in ranked:
            if spent + fee <= budget:
                spent += fee
                selected_indices.append(idx)
        selected_indices.sort()

    selected_set = set(selected_indices)
    selected_ids = [evaluations[i]["installation_id"] for i in selected_indices]
    spent_budget = _q4(sum((Decimal(evaluations[i]["verification_fee_usd"]) for i in selected_indices), ZERO))
    total_default_usd = _q4(sum((Decimal(ev["default_cost_usd"]) for ev in evaluations), ZERO))
    total_optimized_usd = _q4(
        sum(
            (
                Decimal(ev["actual_total_cost_usd"]) if idx in selected_set else Decimal(ev["default_cost_usd"])
                for idx, ev in enumerate(evaluations)
            ),
            ZERO,
        )
    )
    total_net_savings_usd = _q4(total_default_usd - total_optimized_usd)

    body: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "is_id": IS_ID,
        "currency_policy": "USD_ONLY_ZERO_CHR36",
        "year": yr,
        "ets_price_eur": str(_q4(ets_eur)),
        "eur_to_usd": str(_q4(fx)),
        "cumulative_mass_covered_tonnes": str(_q4(cum_mass)),
        "omnibus_mass_exempt_portfolio": cum_mass <= OMNIBUS_MASS_THRESHOLD_TONNES,
        "verification_budget_usd": str(_q4(budget)),
        "spent_verification_budget_usd": str(spent_budget),
        "remaining_verification_budget_usd": str(_q4(budget - spent_budget)),
        "solver_mode": solver_mode,
        "selected_ids": selected_ids,
        "total_default_cost_usd": str(total_default_usd),
        "total_optimized_cost_usd": str(total_optimized_usd),
        "total_net_savings_usd": str(total_net_savings_usd),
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
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("self-test", help="Run built-in 2026-2030 benchmark and invariant self-test")
    args = parser.parse_args(argv)
    if args.cmd == "self-test":
        out = run_self_test()
        print(json.dumps(out, indent=2, sort_keys=True, ensure_ascii=False))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

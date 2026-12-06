"""KONU-9 Robotic Dessert Kiosk M/G/1 Queue, Cold-Chain Spoilage & 365-Day USD Stress Simulator (v1.1.3).

Pure Python standard library. Exact Decimal USD arithmetic (0.0001 USD quantization).
Zero ASCII-36 characters. Calibrated to konu9/tools/konu9_robotic_dessert_kiosk_feasibility_engine.py
(GANTRY-3AXIS-V1 & COBOT-6DOF-V1 architectures, TasteTwin 4-SKU menu, EU 852/2004 & NSF/ANSI 25).

v1.1.3 security hardening (KK-SEC-01/02/08 + KK-RT-16):
- Rejects bool-as-int/float confusion, non-finite floats/Decimals (NaN/Inf), extreme Decimal exponents,
  invalid weekday multiplier (> 3.5), seasonality_amplitude outside [0, 1), excursion prob outside [0, 1],
  and excessive horizon_days (> 3650) or mc_years (> 1000) DoS inputs.
- Sanitizes all user-supplied values in ValueError messages against raw chr(36) and control chars.
- Enforces RFC 8259 allow_nan=False and zero chr(36) on serialized receipts.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_CEILING, ROUND_HALF_UP
import hashlib
import json
import math
import random
from typing import Any, Deque, Dict, List, Optional, Sequence, Tuple

USD_Q = Decimal("0.0001")
PCT_Q = Decimal("0.0001")
MONTH_DAYS: Tuple[int, ...] = (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
MAX_HORIZON_DAYS = 3650
MAX_MC_YEARS = 1000
MAX_DECIMAL_ABS_EXPONENT = 12


def _safe_err_val(val: Any, max_len: int = 80) -> str:
    """Sanitize an arbitrary value for error messages (strips chr(36) and control chars)."""
    raw = str(val)
    cleaned = "".join(ch for ch in raw if ord(ch) >= 32 and ch != chr(36))
    if len(cleaned) > max_len:
        return cleaned[:max_len] + "..."
    return cleaned


def _require_strict_int(
    val: Any,
    name: str,
    *,
    min_val: Optional[int] = None,
    max_val: Optional[int] = None,
) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"{_safe_err_val(name)} must be a strict int (bool rejected), got {type(val).__name__}")
    if min_val is not None and val < min_val:
        raise ValueError(f"{_safe_err_val(name)} must be >= {min_val}, got {val}")
    if max_val is not None and val > max_val:
        raise ValueError(f"{_safe_err_val(name)} must be <= {max_val}, got {val}")
    return val


def _require_finite_float(
    val: Any,
    name: str,
    *,
    min_val: Optional[float] = None,
    max_val: Optional[float] = None,
    strict_min: bool = False,
    strict_max: bool = False,
) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{_safe_err_val(name)} must be a finite number (bool rejected), got {type(val).__name__}")
    f = float(val)
    if not math.isfinite(f):
        raise ValueError(f"{_safe_err_val(name)} must be finite, got {_safe_err_val(val)}")
    if min_val is not None:
        if (strict_min and f <= min_val) or (not strict_min and f < min_val):
            op = ">" if strict_min else ">="
            raise ValueError(f"{_safe_err_val(name)} must be {op} {min_val}, got {f}")
    if max_val is not None:
        if (strict_max and f >= max_val) or (not strict_max and f > max_val):
            op = "<" if strict_max else "<="
            raise ValueError(f"{_safe_err_val(name)} must be {op} {max_val}, got {f}")
    return f


def _require_finite_decimal(
    val: Any,
    name: str,
    *,
    min_val: Optional[Decimal] = None,
    max_val: Optional[Decimal] = None,
    strict_min: bool = False,
    strict_max: bool = False,
    max_abs_exponent: int = MAX_DECIMAL_ABS_EXPONENT,
) -> Decimal:
    safe_name = _safe_err_val(name)
    if isinstance(val, bool):
        raise ValueError(f"{safe_name} must be a finite Decimal (bool rejected)")
    if isinstance(val, Decimal):
        d = val
    elif isinstance(val, int):
        d = Decimal(val)
    elif isinstance(val, str):
        s = val.strip()
        if not s or "_" in s or not s.isascii():
            raise ValueError(f"{safe_name} invalid ASCII Decimal string: {_safe_err_val(val)}")
        try:
            d = Decimal(s)
        except InvalidOperation as exc:
            raise ValueError(f"{safe_name} invalid Decimal: {_safe_err_val(val)}") from exc
    else:
        raise ValueError(f"{safe_name} must be Decimal/int/str, got {type(val).__name__}")
    if not d.is_finite():
        raise ValueError(f"{safe_name} must be finite, got {_safe_err_val(val)}")
    tup = d.as_tuple()
    if isinstance(tup.exponent, int) and (
        abs(tup.exponent) > max(32, max_abs_exponent) or abs(d.adjusted()) > max_abs_exponent
    ):
        raise ValueError(f"{safe_name} exponent out of safe bounds: {_safe_err_val(val)}")
    if min_val is not None:
        if (strict_min and d <= min_val) or (not strict_min and d < min_val):
            op = ">" if strict_min else ">="
            raise ValueError(f"{safe_name} must be {op} {min_val}, got {d}")
    if max_val is not None:
        if (strict_max and d >= max_val) or (not strict_max and d > max_val):
            op = "<" if strict_max else "<="
            raise ValueError(f"{safe_name} must be {op} {max_val}, got {d}")
    return d


def q_usd(value: Decimal) -> Decimal:
    d = _require_finite_decimal(value, "usd_value")
    return d.quantize(USD_Q, rounding=ROUND_HALF_UP)


def q_pct(value: Decimal) -> Decimal:
    d = _require_finite_decimal(value, "pct_value")
    return d.quantize(PCT_Q, rounding=ROUND_HALF_UP)


def percentile_decimal(sorted_values: Sequence[Decimal], p: float) -> Decimal:
    """Linear-interpolated percentile over a non-empty sorted Decimal sequence."""
    if not sorted_values:
        raise ValueError("sorted_values cannot be empty")
    p_clean = _require_finite_float(p, "p", min_val=0.0, max_val=1.0)
    n = len(sorted_values)
    if n == 1:
        return q_usd(sorted_values[0])
    pos = p_clean * (n - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return q_usd(sorted_values[lo])
    frac = Decimal(str(pos - lo))
    val = sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * frac
    return q_usd(val)


@dataclass(frozen=True)
class KioskArchConfig:
    arch_id: str
    name: str
    capex_usd: Decimal
    useful_life_months: int
    monthly_maintenance_reserve_usd: Decimal
    power_kw: Decimal
    base_refrigeration_kw: Decimal
    max_servings_per_hour: int
    service_time_cv: float
    requires_cobot_iso15066: bool


@dataclass(frozen=True)
class MenuSKU:
    sku_id: str
    name: str
    price_usd: Decimal
    ingredient_cogs_usd: Decimal
    packaging_usd: Decimal
    sales_mix_weight: Decimal
    shelf_life_days: int
    storage_max_c: Decimal
    is_chilled: bool


@dataclass(frozen=True)
class ScenarioConfig:
    scenario_id: str
    mean_daily_arrivals: float
    operating_hours_per_day: int = 12
    peak_hours_per_day: int = 4
    peak_demand_share: float = 0.55
    max_queue_wait_sec: float = 300.0
    max_queue_length: int = 6
    electricity_rate_usd_per_kwh: Decimal = Decimal("0.2200")
    monthly_rent_usd: Decimal = Decimal("1200.0000")
    monthly_restock_labor_usd: Decimal = Decimal("750.0000")
    monthly_telemetry_cloud_usd: Decimal = Decimal("0.0000")
    payment_fee_rate: Decimal = Decimal("0.0250")
    payment_fixed_fee_usd: Decimal = Decimal("0.1000")
    restock_buffer_factor: float = 1.15
    daily_cold_chain_excursion_prob: float = 0.004
    weekend_demand_multiplier: float = 1.25
    seasonality_amplitude: float = 0.15
    horizon_days: int = 365
    seed: int = 20261204


def build_default_architectures() -> Dict[str, KioskArchConfig]:
    return {
        "GANTRY-3AXIS-V1": KioskArchConfig(
            arch_id="GANTRY-3AXIS-V1",
            name="3-Axis Food-Grade Enclosed Gantry Dispenser",
            capex_usd=Decimal("24500.0000"),
            useful_life_months=48,
            monthly_maintenance_reserve_usd=Decimal("220.0000"),
            power_kw=Decimal("1.80"),
            base_refrigeration_kw=Decimal("0.75"),
            max_servings_per_hour=45,
            service_time_cv=0.25,
            requires_cobot_iso15066=False,
        ),
        "COBOT-6DOF-V1": KioskArchConfig(
            arch_id="COBOT-6DOF-V1",
            name="6-DOF Collaborative Robot Dessert Cell (ISO/TS 15066)",
            capex_usd=Decimal("38000.0000"),
            useful_life_months=60,
            monthly_maintenance_reserve_usd=Decimal("340.0000"),
            power_kw=Decimal("2.40"),
            base_refrigeration_kw=Decimal("0.85"),
            max_servings_per_hour=60,
            service_time_cv=0.20,
            requires_cobot_iso15066=True,
        ),
    }


def build_default_menu() -> Tuple[MenuSKU, ...]:
    return (
        MenuSKU(
            sku_id="TT-WAFFLE-VANILLA-01",
            name="TasteTwin Vanilla-Cocoa Robotic Waffle",
            price_usd=Decimal("5.5000"),
            ingredient_cogs_usd=Decimal("1.3500"),
            packaging_usd=Decimal("0.2800"),
            sales_mix_weight=Decimal("0.3500"),
            shelf_life_days=2,
            storage_max_c=Decimal("4.0"),
            is_chilled=True,
        ),
        MenuSKU(
            sku_id="TT-SUNDAE-PISTACHIO-02",
            name="TasteTwin Pistachio-Cardamom Soft Sundae",
            price_usd=Decimal("6.2000"),
            ingredient_cogs_usd=Decimal("1.6500"),
            packaging_usd=Decimal("0.3000"),
            sales_mix_weight=Decimal("0.3000"),
            shelf_life_days=2,
            storage_max_c=Decimal("4.0"),
            is_chilled=True,
        ),
        MenuSKU(
            sku_id="TT-SORBET-BERRY-03",
            name="TasteTwin Berry-Hibiscus Allergen-Free Sorbet",
            price_usd=Decimal("5.8000"),
            ingredient_cogs_usd=Decimal("1.4000"),
            packaging_usd=Decimal("0.2800"),
            sales_mix_weight=Decimal("0.2000"),
            shelf_life_days=14,
            storage_max_c=Decimal("-12.0"),
            is_chilled=False,
        ),
        MenuSKU(
            sku_id="TT-MOUSSE-HAZELNUT-04",
            name="TasteTwin Chilled Hazelnut-Cocoa Mousse Cup",
            price_usd=Decimal("6.5000"),
            ingredient_cogs_usd=Decimal("1.7800"),
            packaging_usd=Decimal("0.3200"),
            sales_mix_weight=Decimal("0.1500"),
            shelf_life_days=2,
            storage_max_c=Decimal("4.0"),
            is_chilled=True,
        ),
    )


def build_default_scenarios(seed: int = 20261204) -> Tuple[ScenarioConfig, ...]:
    _require_strict_int(seed, "seed")
    return (
        ScenarioConfig(
            scenario_id="LOW_DEMAND",
            mean_daily_arrivals=40.0,
            seed=seed,
        ),
        ScenarioConfig(
            scenario_id="BASE_DEMAND",
            mean_daily_arrivals=65.0,
            seed=seed,
        ),
        ScenarioConfig(
            scenario_id="HIGH_DEMAND",
            mean_daily_arrivals=110.0,
            seed=seed,
        ),
    )


def validate_inputs(
    arch: KioskArchConfig,
    menu: Sequence[MenuSKU],
    scenario: ScenarioConfig,
) -> None:
    if not menu:
        raise ValueError("menu cannot be empty")
    seen_skus: set[str] = set()
    total_w = Decimal("0")
    for m in menu:
        if not isinstance(m.sku_id, str) or not m.sku_id.strip() or chr(36) in m.sku_id:
            raise ValueError(f"invalid sku_id: {_safe_err_val(m.sku_id)}")
        if m.sku_id in seen_skus:
            raise ValueError(f"duplicate sku_id in menu: {_safe_err_val(m.sku_id)}")
        seen_skus.add(m.sku_id)
        _require_finite_decimal(m.price_usd, f"{m.sku_id}.price_usd", min_val=Decimal("0"), strict_min=True)
        _require_finite_decimal(m.ingredient_cogs_usd, f"{m.sku_id}.ingredient_cogs_usd", min_val=Decimal("0"))
        _require_finite_decimal(m.packaging_usd, f"{m.sku_id}.packaging_usd", min_val=Decimal("0"))
        w = _require_finite_decimal(m.sales_mix_weight, f"{m.sku_id}.sales_mix_weight", min_val=Decimal("0"), max_val=Decimal("1"))
        _require_strict_int(m.shelf_life_days, f"{m.sku_id}.shelf_life_days", min_val=1)
        _require_finite_decimal(m.storage_max_c, f"{m.sku_id}.storage_max_c", min_val=Decimal("-100"), max_val=Decimal("100"))
        total_w += w
    if total_w != Decimal("1.0000"):
        raise ValueError(f"menu sales_mix_weight must sum to 1.0000, got {total_w}")

    _require_finite_decimal(arch.capex_usd, "arch.capex_usd", min_val=Decimal("0"))
    _require_strict_int(arch.useful_life_months, "arch.useful_life_months", min_val=1)
    _require_finite_decimal(arch.monthly_maintenance_reserve_usd, "arch.monthly_maintenance_reserve_usd", min_val=Decimal("0"))
    _require_finite_decimal(arch.power_kw, "arch.power_kw", min_val=Decimal("0"))
    _require_finite_decimal(arch.base_refrigeration_kw, "arch.base_refrigeration_kw", min_val=Decimal("0"))
    _require_strict_int(arch.max_servings_per_hour, "arch.max_servings_per_hour", min_val=1)
    _require_finite_float(arch.service_time_cv, "arch.service_time_cv", min_val=0.0, strict_min=True)

    _require_finite_float(scenario.mean_daily_arrivals, "scenario.mean_daily_arrivals", min_val=0.0)
    _require_strict_int(scenario.horizon_days, "scenario.horizon_days", min_val=1, max_val=MAX_HORIZON_DAYS)
    _require_strict_int(scenario.operating_hours_per_day, "scenario.operating_hours_per_day", min_val=2, max_val=24)
    _require_strict_int(scenario.peak_hours_per_day, "scenario.peak_hours_per_day", min_val=1, max_val=scenario.operating_hours_per_day - 1)
    _require_finite_float(scenario.peak_demand_share, "scenario.peak_demand_share", min_val=0.0, max_val=1.0, strict_min=True, strict_max=True)
    _require_finite_float(scenario.max_queue_wait_sec, "scenario.max_queue_wait_sec", min_val=0.0)
    _require_strict_int(scenario.max_queue_length, "scenario.max_queue_length", min_val=0)
    _require_finite_decimal(scenario.electricity_rate_usd_per_kwh, "scenario.electricity_rate_usd_per_kwh", min_val=Decimal("0"))
    _require_finite_decimal(scenario.monthly_rent_usd, "scenario.monthly_rent_usd", min_val=Decimal("0"))
    _require_finite_decimal(scenario.monthly_restock_labor_usd, "scenario.monthly_restock_labor_usd", min_val=Decimal("0"))
    _require_finite_decimal(scenario.monthly_telemetry_cloud_usd, "scenario.monthly_telemetry_cloud_usd", min_val=Decimal("0"))
    _require_finite_decimal(scenario.payment_fee_rate, "scenario.payment_fee_rate", min_val=Decimal("0"), max_val=Decimal("1"), strict_max=True)
    _require_finite_decimal(scenario.payment_fixed_fee_usd, "scenario.payment_fixed_fee_usd", min_val=Decimal("0"))
    _require_finite_float(scenario.restock_buffer_factor, "scenario.restock_buffer_factor", min_val=0.0, strict_min=True)
    _require_finite_float(scenario.daily_cold_chain_excursion_prob, "scenario.daily_cold_chain_excursion_prob", min_val=0.0, max_val=1.0)
    _require_finite_float(scenario.weekend_demand_multiplier, "scenario.weekend_demand_multiplier", min_val=0.0, max_val=3.5, strict_min=True)
    _require_finite_float(scenario.seasonality_amplitude, "scenario.seasonality_amplitude", min_val=0.0, max_val=1.0, strict_max=True)
    _require_strict_int(scenario.seed, "scenario.seed")


def theoretical_mg1_peak_wait_sec(
    arch: KioskArchConfig,
    scenario: ScenarioConfig,
) -> Dict[str, object]:
    """Pollaczek-Khinchine theoretical M/G/1 mean queue wait during peak hours."""
    _require_strict_int(arch.max_servings_per_hour, "arch.max_servings_per_hour", min_val=1)
    _require_finite_float(arch.service_time_cv, "arch.service_time_cv", min_val=0.0, strict_min=True)
    _require_finite_float(scenario.mean_daily_arrivals, "scenario.mean_daily_arrivals", min_val=0.0)
    _require_finite_float(scenario.peak_demand_share, "scenario.peak_demand_share", min_val=0.0, max_val=1.0, strict_min=True, strict_max=True)
    _require_strict_int(scenario.peak_hours_per_day, "scenario.peak_hours_per_day", min_val=1, max_val=23)
    peak_arrivals_per_hour = (
        scenario.mean_daily_arrivals * scenario.peak_demand_share / scenario.peak_hours_per_day
    )
    lam = peak_arrivals_per_hour / 3600.0
    mean_s = 3600.0 / float(arch.max_servings_per_hour)
    var_s = (arch.service_time_cv * mean_s) ** 2
    second_moment_s = var_s + mean_s ** 2
    rho = lam * mean_s
    if rho >= 1.0:
        wq_sec: Optional[float] = None
    else:
        wq_sec = (lam * second_moment_s) / (2.0 * (1.0 - rho))
    return {
        "peak_arrival_rate_per_hour": round(peak_arrivals_per_hour, 4),
        "mean_service_time_sec": round(mean_s, 4),
        "peak_utilization_rho": round(rho, 4),
        "theoretical_wq_sec": round(wq_sec, 4) if wq_sec is not None else None,
        "saturated": rho >= 1.0,
    }


def _simulate_window_mg1(
    rng: random.Random,
    duration_sec: float,
    arrival_rate_per_sec: float,
    mean_service_sec: float,
    service_cv: float,
    max_wait_sec: float,
    max_queue_len: int,
) -> Tuple[int, int, int, float, float]:
    """Discrete-event M/G/1 queue with balking over a single time window.

    Returns: (arrivals, served, balked, total_wait_sec, total_service_sec)
    """
    if duration_sec <= 0.0 or arrival_rate_per_sec <= 0.0:
        return (0, 0, 0, 0.0, 0.0)

    gamma_shape = 1.0 / (service_cv * service_cv)
    gamma_scale = mean_service_sec * (service_cv * service_cv)

    t = 0.0
    server_free_time = 0.0
    pending_finish_times: Deque[float] = deque()
    arrivals = 0
    served = 0
    balked = 0
    total_wait_sec = 0.0
    total_service_sec = 0.0

    while True:
        t += rng.expovariate(arrival_rate_per_sec)
        if t > duration_sec:
            break
        arrivals += 1
        while pending_finish_times and pending_finish_times[0] <= t:
            pending_finish_times.popleft()
        in_system = len(pending_finish_times)
        waiting_ahead = max(0, in_system - 1)
        est_wait = max(0.0, server_free_time - t)
        if est_wait > max_wait_sec or waiting_ahead >= max_queue_len:
            balked += 1
            continue
        service_start = max(t, server_free_time)
        wait_sec = service_start - t
        service_time = rng.gammavariate(gamma_shape, gamma_scale)
        finish_time = service_start + service_time
        server_free_time = finish_time
        pending_finish_times.append(finish_time)
        served += 1
        total_wait_sec += wait_sec
        total_service_sec += service_time

    return (arrivals, served, balked, total_wait_sec, total_service_sec)


def simulate_single_year(
    arch: KioskArchConfig,
    menu: Sequence[MenuSKU],
    scenario: ScenarioConfig,
    seed: Optional[int] = None,
) -> Dict[str, object]:
    """Run a 365-day deterministic seeded M/G/1 + FIFO cold-chain spoilage simulation."""
    validate_inputs(arch, menu, scenario)
    if seed is not None:
        _require_strict_int(seed, "seed")
    run_seed = scenario.seed if seed is None else seed
    rng = random.Random(run_seed)

    mean_service_sec = 3600.0 / float(arch.max_servings_per_hour)
    sku_weights = [float(m.sales_mix_weight) for m in menu]
    cum_weights: List[float] = []
    acc = 0.0
    for w in sku_weights:
        acc += w
        cum_weights.append(acc)
    cum_weights[-1] = 1.0

    # FIFO inventory per SKU: deque of [qty, age_days]
    inventory: Dict[str, Deque[List[int]]] = {m.sku_id: deque() for m in menu}

    # Normalize weekday/weekend multiplier so weekly mean equals 1.0
    wknd_mult = scenario.weekend_demand_multiplier
    wkdy_mult = (7.0 - 2.0 * wknd_mult) / 5.0

    # Daily electricity cost (active dispensing hours + 24h refrigeration base load)
    daily_kwh = (
        arch.power_kw * Decimal(scenario.operating_hours_per_day)
        + arch.base_refrigeration_kw * Decimal("24")
    )
    daily_electricity_usd = q_usd(daily_kwh * scenario.electricity_rate_usd_per_kwh)

    monthly_non_elec_fixed_usd = q_usd(
        scenario.monthly_rent_usd
        + scenario.monthly_restock_labor_usd
        + scenario.monthly_telemetry_cloud_usd
        + arch.monthly_maintenance_reserve_usd
    )

    # Map each day-of-year [0..364] to month index [0..11] (cycles cleanly for horizon_days > 365)
    day_to_month: List[int] = []
    for m_idx, d_count in enumerate(MONTH_DAYS):
        day_to_month.extend([m_idx] * d_count)
    total_net_profit_usd = Decimal("0.0000")

    monthly_net_profit: List[Decimal] = [Decimal("0.0000") for _ in range(12)]
    monthly_revenue: List[Decimal] = [Decimal("0.0000") for _ in range(12)]
    monthly_spoilage: List[Decimal] = [Decimal("0.0000") for _ in range(12)]
    monthly_electricity: List[Decimal] = [Decimal("0.0000") for _ in range(12)]

    total_arrivals = 0
    total_served_queue = 0
    total_sold = 0
    total_balked = 0
    total_stockout = 0
    total_expired_units = 0
    total_cold_chain_dump_units = 0
    cold_chain_excursion_events = 0

    peak_arrivals_total = 0
    peak_balked_total = 0
    peak_served_total = 0
    peak_wait_sec_total = 0.0
    peak_service_sec_total = 0.0

    total_revenue_usd = Decimal("0.0000")
    total_cogs_usd = Decimal("0.0000")
    total_packaging_usd = Decimal("0.0000")
    total_payment_fees_usd = Decimal("0.0000")
    total_spoilage_cost_usd = Decimal("0.0000")
    total_cold_chain_dump_cost_usd = Decimal("0.0000")
    total_electricity_usd = Decimal("0.0000")
    total_fixed_non_elec_usd = Decimal("0.0000")

    cumulative_cash_usd = -arch.capex_usd
    payback_day: Optional[int] = None

    for day in range(scenario.horizon_days):
        m_idx = day_to_month[day % 365]
        days_in_m = MONTH_DAYS[m_idx]

        # Seasonality + day-of-week demand factor
        season_factor = 1.0 + scenario.seasonality_amplitude * math.sin(
            2.0 * math.pi * (day - 80) / 365.0
        )
        dow_factor = wknd_mult if (day % 7 in (5, 6)) else wkdy_mult
        expected_today = max(0.0, scenario.mean_daily_arrivals * season_factor * dow_factor)

        # Morning restock to par-level per SKU
        for m in menu:
            current_stock = sum(batch[0] for batch in inventory[m.sku_id])
            par_target = int(
                math.ceil(
                    expected_today * float(m.sales_mix_weight) * scenario.restock_buffer_factor
                )
            )
            if par_target > current_stock:
                inventory[m.sku_id].append([par_target - current_stock, 0])

        # Cold-chain excursion check (NSF/ANSI 25 health-timer lockout)
        excursion_today = rng.random() < scenario.daily_cold_chain_excursion_prob
        avail_fraction = 0.75 if excursion_today else 1.0
        if excursion_today:
            cold_chain_excursion_events += 1

        # M/G/1 Peak & Off-Peak windows
        peak_sec = float(scenario.peak_hours_per_day * 3600) * avail_fraction
        offpeak_hours = scenario.operating_hours_per_day - scenario.peak_hours_per_day
        offpeak_sec = float(offpeak_hours * 3600) * avail_fraction

        peak_rate = (
            (expected_today * scenario.peak_demand_share) / float(scenario.peak_hours_per_day * 3600)
            if scenario.peak_hours_per_day > 0
            else 0.0
        )
        offpeak_rate = (
            (expected_today * (1.0 - scenario.peak_demand_share)) / float(offpeak_hours * 3600)
            if offpeak_hours > 0
            else 0.0
        )

        p_arr, p_srv, p_blk, p_wait, p_svc = _simulate_window_mg1(
            rng,
            peak_sec,
            peak_rate,
            mean_service_sec,
            arch.service_time_cv,
            scenario.max_queue_wait_sec,
            scenario.max_queue_length,
        )
        o_arr, o_srv, o_blk, _o_wait, _o_svc = _simulate_window_mg1(
            rng,
            offpeak_sec,
            offpeak_rate,
            mean_service_sec,
            arch.service_time_cv,
            scenario.max_queue_wait_sec,
            scenario.max_queue_length,
        )

        peak_arrivals_total += p_arr
        peak_balked_total += p_blk
        peak_served_total += p_srv
        peak_wait_sec_total += p_wait
        peak_service_sec_total += p_svc

        day_arrivals = p_arr + o_arr
        day_served = p_srv + o_srv
        day_balked = p_blk + o_blk
        total_arrivals += day_arrivals
        total_served_queue += day_served
        total_balked += day_balked

        # Fulfill served orders from FIFO inventory
        day_rev = Decimal("0.0000")
        day_cogs = Decimal("0.0000")
        day_pkg = Decimal("0.0000")
        day_payfee = Decimal("0.0000")

        for _ in range(day_served):
            u = rng.random()
            chosen_idx = 0
            for idx, cw in enumerate(cum_weights):
                if u <= cw:
                    chosen_idx = idx
                    break
            sku = menu[chosen_idx]
            batches = inventory[sku.sku_id]
            while batches and batches[0][0] <= 0:
                batches.popleft()
            if not batches:
                total_stockout += 1
                continue
            batches[0][0] -= 1
            if batches[0][0] == 0:
                batches.popleft()
            total_sold += 1
            day_rev += sku.price_usd
            day_cogs += sku.ingredient_cogs_usd
            day_pkg += sku.packaging_usd
            day_payfee += q_usd(
                sku.price_usd * scenario.payment_fee_rate + scenario.payment_fixed_fee_usd
            )

        # Cold-chain excursion dumps all remaining chilled stock
        day_dump_cost = Decimal("0.0000")
        if excursion_today:
            for m in menu:
                if m.is_chilled:
                    dumped_qty = sum(b[0] for b in inventory[m.sku_id])
                    if dumped_qty > 0:
                        total_cold_chain_dump_units += dumped_qty
                        day_dump_cost += q_usd(Decimal(dumped_qty) * m.ingredient_cogs_usd)
                    inventory[m.sku_id].clear()

        # End-of-day FIFO aging & shelf-life expiration
        day_expired_cost = Decimal("0.0000")
        for m in menu:
            batches = inventory[m.sku_id]
            kept: Deque[List[int]] = deque()
            for qty, age in batches:
                if qty <= 0:
                    continue
                next_age = age + 1
                if next_age >= m.shelf_life_days:
                    total_expired_units += qty
                    day_expired_cost += q_usd(Decimal(qty) * m.ingredient_cogs_usd)
                else:
                    kept.append([qty, next_age])
            inventory[m.sku_id] = kept

        day_fixed_non_elec = q_usd(monthly_non_elec_fixed_usd / Decimal(days_in_m))
        day_total_spoilage = q_usd(day_expired_cost + day_dump_cost)
        day_net = q_usd(
            day_rev
            - day_cogs
            - day_pkg
            - day_payfee
            - day_total_spoilage
            - daily_electricity_usd
            - day_fixed_non_elec
        )

        total_revenue_usd += day_rev
        total_cogs_usd += day_cogs
        total_packaging_usd += day_pkg
        total_payment_fees_usd += day_payfee
        total_spoilage_cost_usd += day_total_spoilage
        total_cold_chain_dump_cost_usd += day_dump_cost
        total_electricity_usd += daily_electricity_usd
        total_fixed_non_elec_usd += day_fixed_non_elec

        total_net_profit_usd = q_usd(total_net_profit_usd + day_net)
        if day < 365:
            monthly_net_profit[m_idx] = q_usd(monthly_net_profit[m_idx] + day_net)
            monthly_revenue[m_idx] = q_usd(monthly_revenue[m_idx] + day_rev)
            monthly_spoilage[m_idx] = q_usd(monthly_spoilage[m_idx] + day_total_spoilage)
            monthly_electricity[m_idx] = q_usd(monthly_electricity[m_idx] + daily_electricity_usd)

        cumulative_cash_usd = q_usd(cumulative_cash_usd + day_net)
        if payback_day is None and cumulative_cash_usd >= Decimal("0.0000"):
            payback_day = day + 1

    effective_months = (
        Decimal("12")
        if scenario.horizon_days == 365
        else (Decimal(scenario.horizon_days) / Decimal("30.4167"))
    )
    annual_net_profit_usd = (
        q_usd(sum(monthly_net_profit, Decimal("0.0000")))
        if scenario.horizon_days == 365
        else q_usd(total_net_profit_usd)
    )
    avg_monthly_net_profit_usd = q_usd(annual_net_profit_usd / effective_months)

    # Payback months calculation
    payback_months: Optional[Decimal] = None
    reached_within_year1 = payback_day is not None
    if payback_day is not None:
        payback_months = q_pct(Decimal(payback_day) / Decimal("30.4167"))
    elif avg_monthly_net_profit_usd > Decimal("0.0000"):
        payback_months = q_pct(arch.capex_usd / avg_monthly_net_profit_usd)

    # Effective unit economics & break-even
    annual_fixed_usd = q_usd(total_electricity_usd + total_fixed_non_elec_usd)
    monthly_fixed_usd = q_usd(annual_fixed_usd / effective_months)
    if total_sold > 0:
        eff_price = q_usd(total_revenue_usd / Decimal(total_sold))
        eff_var_cost = q_usd(
            (total_cogs_usd + total_packaging_usd + total_payment_fees_usd + total_spoilage_cost_usd)
            / Decimal(total_sold)
        )
        eff_cm_per_unit = q_usd(eff_price - eff_var_cost)
    else:
        eff_price = Decimal("0.0000")
        eff_var_cost = Decimal("0.0000")
        eff_cm_per_unit = Decimal("0.0000")

    if eff_cm_per_unit > Decimal("0.0000"):
        breakeven_monthly_units = int(
            (monthly_fixed_usd / eff_cm_per_unit).to_integral_value(rounding=ROUND_CEILING)
        )
        breakeven_daily_units = int(
            (Decimal(breakeven_monthly_units) / Decimal("30.4167")).to_integral_value(
                rounding=ROUND_CEILING
            )
        )
    else:
        breakeven_monthly_units = None
        breakeven_daily_units = None

    sorted_m = sorted(monthly_net_profit)
    overall_balking_rate = (
        q_pct(Decimal(total_balked) / Decimal(total_arrivals))
        if total_arrivals > 0
        else Decimal("0.0000")
    )
    peak_balking_rate = (
        q_pct(Decimal(peak_balked_total) / Decimal(peak_arrivals_total))
        if peak_arrivals_total > 0
        else Decimal("0.0000")
    )
    peak_avg_wait_sec = (
        round(peak_wait_sec_total / peak_served_total, 2) if peak_served_total > 0 else 0.0
    )
    peak_avg_service_sec = (
        round(peak_service_sec_total / peak_served_total, 2) if peak_served_total > 0 else 0.0
    )
    spoilage_pct_of_revenue = (
        q_pct(total_spoilage_cost_usd / total_revenue_usd)
        if total_revenue_usd > Decimal("0")
        else Decimal("0.0000")
    )

    return {
        "arch_id": arch.arch_id,
        "scenario_id": scenario.scenario_id,
        "seed": run_seed,
        "currency": "USD",
        "horizon_days": scenario.horizon_days,
        "capex_usd": str(q_usd(arch.capex_usd)),
        "mg1_theory": theoretical_mg1_peak_wait_sec(arch, scenario),
        "queue_metrics": {
            "total_arrivals": total_arrivals,
            "total_served_queue": total_served_queue,
            "total_sold_units": total_sold,
            "total_balked_customers": total_balked,
            "total_stockout_events": total_stockout,
            "overall_balking_rate": str(overall_balking_rate),
            "peak_balking_rate": str(peak_balking_rate),
            "peak_avg_wait_sec": peak_avg_wait_sec,
            "peak_avg_service_sec": peak_avg_service_sec,
        },
        "spoilage_metrics": {
            "expired_units": total_expired_units,
            "cold_chain_dump_units": total_cold_chain_dump_units,
            "cold_chain_excursion_events": cold_chain_excursion_events,
            "total_spoilage_cost_usd": str(q_usd(total_spoilage_cost_usd)),
            "cold_chain_dump_cost_usd": str(q_usd(total_cold_chain_dump_cost_usd)),
            "spoilage_pct_of_revenue": str(spoilage_pct_of_revenue),
        },
        "annual_cashflow_usd": {
            "revenue_usd": str(q_usd(total_revenue_usd)),
            "ingredient_cogs_usd": str(q_usd(total_cogs_usd)),
            "packaging_usd": str(q_usd(total_packaging_usd)),
            "payment_fees_usd": str(q_usd(total_payment_fees_usd)),
            "spoilage_cost_usd": str(q_usd(total_spoilage_cost_usd)),
            "electricity_usd": str(q_usd(total_electricity_usd)),
            "fixed_non_elec_opex_usd": str(q_usd(total_fixed_non_elec_usd)),
            "annual_net_profit_usd": str(annual_net_profit_usd),
            "avg_monthly_net_profit_usd": str(avg_monthly_net_profit_usd),
            "ending_cumulative_cash_usd": str(cumulative_cash_usd),
        },
        "unit_economics_and_breakeven": {
            "effective_price_usd": str(eff_price),
            "effective_variable_cost_usd": str(eff_var_cost),
            "effective_contribution_margin_usd": str(eff_cm_per_unit),
            "monthly_fixed_opex_usd": str(monthly_fixed_usd),
            "breakeven_monthly_units": breakeven_monthly_units,
            "breakeven_daily_units": breakeven_daily_units,
            "payback_day": payback_day,
            "payback_months": str(payback_months) if payback_months is not None else None,
            "payback_reached_within_year1": reached_within_year1,
        },
        "year1_monthly_net_profit_usd": [str(v) for v in monthly_net_profit],
        "year1_monthly_distribution_usd": {
            "p5": str(percentile_decimal(sorted_m, 0.05)),
            "p50": str(percentile_decimal(sorted_m, 0.50)),
            "p95": str(percentile_decimal(sorted_m, 0.95)),
        },
    }


def run_monte_carlo_monthly_distribution(
    arch: KioskArchConfig,
    menu: Sequence[MenuSKU],
    scenario: ScenarioConfig,
    mc_years: int = 20,
    base_seed: Optional[int] = None,
) -> Dict[str, object]:
    """Run multi-year seeded replications for statistically robust p5/p50/p95 monthly net profit."""
    _require_strict_int(mc_years, "mc_years", min_val=1, max_val=MAX_MC_YEARS)
    if base_seed is not None:
        _require_strict_int(base_seed, "base_seed")
    start_seed = scenario.seed if base_seed is None else base_seed
    all_months: List[Decimal] = []
    payback_samples: List[Decimal] = []
    negative_months = 0

    for i in range(mc_years):
        res = simulate_single_year(arch, menu, scenario, seed=start_seed + i * 1009)
        for m_str in res["year1_monthly_net_profit_usd"]:
            val = Decimal(m_str)
            all_months.append(val)
            if val < Decimal("0.0000"):
                negative_months += 1
        pb = res["unit_economics_and_breakeven"]["payback_months"]
        if pb is not None:
            payback_samples.append(Decimal(pb))

    all_months.sort()
    payback_samples.sort()
    total_months = len(all_months)
    mean_m = q_usd(sum(all_months, Decimal("0.0000")) / Decimal(total_months))
    neg_prob = q_pct(Decimal(negative_months) / Decimal(total_months))

    return {
        "mc_years": mc_years,
        "total_months_sampled": total_months,
        "base_seed": start_seed,
        "currency": "USD",
        "monthly_net_profit_p5_usd": str(percentile_decimal(all_months, 0.05)),
        "monthly_net_profit_p50_usd": str(percentile_decimal(all_months, 0.50)),
        "monthly_net_profit_p95_usd": str(percentile_decimal(all_months, 0.95)),
        "monthly_net_profit_mean_usd": str(mean_m),
        "negative_month_probability": str(neg_prob),
        "payback_months_p50": (
            str(percentile_decimal(payback_samples, 0.50)) if payback_samples else None
        ),
        "payback_feasible_ratio": str(
            q_pct(Decimal(len(payback_samples)) / Decimal(mc_years))
        ),
    }


def run_full_stress_suite(
    arch_id: str = "GANTRY-3AXIS-V1",
    mc_years: int = 20,
    seed: int = 20261204,
) -> Dict[str, object]:
    """Execute 3-scenario (LOW/BASE/HIGH) 365-day + Monte Carlo stress suite."""
    _require_strict_int(mc_years, "mc_years", min_val=1, max_val=MAX_MC_YEARS)
    _require_strict_int(seed, "seed")
    archs = build_default_architectures()
    if arch_id not in archs:
        raise ValueError(f"Unknown arch_id: {_safe_err_val(arch_id)}")
    arch = archs[arch_id]
    menu = build_default_menu()
    scenarios = build_default_scenarios(seed=seed)

    scenario_results: Dict[str, object] = {}
    for sc in scenarios:
        year1 = simulate_single_year(arch, menu, sc, seed=seed)
        mc = run_monte_carlo_monthly_distribution(arch, menu, sc, mc_years=mc_years, base_seed=seed)
        scenario_results[sc.scenario_id] = {
            "reference_365d": year1,
            "monte_carlo_monthly": mc,
        }

    payload: Dict[str, object] = {
        "simulator": "kiosk_queue_spoilage_sim",
        "version": "1.1.1",
        "date": "2026-12-06",
        "currency": "USD",
        "arch_id": arch.arch_id,
        "arch_name": arch.name,
        "capex_usd": str(q_usd(arch.capex_usd)),
        "seed": seed,
        "mc_years": mc_years,
        "scenarios": scenario_results,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if bytes([36]) in canonical:
        raise ValueError("KURAL-3 violation: ASCII 36 found in stress suite payload")
    digest = hashlib.sha256(canonical).hexdigest()
    payload["receipt_sha256"] = digest
    return payload


if __name__ == "__main__":
    report = {
        "GANTRY-3AXIS-V1": run_full_stress_suite(arch_id="GANTRY-3AXIS-V1", mc_years=20, seed=20261204),
        "COBOT-6DOF-V1": run_full_stress_suite(arch_id="COBOT-6DOF-V1", mc_years=20, seed=20261204),
    }
    serialized = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False)
    if chr(36) in serialized:
        raise ValueError("KURAL-3 violation: ASCII 36 found in serialized report")
    print(serialized)

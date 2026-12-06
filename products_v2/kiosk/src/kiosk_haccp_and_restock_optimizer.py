"""KONU-9 Robotic Dessert Kiosk HACCP Cold-Chain Lockout State Machine & Restock Buffer Optimizer (v1.1.3).

Extends kiosk_queue_spoilage_sim.py with:
1) Fail-closed HACCP Cold-Chain Health-Timer Lockout (EU Regulation 852/2004 & NSF/ANSI 25):
   - Chilled zone (<= 4.0 C): cumulative > 4.0 C duration > 30 min OR instant >= 8.0 C -> LOCKOUT
   - Frozen zone (<= -12.0 C): cumulative > -12.0 C duration > 45 min OR instant >= -6.0 C -> LOCKOUT
   - Missing telemetry on any stocked zone (qty > 0 and reading_count == 0) -> LOCKOUT
   - Computes exact Decimal USD inventory write-off for affected SKUs + SHA-256 tamper-evident receipt.
2) Restock Buffer Grid Optimizer wired into simulate_single_year():
   - Sweeps restock_buffer_factor across candidate values for GANTRY-3AXIS-V1 / COBOT-6DOF-V1
     to maximize annual net profit (USD) balancing stockouts vs. FIFO 2-day spoilage.

v1.1.3 security hardening (KK-SEC-01/02/06/08 + KK-RT-03/04/05 + KK-RT-16/18):
- Deduplicates same-timestamp sensor readings by conservative max(temp_c), closing
  same-ts_min ordering health-timer bypass.
- Fail-closed MISSING_ZONE_TELEMETRY_LOCKOUT when a zone holds inventory (qty > 0)
  but has zero telemetry readings (unplugged sensor defense).
- Rejects non-sequence / bare-string readings and non-mapping inventory with ValueError.
- Sanitizes all user-controlled values in ValueError messages against raw chr(36).
- Replaces assert chr(36) / assert best_row with explicit ValueError guards so
  KURAL-3 holds under python3 -O.
- Enforces finite Decimal temperatures in [-100, 300] C and RFC 8259 allow_nan=False.

Pure Python stdlib, exact Decimal USD arithmetic, zero chr(36).
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from decimal import Decimal
import hashlib
import json
from typing import Any, Dict, List, Mapping, Optional, Sequence

from kiosk_queue_spoilage_sim import (  # type: ignore
    MenuSKU,
    ScenarioConfig,
    _require_finite_decimal,
    _require_finite_float,
    _require_strict_int,
    _safe_err_val,
    build_default_architectures,
    build_default_menu,
    q_usd,
    simulate_single_year,
)

HACCP_SCHEMA_VERSION = "KIOSK-HACCP-RESTOCK-OPT-V1"
CHILLED_MAX_SAFE_C = Decimal("4.0")
CHILLED_CRITICAL_INSTANT_C = Decimal("8.0")
CHILLED_MAX_EXCURSION_MIN = 30

FROZEN_MAX_SAFE_C = Decimal("-12.0")
FROZEN_CRITICAL_INSTANT_C = Decimal("-6.0")
FROZEN_MAX_EXCURSION_MIN = 45

MIN_PHYSICAL_TEMP_C = Decimal("-100.0")
MAX_PHYSICAL_TEMP_C = Decimal("300.0")
MAX_TELEMETRY_READINGS = 100_000
MAX_CANDIDATE_BUFFERS = 1000


@dataclass(frozen=True)
class TempReading:
    ts_min: int
    zone: str  # "chilled" or "frozen"
    temp_c: Decimal


def evaluate_haccp_cold_chain(
    readings: Sequence[TempReading],
    current_inventory_by_sku: Mapping[str, int],
    menu: Sequence[MenuSKU] | None = None,
) -> Dict[str, Any]:
    """Evaluate timestamped sensor telemetry and trigger fail-closed dispensing lockout."""
    if not isinstance(readings, Sequence) or isinstance(readings, (str, bytes)):
        raise ValueError("readings must be a non-string Sequence")
    if not readings:
        raise ValueError("readings cannot be empty")
    if len(readings) > MAX_TELEMETRY_READINGS:
        raise ValueError(f"readings length {len(readings)} exceeds limit {MAX_TELEMETRY_READINGS}")
    if not isinstance(current_inventory_by_sku, Mapping):
        raise ValueError("current_inventory_by_sku must be a Mapping")
    active_menu = tuple(menu) if menu is not None else build_default_menu()
    valid_sku_ids = {sku.sku_id for sku in active_menu}

    clean_inventory: Dict[str, int] = {}
    stocked_zones: set[str] = set()
    sku_zone_map: Dict[str, str] = {
        sku.sku_id: ("chilled" if sku.is_chilled else "frozen") for sku in active_menu
    }
    for sku_key, raw_qty in current_inventory_by_sku.items():
        if sku_key not in valid_sku_ids:
            raise ValueError(f"unknown SKU in inventory: {_safe_err_val(sku_key)}")
        qty_clean = _require_strict_int(raw_qty, f"inventory[{sku_key}]", min_val=0)
        clean_inventory[sku_key] = qty_clean
        if qty_clean > 0:
            stocked_zones.add(sku_zone_map[sku_key])

    by_zone: Dict[str, List[TempReading]] = {"chilled": [], "frozen": []}
    for idx, r in enumerate(readings):
        if not isinstance(r, TempReading):
            raise ValueError(f"readings[{idx}] must be a TempReading")
        if r.zone not in by_zone:
            raise ValueError(f"invalid zone: {_safe_err_val(r.zone)}")
        ts_clean = _require_strict_int(r.ts_min, f"readings[{idx}].ts_min", min_val=0)
        temp_clean = _require_finite_decimal(
            r.temp_c,
            f"readings[{idx}].temp_c",
            min_val=MIN_PHYSICAL_TEMP_C,
            max_val=MAX_PHYSICAL_TEMP_C,
        )
        by_zone[r.zone].append(TempReading(ts_min=ts_clean, zone=r.zone, temp_c=temp_clean))

    zone_reports: Dict[str, Dict[str, Any]] = {}
    locked_zones: List[str] = []

    for zone_name, max_safe, instant_crit, max_min in (
        ("chilled", CHILLED_MAX_SAFE_C, CHILLED_CRITICAL_INSTANT_C, CHILLED_MAX_EXCURSION_MIN),
        ("frozen", FROZEN_MAX_SAFE_C, FROZEN_CRITICAL_INSTANT_C, FROZEN_MAX_EXCURSION_MIN),
    ):
        raw_zone_reads = by_zone[zone_name]
        # Collapse same-timestamp readings conservatively to max(temp_c) so ordering cannot reset timer
        worst_by_ts: Dict[int, Decimal] = {}
        for item in raw_zone_reads:
            cur = worst_by_ts.get(item.ts_min)
            if cur is None or item.temp_c > cur:
                worst_by_ts[item.ts_min] = item.temp_c
        z_reads = [
            TempReading(ts_min=ts, zone=zone_name, temp_c=worst_by_ts[ts])
            for ts in sorted(worst_by_ts.keys())
        ]

        excursion_minutes = 0
        max_observed: Optional[Decimal] = None
        lockout_triggered = False
        lockout_reason: Optional[str] = None
        lockout_ts_min: Optional[int] = None

        if not z_reads and zone_name in stocked_zones:
            lockout_triggered = True
            lockout_reason = f"MISSING_ZONE_TELEMETRY_LOCKOUT:{zone_name}"
            lockout_ts_min = None
        else:
            prev_ts: Optional[int] = None
            prev_above = False
            for r in z_reads:
                if max_observed is None or r.temp_c > max_observed:
                    max_observed = r.temp_c
                if prev_ts is not None and prev_above:
                    excursion_minutes += r.ts_min - prev_ts

                if r.temp_c >= instant_crit and not lockout_triggered:
                    lockout_triggered = True
                    lockout_reason = f"CRITICAL_INSTANT_TEMP_BREACH:{r.temp_c}C>={instant_crit}C"
                    lockout_ts_min = r.ts_min
                elif excursion_minutes > max_min and not lockout_triggered:
                    lockout_triggered = True
                    lockout_reason = f"HEALTH_TIMER_EXCEEDED:{excursion_minutes}min>{max_min}min"
                    lockout_ts_min = r.ts_min

                prev_ts = r.ts_min
                prev_above = r.temp_c > max_safe

        if lockout_triggered:
            locked_zones.append(zone_name)
        zone_reports[zone_name] = {
            "reading_count": len(raw_zone_reads),
            "max_safe_c": str(max_safe),
            "max_observed_c": str(max_observed) if max_observed is not None else None,
            "cumulative_excursion_min": excursion_minutes,
            "max_allowed_excursion_min": max_min,
            "lockout_triggered": lockout_triggered,
            "lockout_reason": lockout_reason,
            "lockout_ts_min": lockout_ts_min,
        }

    writeoff_units = 0
    writeoff_usd = Decimal("0.0000")
    dumped_skus: List[Dict[str, Any]] = []

    for sku in active_menu:
        sku_zone = "chilled" if sku.is_chilled else "frozen"
        qty = clean_inventory.get(sku.sku_id, 0)
        if sku_zone in locked_zones and qty > 0:
            sku_loss = q_usd(Decimal(qty) * sku.ingredient_cogs_usd)
            writeoff_units += qty
            writeoff_usd = q_usd(writeoff_usd + sku_loss)
            dumped_skus.append(
                {
                    "sku_id": sku.sku_id,
                    "zone": sku_zone,
                    "dumped_units": qty,
                    "writeoff_usd": str(sku_loss),
                }
            )

    report: Dict[str, Any] = {
        "schema": HACCP_SCHEMA_VERSION,
        "currency": "USD",
        "dispensing_locked": len(locked_zones) > 0,
        "locked_zones": locked_zones,
        "zones": zone_reports,
        "spoilage_writeoff_units": writeoff_units,
        "spoilage_writeoff_usd": str(writeoff_usd),
        "dumped_skus": dumped_skus,
    }
    raw_str = json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    if chr(36) in raw_str:
        raise ValueError("KURAL-3 violation: ASCII 36 found in HACCP report")
    sha = hashlib.sha256(raw_str.encode("utf-8")).hexdigest()
    report["haccp_receipt_id"] = f"KHACCP-{sha[:12].upper()}"
    report["haccp_sha256"] = sha
    return report


def optimize_restock_buffer(
    *,
    arch_id: str = "GANTRY-3AXIS-V1",
    mean_daily_arrivals: float = 65.0,
    candidate_buffers: Sequence[float] = (0.95, 1.05, 1.15, 1.25, 1.35),
    seed: int = 20261204,
) -> Dict[str, Any]:
    """Sweep restock_buffer_factor using simulate_single_year() to maximize annual net profit (USD)."""
    archs = build_default_architectures()
    if arch_id not in archs:
        raise ValueError(f"unknown arch_id: {_safe_err_val(arch_id)}")
    arrivals_clean = _require_finite_float(mean_daily_arrivals, "mean_daily_arrivals", min_val=0.0)
    seed_clean = _require_strict_int(seed, "seed")
    if not isinstance(candidate_buffers, Sequence) or isinstance(candidate_buffers, (str, bytes)) or not candidate_buffers:
        raise ValueError("candidate_buffers cannot be empty")
    if len(candidate_buffers) > MAX_CANDIDATE_BUFFERS:
        raise ValueError(f"candidate_buffers length {len(candidate_buffers)} exceeds limit {MAX_CANDIDATE_BUFFERS}")

    arch = archs[arch_id]
    menu = build_default_menu()
    base_sc = ScenarioConfig(
        scenario_id=f"OPT_{arch_id}",
        mean_daily_arrivals=arrivals_clean,
        seed=seed_clean,
    )

    grid_rows: List[Dict[str, Any]] = []
    best_row: Optional[Dict[str, Any]] = None
    best_profit: Optional[Decimal] = None

    for idx, buf in enumerate(candidate_buffers):
        buf_clean = _require_finite_float(buf, f"candidate_buffers[{idx}]", min_val=0.0, strict_min=True)
        sc = replace(base_sc, restock_buffer_factor=buf_clean)
        sim = simulate_single_year(arch, menu, sc, seed=seed_clean)
        net_profit = Decimal(str(sim["annual_cashflow_usd"]["annual_net_profit_usd"]))
        row = {
            "restock_buffer_factor": round(buf_clean, 4),
            "annual_net_profit_usd": str(net_profit),
            "annual_revenue_usd": sim["annual_cashflow_usd"]["revenue_usd"],
            "annual_spoilage_cost_usd": sim["annual_cashflow_usd"]["spoilage_cost_usd"],
            "total_sold_units": sim["queue_metrics"]["total_sold_units"],
            "total_stockout_events": sim["queue_metrics"]["total_stockout_events"],
            "expired_units": sim["spoilage_metrics"]["expired_units"],
            "payback_months": sim["unit_economics_and_breakeven"]["payback_months"],
        }
        grid_rows.append(row)
        if best_profit is None or net_profit > best_profit:
            best_profit = net_profit
            best_row = row

    if best_row is None:
        raise ValueError("optimizer produced no candidate rows")
    payload: Dict[str, Any] = {
        "schema": HACCP_SCHEMA_VERSION,
        "currency": "USD",
        "arch_id": arch_id,
        "mean_daily_arrivals": arrivals_clean,
        "seed": seed_clean,
        "best_policy": best_row,
        "grid": grid_rows,
    }
    raw_str = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    if chr(36) in raw_str:
        raise ValueError("KURAL-3 violation: ASCII 36 found in optimizer payload")
    sha = hashlib.sha256(raw_str.encode("utf-8")).hexdigest()
    payload["optimizer_receipt_id"] = f"KOPT-{sha[:12].upper()}"
    payload["optimizer_sha256"] = sha
    return payload

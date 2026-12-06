"""KONU-9 Robotic Dessert Kiosk CIP Compliance Auditor & 3-Tier TOU Tariff Scheduler (v1.1.3).

Implements two fail-closed engineering modules for autonomous robotic dessert kiosks:
1) Clean-in-Place (CIP) Thermal Pasteurization & Sanitation Auditor (NSF/ANSI 25,
   FDA Food Code 4-602.11, Regulation (EC) No 852/2004 Annex II):
     - KIOSK-CIP-001: Non-strictly-increasing, duplicate timestamp/cycle_id, or invalid CIP cycle.
     - KIOSK-CIP-002: Pasteurization temperature < 65.6 C or hold duration < 30 min.
     - KIOSK-CIP-003: Daily heat-treatment interval > 24.0 h (1440 min).
     - KIOSK-CIP-004: Full disassembly/sanitization interval exceeded
       (> 336 h for heat-treatment units; > 24 h for non-heat-treatment units).
     - KIOSK-CIP-005: Post-pasteurization / post-wash cool-down to <= 5.0 C exceeded
       120 min or cooldown_end_temp_c > peak_temp_c.
   Emits deterministic SHA-256 canonical receipts and OASIS SARIF 2.1.0 reports.

2) 3-Tier Commercial Time-of-Use (TOU) Electricity & Monthly Peak-kW Demand
   Charge Optimizer:
   Evaluates all 24 candidate daily CIP start hours (0..23) across base
   refrigeration, arrival-scaled actuation, CIP pasteurization heater surge,
   on-peak monthly kW demand charges, and lost-serving opportunity cost in
   exact Decimal USD (0.0001 USD quantization).

v1.1.3 security hardening (KK-SEC-01/02/03/05/07 + KK-RT-01/02/06 + KK-RT-16/17/18):
- Strictly increasing CIP timestamps (rejects same-minute duplicate ts_min).
- Enforces post-wash cool-down and cool_t <= peak_t thermal physics gate on both
  heat_treatment and full_wash before resetting sanitation clocks.
- Rejects non-sequence / bare-string records and non-CipCycleRecord elements with ValueError.
- Sanitizes all ValueError messages against raw chr(36).
- Validates profile.arch_id and tariff.tariff_id against blank/control-char/chr(36).
- Enforces finite Decimal bounds, rejects bool-as-int, sanitizes SARIF URIs.

Pure Python 3.11+ stdlib only, exact Decimal USD arithmetic, zero chr(36).
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, ROUND_HALF_UP
import hashlib
import json
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from kiosk_queue_spoilage_sim import (  # type: ignore
    _require_finite_decimal,
    _require_strict_int,
    _safe_err_val,
)

CIP_SCHEMA_VERSION = "KIOSK-CIP-TOU-V110"
CIP_MODULE_VERSION = "1.1.1"
QUANT_USD = Decimal("0.0001")
QUANT_KW = Decimal("0.001")

PASTEURIZATION_MIN_TEMP_C = Decimal("65.6")
PASTEURIZATION_MIN_HOLD_MIN = 30
COOLDOWN_MAX_TARGET_C = Decimal("5.0")
COOLDOWN_MAX_MINUTES = 120
DAILY_HEAT_MAX_INTERVAL_MIN = 1440
FULL_WASH_HEAT_TREATMENT_MAX_HOURS = 336
FULL_WASH_STANDARD_MAX_HOURS = 24
MIN_CIP_TEMP_C = Decimal("-50.0")
MAX_CIP_TEMP_C = Decimal("300.0")
MAX_CIP_RECORDS = 100_000
MAX_CYCLE_ID_LEN = 128

CIP_RULES: Tuple[Dict[str, Any], ...] = (
    {
        "id": "KIOSK-CIP-001",
        "name": "NonMonotonicCipTimestamp",
        "shortDescription": {"text": "CIP log timestamps were non-increasing, duplicated cycle_id, or invalid (fail-closed lockout)."},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "KIOSK-CIP-002",
        "name": "InsufficientPasteurizationThermalDose",
        "shortDescription": {"text": "CIP heat-treatment cycle failed >= 65.6 C for >= 30 min (NSF/ANSI 25)."},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "KIOSK-CIP-003",
        "name": "DailyHeatTreatmentIntervalExceeded",
        "shortDescription": {"text": "Elapsed time since last compliant heat-treatment CIP exceeded 24 hours."},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "KIOSK-CIP-004",
        "name": "FullDisassemblySanitationOverdue",
        "shortDescription": {"text": "Elapsed time since last full disassembly wash exceeded statutory limit."},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "KIOSK-CIP-005",
        "name": "PostPasteurizationCooldownExceeded",
        "shortDescription": {"text": "Post-CIP cooling to <= 5.0 C exceeded 120 minutes or violated thermal physics (FDA 2-hour gate)."},
        "defaultConfiguration": {"level": "error"},
    },
)


def sanitize_sarif_uri(uri: str, default: str = "cip_telemetry.json") -> str:
    """Sanitize SARIF artifactLocation.uri against traversal, schemes, control chars, and chr(36)."""
    if not isinstance(uri, str):
        return default
    cleaned = "".join(ch for ch in uri if ord(ch) >= 32 and ch != chr(36)).strip()
    cleaned = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", cleaned)
    cleaned = cleaned.replace("\\", "/")
    parts = [p for p in cleaned.split("/") if p and p not in (".", "..")]
    if not parts:
        return default
    return "/".join(parts)[:255]


def q_usd(val: Decimal) -> Decimal:
    d = _require_finite_decimal(val, "usd_value")
    return d.quantize(QUANT_USD, rounding=ROUND_HALF_UP)


def q_kw(val: Decimal) -> Decimal:
    d = _require_finite_decimal(val, "kw_value")
    return d.quantize(QUANT_KW, rounding=ROUND_HALF_UP)


@dataclass(frozen=True)
class CipCycleRecord:
    cycle_id: str
    timestamp_min: int
    cycle_type: str  # "heat_treatment" or "full_wash"
    peak_temp_c: Decimal
    hold_minutes: int
    cooldown_end_temp_c: Decimal
    cooldown_minutes: int


@dataclass(frozen=True)
class KioskPowerProfile:
    arch_id: str
    base_refrigeration_kw: Decimal
    active_actuation_kw: Decimal
    cip_heater_kw: Decimal
    cip_duration_hours: Decimal
    avg_contribution_margin_per_serving_usd: Decimal


@dataclass(frozen=True)
class TouTariffSchedule:
    tariff_id: str
    off_peak_usd_per_kwh: Decimal
    mid_peak_usd_per_kwh: Decimal
    on_peak_usd_per_kwh: Decimal
    on_peak_demand_charge_usd_per_kw_month: Decimal
    off_peak_hours: Tuple[int, ...] = (0, 1, 2, 3, 4, 5, 6)
    on_peak_hours: Tuple[int, ...] = (17, 18, 19, 20, 21)

    def rate_for_hour(self, hour: int) -> Tuple[str, Decimal]:
        _require_strict_int(hour, "hour")
        h = hour % 24
        if h in self.off_peak_hours:
            return ("OFF_PEAK", self.off_peak_usd_per_kwh)
        if h in self.on_peak_hours:
            return ("ON_PEAK", self.on_peak_usd_per_kwh)
        return ("MID_PEAK", self.mid_peak_usd_per_kwh)


# 24-hour mall dessert arrival weights summing to exact 1.0000
DEFAULT_HOURLY_ARRIVAL_WEIGHTS: Tuple[Decimal, ...] = (
    Decimal("0.0000"),  # 00
    Decimal("0.0000"),  # 01
    Decimal("0.0000"),  # 02
    Decimal("0.0000"),  # 03
    Decimal("0.0000"),  # 04
    Decimal("0.0000"),  # 05
    Decimal("0.0000"),  # 06
    Decimal("0.0000"),  # 07
    Decimal("0.0100"),  # 08
    Decimal("0.0200"),  # 09
    Decimal("0.0350"),  # 10
    Decimal("0.0550"),  # 11
    Decimal("0.0850"),  # 12
    Decimal("0.0950"),  # 13
    Decimal("0.0800"),  # 14
    Decimal("0.0750"),  # 15
    Decimal("0.0800"),  # 16
    Decimal("0.0950"),  # 17 (on-peak)
    Decimal("0.1100"),  # 18 (on-peak)
    Decimal("0.1050"),  # 19 (on-peak)
    Decimal("0.0850"),  # 20 (on-peak)
    Decimal("0.0500"),  # 21 (on-peak)
    Decimal("0.0200"),  # 22
    Decimal("0.0000"),  # 23
)


def build_default_power_profiles() -> Dict[str, KioskPowerProfile]:
    return {
        "GANTRY-3AXIS-V1": KioskPowerProfile(
            arch_id="GANTRY-3AXIS-V1",
            base_refrigeration_kw=Decimal("0.850"),
            active_actuation_kw=Decimal("0.450"),
            cip_heater_kw=Decimal("2.800"),
            cip_duration_hours=Decimal("1.5"),
            avg_contribution_margin_per_serving_usd=Decimal("3.2500"),
        ),
        "COBOT-6DOF-V1": KioskPowerProfile(
            arch_id="COBOT-6DOF-V1",
            base_refrigeration_kw=Decimal("0.950"),
            active_actuation_kw=Decimal("0.750"),
            cip_heater_kw=Decimal("2.800"),
            cip_duration_hours=Decimal("1.5"),
            avg_contribution_margin_per_serving_usd=Decimal("3.2500"),
        ),
    }


def build_default_tariffs() -> Dict[str, TouTariffSchedule]:
    return {
        "STANDARD_3TIER_TOU": TouTariffSchedule(
            tariff_id="STANDARD_3TIER_TOU",
            off_peak_usd_per_kwh=Decimal("0.0950"),
            mid_peak_usd_per_kwh=Decimal("0.1550"),
            on_peak_usd_per_kwh=Decimal("0.2850"),
            on_peak_demand_charge_usd_per_kw_month=Decimal("14.5000"),
        ),
        "HIGH_PEAK_MALL_TOU": TouTariffSchedule(
            tariff_id="HIGH_PEAK_MALL_TOU",
            off_peak_usd_per_kwh=Decimal("0.1050"),
            mid_peak_usd_per_kwh=Decimal("0.1800"),
            on_peak_usd_per_kwh=Decimal("0.3600"),
            on_peak_demand_charge_usd_per_kw_month=Decimal("22.0000"),
        ),
    }


def _canonical_sha256(obj: Mapping[str, Any]) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    if chr(36) in raw:
        raise ValueError("KURAL-3 violation: ASCII 36 found in canonical payload")
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _validate_clean_identifier(val: Any, field_name: str, max_len: int = MAX_CYCLE_ID_LEN) -> str:
    if not isinstance(val, str):
        raise ValueError(f"{field_name} must be a str")
    cleaned = val.strip()
    if not cleaned or len(cleaned) > max_len:
        raise ValueError(f"{field_name} must be non-empty and <= {max_len} chars")
    if chr(36) in cleaned or any(ord(ch) < 32 for ch in cleaned):
        raise ValueError(f"{field_name} contains forbidden control char or ASCII-36")
    return cleaned


def _validate_cycle_id(cycle_id: Any, idx: int) -> str:
    return _validate_clean_identifier(cycle_id, f"records[{idx}].cycle_id")


def audit_cip_compliance(
    records: Sequence[CipCycleRecord],
    current_time_min: int,
    heat_treatment_certified: bool = True,
) -> Dict[str, Any]:
    """Fail-closed CIP sanitation & thermal pasteurization compliance auditor."""
    if not isinstance(records, Sequence) or isinstance(records, (str, bytes)):
        raise ValueError("records must be a non-string Sequence")
    if len(records) > MAX_CIP_RECORDS:
        raise ValueError(f"records length {len(records)} exceeds limit {MAX_CIP_RECORDS}")
    _require_strict_int(current_time_min, "current_time_min")
    if not isinstance(heat_treatment_certified, bool):
        raise ValueError("heat_treatment_certified must be a bool")

    violations: List[Dict[str, Any]] = []
    last_ts: Optional[int] = None
    last_end_ts: Optional[int] = None
    last_valid_heat_ts: Optional[int] = None
    last_valid_full_wash_ts: Optional[int] = None
    seen_cycle_ids: set[str] = set()

    if current_time_min < 0:
        violations.append({
            "rule_id": "KIOSK-CIP-001",
            "cycle_id": "CLOCK",
            "message": f"Negative current_time_min={current_time_min}",
        })

    for idx, rec in enumerate(records):
        if not isinstance(rec, CipCycleRecord):
            raise ValueError(f"records[{idx}] must be a CipCycleRecord")
        cid = _validate_cycle_id(rec.cycle_id, idx)
        ts = _require_strict_int(rec.timestamp_min, f"records[{idx}].timestamp_min")
        peak_t = _require_finite_decimal(
            rec.peak_temp_c, f"records[{idx}].peak_temp_c", min_val=MIN_CIP_TEMP_C, max_val=MAX_CIP_TEMP_C
        )
        hold_m = _require_strict_int(rec.hold_minutes, f"records[{idx}].hold_minutes", min_val=0)
        cool_t = _require_finite_decimal(
            rec.cooldown_end_temp_c,
            f"records[{idx}].cooldown_end_temp_c",
            min_val=MIN_CIP_TEMP_C,
            max_val=MAX_CIP_TEMP_C,
        )
        cool_m = _require_strict_int(rec.cooldown_minutes, f"records[{idx}].cooldown_minutes", min_val=0)

        if cid in seen_cycle_ids:
            violations.append({
                "rule_id": "KIOSK-CIP-001",
                "cycle_id": cid,
                "message": f"Duplicate CIP cycle_id={cid} (replay rejected)",
            })
            continue
        seen_cycle_ids.add(cid)

        if ts < 0 or (last_ts is not None and ts <= last_ts):
            violations.append({
                "rule_id": "KIOSK-CIP-001",
                "cycle_id": cid,
                "message": (
                    f"Non-strictly-increasing or negative CIP timestamp: {ts} "
                    f"after {last_ts}"
                ),
            })
            continue
        if ts > current_time_min:
            violations.append({
                "rule_id": "KIOSK-CIP-001",
                "cycle_id": cid,
                "message": (
                    f"Future CIP timestamp {ts} > current_time_min {current_time_min}"
                ),
            })
            continue
        cycle_end_ts = ts + hold_m + cool_m
        if last_end_ts is not None and ts < last_end_ts:
            violations.append({
                "rule_id": "KIOSK-CIP-001",
                "cycle_id": cid,
                "message": (
                    f"Physically overlapping CIP cycle: start_min={ts} "
                    f"< previous_completion_min={last_end_ts}"
                ),
            })
            continue
        if cycle_end_ts > current_time_min:
            violations.append({
                "rule_id": "KIOSK-CIP-001",
                "cycle_id": cid,
                "message": (
                    f"Unfinished CIP cycle: completion_min={cycle_end_ts} "
                    f"> current_time_min={current_time_min}"
                ),
            })
            continue
        last_ts = ts
        last_end_ts = cycle_end_ts

        if rec.cycle_type == "heat_treatment":
            thermal_ok = (
                peak_t >= PASTEURIZATION_MIN_TEMP_C
                and hold_m >= PASTEURIZATION_MIN_HOLD_MIN
            )
            if not thermal_ok:
                violations.append({
                    "rule_id": "KIOSK-CIP-002",
                    "cycle_id": cid,
                    "message": (
                        f"Pasteurization failed: peak_temp_c={peak_t} "
                        f"(< {PASTEURIZATION_MIN_TEMP_C}) or hold_minutes={hold_m} "
                        f"(< {PASTEURIZATION_MIN_HOLD_MIN})"
                    ),
                })
            cooldown_ok = (
                cool_t <= COOLDOWN_MAX_TARGET_C
                and cool_m <= COOLDOWN_MAX_MINUTES
                and cool_t <= peak_t
            )
            if not cooldown_ok:
                violations.append({
                    "rule_id": "KIOSK-CIP-005",
                    "cycle_id": cid,
                    "message": (
                        f"Post-pasteurization cool-down failed: end_temp_c={cool_t} "
                        f"(> {COOLDOWN_MAX_TARGET_C} or > peak {peak_t}) or cooldown_minutes={cool_m} "
                        f"(> {COOLDOWN_MAX_MINUTES})"
                    ),
                })
            if thermal_ok and cooldown_ok:
                last_valid_heat_ts = ts
        elif rec.cycle_type == "full_wash":
            fw_cooldown_ok = (
                cool_t <= COOLDOWN_MAX_TARGET_C
                and cool_m <= COOLDOWN_MAX_MINUTES
                and cool_t <= peak_t
            )
            if not fw_cooldown_ok:
                violations.append({
                    "rule_id": "KIOSK-CIP-005",
                    "cycle_id": cid,
                    "message": (
                        f"Full-wash post-sanitation cool-down failed: end_temp_c={cool_t} "
                        f"(> {COOLDOWN_MAX_TARGET_C} or > peak {peak_t}) or cooldown_minutes={cool_m} "
                        f"(> {COOLDOWN_MAX_MINUTES})"
                    ),
                })
            else:
                last_valid_full_wash_ts = ts
                # A compliant full disassembly wash also resets the daily sanitation clock.
                last_valid_heat_ts = ts
        else:
            safe_ctype = "".join(ch for ch in str(rec.cycle_type) if ord(ch) >= 32 and ch != chr(36))[:64]
            violations.append({
                "rule_id": "KIOSK-CIP-001",
                "cycle_id": cid,
                "message": f"Unknown CIP cycle_type={safe_ctype}",
            })

    if heat_treatment_certified:
        if last_valid_heat_ts is None or (current_time_min - last_valid_heat_ts) > DAILY_HEAT_MAX_INTERVAL_MIN:
            elapsed = None if last_valid_heat_ts is None else (current_time_min - last_valid_heat_ts)
            violations.append({
                "rule_id": "KIOSK-CIP-003",
                "cycle_id": "INTERVAL_CHECK",
                "message": (
                    f"Daily heat-treatment interval exceeded: elapsed_min={elapsed} "
                    f"(limit={DAILY_HEAT_MAX_INTERVAL_MIN})"
                ),
            })

    full_wash_limit_min = (
        FULL_WASH_HEAT_TREATMENT_MAX_HOURS * 60
        if heat_treatment_certified
        else FULL_WASH_STANDARD_MAX_HOURS * 60
    )
    if last_valid_full_wash_ts is None or (current_time_min - last_valid_full_wash_ts) > full_wash_limit_min:
        elapsed_fw = None if last_valid_full_wash_ts is None else (current_time_min - last_valid_full_wash_ts)
        violations.append({
            "rule_id": "KIOSK-CIP-004",
            "cycle_id": "FULL_WASH_CHECK",
            "message": (
                f"Full disassembly wash overdue: elapsed_min={elapsed_fw} "
                f"(limit_min={full_wash_limit_min})"
            ),
        })

    dispensing_locked = len(violations) > 0
    core: Dict[str, Any] = {
        "schema": CIP_SCHEMA_VERSION,
        "current_time_min": current_time_min,
        "heat_treatment_certified": heat_treatment_certified,
        "records_audited": len(records),
        "last_valid_heat_ts": last_valid_heat_ts,
        "last_valid_full_wash_ts": last_valid_full_wash_ts,
        "dispensing_locked": dispensing_locked,
        "violation_count": len(violations),
        "violations": violations,
    }
    digest = _canonical_sha256(core)
    core["cip_receipt_id"] = f"CIP-{digest[:16].upper()}"
    core["cip_receipt_sha256"] = digest
    return core


def build_cip_sarif_report(
    audit_result: Mapping[str, Any],
    artifact_uri: str = "cip_telemetry.json",
) -> Dict[str, Any]:
    """Emit OASIS SARIF 2.1.0 report for fail-closed CIP sanitation audit (zero chr(36))."""
    safe_uri = sanitize_sarif_uri(artifact_uri, default="cip_telemetry.json")
    results = []
    for v in audit_result.get("violations", []):
        results.append({
            "ruleId": v["rule_id"],
            "level": "error",
            "message": {"text": v["message"]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": safe_uri},
                    }
                }
            ],
            "properties": {"cycle_id": v["cycle_id"]},
        })
    sarif: Dict[str, Any] = {
        "version": "2.1.0",
        "schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "kiosk-cip-auditor",
                        "version": CIP_MODULE_VERSION,
                        "rules": list(CIP_RULES),
                    }
                },
                "results": results,
                "properties": {
                    "cip_receipt_id": audit_result["cip_receipt_id"],
                    "dispensing_locked": audit_result["dispensing_locked"],
                },
            }
        ],
    }
    serialized = json.dumps(sarif, sort_keys=True, ensure_ascii=True, allow_nan=False)
    if chr(36) in serialized:
        raise ValueError("KURAL-3 violation: ASCII 36 found in CIP SARIF report")
    return sarif


def _validate_power_profile(profile: KioskPowerProfile) -> None:
    _validate_clean_identifier(profile.arch_id, "profile.arch_id")
    _require_finite_decimal(profile.base_refrigeration_kw, "profile.base_refrigeration_kw", min_val=Decimal("0"))
    _require_finite_decimal(profile.active_actuation_kw, "profile.active_actuation_kw", min_val=Decimal("0"))
    _require_finite_decimal(profile.cip_heater_kw, "profile.cip_heater_kw", min_val=Decimal("0"))
    _require_finite_decimal(
        profile.cip_duration_hours,
        "profile.cip_duration_hours",
        min_val=Decimal("0"),
        max_val=Decimal("24"),
        strict_min=True,
    )
    _require_finite_decimal(
        profile.avg_contribution_margin_per_serving_usd,
        "profile.avg_contribution_margin_per_serving_usd",
        min_val=Decimal("0"),
    )


def _validate_tariff_schedule(tariff: TouTariffSchedule) -> None:
    _validate_clean_identifier(tariff.tariff_id, "tariff.tariff_id")
    _require_finite_decimal(tariff.off_peak_usd_per_kwh, "tariff.off_peak_usd_per_kwh", min_val=Decimal("0"))
    _require_finite_decimal(tariff.mid_peak_usd_per_kwh, "tariff.mid_peak_usd_per_kwh", min_val=Decimal("0"))
    _require_finite_decimal(tariff.on_peak_usd_per_kwh, "tariff.on_peak_usd_per_kwh", min_val=Decimal("0"))
    _require_finite_decimal(
        tariff.on_peak_demand_charge_usd_per_kw_month,
        "tariff.on_peak_demand_charge_usd_per_kw_month",
        min_val=Decimal("0"),
    )
    off_set: set[int] = set()
    for h in tariff.off_peak_hours:
        off_set.add(_require_strict_int(h, "tariff.off_peak_hours", min_val=0, max_val=23))
    on_set: set[int] = set()
    for h in tariff.on_peak_hours:
        on_set.add(_require_strict_int(h, "tariff.on_peak_hours", min_val=0, max_val=23))
    if off_set & on_set:
        raise ValueError(f"tariff off_peak_hours and on_peak_hours overlap: {sorted(off_set & on_set)}")


def evaluate_cip_start_hour(
    profile: KioskPowerProfile,
    tariff: TouTariffSchedule,
    cip_start_hour: int,
    mean_daily_arrivals: Decimal = Decimal("65"),
    hourly_weights: Sequence[Decimal] = DEFAULT_HOURLY_ARRIVAL_WEIGHTS,
) -> Dict[str, Any]:
    """Evaluate exact Decimal daily & annual USD electricity + demand + downtime cost."""
    _require_strict_int(cip_start_hour, "cip_start_hour", min_val=0, max_val=23)
    arrivals_clean = _require_finite_decimal(mean_daily_arrivals, "mean_daily_arrivals", min_val=Decimal("0"))
    _validate_power_profile(profile)
    _validate_tariff_schedule(tariff)
    if len(hourly_weights) != 24:
        raise ValueError("hourly_weights must have length 24")
    clean_weights: List[Decimal] = []
    for idx, w in enumerate(hourly_weights):
        clean_weights.append(
            _require_finite_decimal(w, f"hourly_weights[{idx}]", min_val=Decimal("0"), max_val=Decimal("1"))
        )
    if sum(clean_weights, Decimal("0")) != Decimal("1.0000"):
        raise ValueError("hourly_weights must sum to exact 1.0000")

    cip_hour_frac: Dict[int, Decimal] = {}
    rem = profile.cip_duration_hours
    offset = 0
    while rem > Decimal("0"):
        frac = min(Decimal("1"), rem)
        cip_hour_frac[(cip_start_hour + offset) % 24] = frac
        rem -= frac
        offset += 1

    daily_energy_kwh = Decimal("0")
    daily_energy_cost_usd = Decimal("0")
    daily_lost_servings = Decimal("0")
    peak_on_peak_kw = Decimal("0")

    for h in range(24):
        cip_frac = cip_hour_frac.get(h, Decimal("0"))
        active_frac = Decimal("1") - cip_frac
        w_h = clean_weights[h]
        expected_arrivals_h = arrivals_clean * w_h
        lost_servings_h = expected_arrivals_h * cip_frac
        daily_lost_servings += lost_servings_h

        actuation_kw_h = (
            profile.active_actuation_kw * active_frac
            if w_h > Decimal("0")
            else Decimal("0")
        )
        cip_kw_instant = profile.cip_heater_kw if cip_frac > Decimal("0") else Decimal("0")
        hour_peak_kw = profile.base_refrigeration_kw + actuation_kw_h + cip_kw_instant
        hour_energy_kwh = (
            profile.base_refrigeration_kw
            + actuation_kw_h
            + profile.cip_heater_kw * cip_frac
        )

        tier, rate = tariff.rate_for_hour(h)
        daily_energy_kwh += hour_energy_kwh
        daily_energy_cost_usd += hour_energy_kwh * rate
        if tier == "ON_PEAK" and hour_peak_kw > peak_on_peak_kw:
            peak_on_peak_kw = hour_peak_kw

    daily_downtime_loss_usd = daily_lost_servings * profile.avg_contribution_margin_per_serving_usd
    annual_energy_cost_usd = q_usd(daily_energy_cost_usd * Decimal("365"))
    annual_demand_charge_usd = q_usd(
        peak_on_peak_kw * tariff.on_peak_demand_charge_usd_per_kw_month * Decimal("12")
    )
    annual_downtime_loss_usd = q_usd(daily_downtime_loss_usd * Decimal("365"))
    annual_total_cost_usd = q_usd(
        annual_energy_cost_usd + annual_demand_charge_usd + annual_downtime_loss_usd
    )
    start_tier, _ = tariff.rate_for_hour(cip_start_hour)

    return {
        "cip_start_hour": cip_start_hour,
        "start_tariff_tier": start_tier,
        "daily_energy_kwh": str(q_kw(daily_energy_kwh)),
        "peak_on_peak_kw": str(q_kw(peak_on_peak_kw)),
        "daily_lost_servings": str(q_kw(daily_lost_servings)),
        "annual_energy_cost_usd": str(annual_energy_cost_usd),
        "annual_demand_charge_usd": str(annual_demand_charge_usd),
        "annual_downtime_loss_usd": str(annual_downtime_loss_usd),
        "annual_total_cost_usd": str(annual_total_cost_usd),
    }


def optimize_cip_tou_schedule(
    arch_id: str = "GANTRY-3AXIS-V1",
    tariff_id: str = "STANDARD_3TIER_TOU",
    mean_daily_arrivals: Decimal = Decimal("65"),
) -> Dict[str, Any]:
    """Sweep all 24 daily CIP start hours to minimize annual electricity + demand + downtime USD."""
    arrivals_clean = _require_finite_decimal(mean_daily_arrivals, "mean_daily_arrivals", min_val=Decimal("0"))
    profiles = build_default_power_profiles()
    tariffs = build_default_tariffs()
    if arch_id not in profiles:
        raise ValueError(f"Unknown arch_id={_safe_err_val(arch_id)}")
    if tariff_id not in tariffs:
        raise ValueError(f"Unknown tariff_id={_safe_err_val(tariff_id)}")
    profile = profiles[arch_id]
    tariff = tariffs[tariff_id]

    grid = [
        evaluate_cip_start_hour(
            profile=profile,
            tariff=tariff,
            cip_start_hour=h,
            mean_daily_arrivals=arrivals_clean,
        )
        for h in range(24)
    ]
    best = min(grid, key=lambda r: (Decimal(r["annual_total_cost_usd"]), r["cip_start_hour"]))
    worst = max(grid, key=lambda r: (Decimal(r["annual_total_cost_usd"]), -r["cip_start_hour"]))
    on_peak_18 = grid[18]

    annual_savings_vs_onpeak18 = q_usd(
        Decimal(on_peak_18["annual_total_cost_usd"]) - Decimal(best["annual_total_cost_usd"])
    )
    energy_and_demand_savings_vs_onpeak18 = q_usd(
        (Decimal(on_peak_18["annual_energy_cost_usd"]) + Decimal(on_peak_18["annual_demand_charge_usd"]))
        - (Decimal(best["annual_energy_cost_usd"]) + Decimal(best["annual_demand_charge_usd"]))
    )

    core: Dict[str, Any] = {
        "schema": CIP_SCHEMA_VERSION,
        "arch_id": arch_id,
        "tariff_id": tariff_id,
        "mean_daily_arrivals": str(arrivals_clean),
        "currency": "USD",
        "best_schedule": best,
        "on_peak_18_baseline": on_peak_18,
        "worst_schedule": worst,
        "annual_total_savings_vs_onpeak18_usd": str(annual_savings_vs_onpeak18),
        "annual_energy_and_demand_savings_vs_onpeak18_usd": str(energy_and_demand_savings_vs_onpeak18),
        "hours_evaluated": len(grid),
    }
    digest = _canonical_sha256(core)
    core["tou_receipt_id"] = f"TOU-{digest[:16].upper()}"
    core["tou_receipt_sha256"] = digest
    return core

"""KONU-9 Robotic Dessert Kiosk Unified CLI & Fail-Closed HACCP SARIF 2.1.0 Auditor (v1.1.3).

Closes three fail-open gaps in basic cold-chain evaluation:
1) Non-monotonic sensor timestamps (out-of-order replay) -> KIOSK-HACCP-001
2) Conflicting duplicate timestamps -> KIOSK-HACCP-002
3) Missing telemetry for a stocked zone or telemetry blackout gap > max_gap_min
   -> KIOSK-HACCP-003 / KIOSK-HACCP-004

Also enforces cumulative health-timer limits (KIOSK-HACCP-005) and critical
instant temperature thresholds (KIOSK-HACCP-006), outputting exact Decimal USD
inventory write-offs, canonical SHA-256 receipts, and OASIS SARIF 2.1.0 reports.

v1.1.3 security hardening (KK-SEC-01..06 + KK-RT-13..18):
- Rejects duplicate JSON keys at all nesting levels via object_pairs_hook (KK-RT-13).
- Rejects POSIX symlinks via is_symlink() + O_NOFOLLOW (KK-RT-14).
- Rejects NUL bytes in JSON input and enforces strict str types for zone, cycle_id,
  and cycle_type (KK-RT-15).
- Sanitizes all user-controlled values in ValueError messages against raw chr(36) (KK-RT-16).
- Rejects non-sequence readings and non-mapping inventory with ValueError (KK-RT-18).
- Bounded regular-file JSON loader with POSIX O_NONBLOCK + S_ISREG FIFO/device guard,
  2 MiB size cap, RFC 8259 strict parse_constant rejection, and UTF-16 lone surrogate check.
- Sanitizes SARIF artifactLocation.uri against path traversal, schemes, control chars, and chr(36).

Pure Python stdlib, exact Decimal USD arithmetic, zero chr(36).
"""

from __future__ import annotations

import argparse
from decimal import Decimal
import errno
import hashlib
import json
import os
import pathlib
import stat
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from kiosk_haccp_and_restock_optimizer import (  # type: ignore
    CHILLED_CRITICAL_INSTANT_C,
    CHILLED_MAX_EXCURSION_MIN,
    CHILLED_MAX_SAFE_C,
    FROZEN_CRITICAL_INSTANT_C,
    FROZEN_MAX_EXCURSION_MIN,
    FROZEN_MAX_SAFE_C,
    MAX_PHYSICAL_TEMP_C,
    MAX_TELEMETRY_READINGS,
    MIN_PHYSICAL_TEMP_C,
    TempReading,
    optimize_restock_buffer,
)
from kiosk_queue_spoilage_sim import (  # type: ignore
    MenuSKU,
    ScenarioConfig,
    _require_finite_decimal,
    _require_strict_int,
    _safe_err_val,
    build_default_architectures,
    build_default_menu,
    q_usd,
    simulate_single_year,
)

from kiosk_cip_energy_tariff_scheduler import (  # type: ignore
    MAX_CIP_RECORDS,
    CipCycleRecord,
    audit_cip_compliance,
    build_cip_sarif_report,
    optimize_cip_tou_schedule,
    sanitize_sarif_uri,
)

CLI_VERSION = "1.1.1"
STRICT_HACCP_SCHEMA = "KIOSK-HACCP-STRICT-V1"
DEFAULT_MAX_TELEMETRY_GAP_MIN = 15
MAX_JSON_INPUT_BYTES = 2 * 1024 * 1024

HACCP_RULES: Sequence[Dict[str, Any]] = (
    {
        "id": "KIOSK-HACCP-001",
        "name": "NonMonotonicTelemetryTimestamp",
        "shortDescription": {"text": "Sensor timestamps decreased in arrival order (fail-closed lockout)."},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "KIOSK-HACCP-002",
        "name": "ConflictingDuplicateTimestamp",
        "shortDescription": {"text": "Conflicting temperature readings reported at the same timestamp."},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "KIOSK-HACCP-003",
        "name": "MissingZoneTelemetry",
        "shortDescription": {"text": "Active inventory present in a cold-chain zone with zero sensor readings."},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "KIOSK-HACCP-004",
        "name": "TelemetryBlackoutGap",
        "shortDescription": {"text": "Continuous monitoring gap exceeded maximum allowed interval."},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "KIOSK-HACCP-005",
        "name": "HealthTimerExcursionExceeded",
        "shortDescription": {"text": "Cumulative above-safe temperature duration exceeded HACCP health timer."},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "KIOSK-HACCP-006",
        "name": "CriticalInstantTempBreach",
        "shortDescription": {"text": "Instantaneous temperature reached or exceeded critical lockout threshold."},
        "defaultConfiguration": {"level": "error"},
    },
)


def _require_no_chr36(text: str, context: str) -> None:
    if chr(36) in text:
        raise ValueError(f"KURAL-3 violation: ASCII 36 found in {_safe_err_val(context)}")


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"RFC 8259 non-standard JSON constant rejected: {_safe_err_val(token)}")


def _reject_duplicate_json_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    obj: Dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key rejected: {_safe_err_val(key)}")
        obj[key] = val
    return obj


def _read_bounded_json_file(path: pathlib.Path, max_bytes: int = MAX_JSON_INPUT_BYTES) -> Dict[str, Any]:
    """Read a bounded regular JSON file with symlink/FIFO guards and strict RFC 8259 parsing."""
    if path.is_symlink():
        raise ValueError(f"Symlink input path rejected: {_safe_err_val(path)}")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)):
            raise ValueError(f"Symlink input path rejected: {_safe_err_val(path)}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Input path is not a regular file (FIFO/device/dir rejected): {_safe_err_val(path)}")
        if st.st_size > max_bytes:
            raise ValueError(f"Input JSON exceeds {max_bytes} byte limit ({st.st_size} bytes)")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw = handle.read(max_bytes + 1)
    finally:
        if fd >= 0:
            os.close(fd)

    if len(raw) > max_bytes:
        raise ValueError(f"Input JSON stream exceeded {max_bytes} byte limit")
    if b"\x00" in raw:
        raise ValueError("NUL byte rejected in JSON input")
    text = raw.decode("utf-8")
    for ch in text:
        if 0xD800 <= ord(ch) <= 0xDFFF:
            raise ValueError("Lone UTF-16 surrogate rejected in JSON input")
    data = json.loads(
        text,
        parse_constant=_reject_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
    )
    if not isinstance(data, dict):
        raise ValueError("Top-level JSON input must be an object")
    return data


def audit_haccp_telemetry(
    readings: Sequence[TempReading],
    current_inventory_by_sku: Mapping[str, int],
    menu: Sequence[MenuSKU] | None = None,
    max_gap_min: int = DEFAULT_MAX_TELEMETRY_GAP_MIN,
) -> Dict[str, Any]:
    """Strict fail-closed HACCP cold-chain telemetry audit preserving arrival order."""
    if not isinstance(readings, Sequence) or isinstance(readings, (str, bytes)):
        raise ValueError("readings must be a non-string Sequence")
    if not isinstance(current_inventory_by_sku, Mapping):
        raise ValueError("current_inventory_by_sku must be a Mapping")
    gap_limit = _require_strict_int(max_gap_min, "max_gap_min", min_val=1)
    if len(readings) > MAX_TELEMETRY_READINGS:
        raise ValueError(f"readings length {len(readings)} exceeds limit {MAX_TELEMETRY_READINGS}")
    active_menu = tuple(menu) if menu is not None else build_default_menu()
    valid_sku_ids = {sku.sku_id for sku in active_menu}

    clean_inventory: Dict[str, int] = {}
    for sku_key, raw_qty in current_inventory_by_sku.items():
        if sku_key not in valid_sku_ids:
            raise ValueError(f"unknown SKU in inventory: {_safe_err_val(sku_key)}")
        clean_inventory[sku_key] = _require_strict_int(raw_qty, f"inventory[{sku_key}]", min_val=0)

    zone_inv_units: Dict[str, int] = {"chilled": 0, "frozen": 0}
    for sku in active_menu:
        qty = clean_inventory.get(sku.sku_id, 0)
        sku_zone = "chilled" if sku.is_chilled else "frozen"
        zone_inv_units[sku_zone] += qty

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
    findings: List[Dict[str, Any]] = []

    for zone_name, max_safe, instant_crit, max_min in (
        ("chilled", CHILLED_MAX_SAFE_C, CHILLED_CRITICAL_INSTANT_C, CHILLED_MAX_EXCURSION_MIN),
        ("frozen", FROZEN_MAX_SAFE_C, FROZEN_CRITICAL_INSTANT_C, FROZEN_MAX_EXCURSION_MIN),
    ):
        z_reads = by_zone[zone_name]
        excursion_minutes = 0
        max_observed: Optional[Decimal] = None
        max_gap_observed = 0
        lockout_triggered = False
        lockout_reasons: List[str] = []
        lockout_ts_min: Optional[int] = None

        def _record_finding(rule_id: str, message: str, ts_val: Optional[int]) -> None:
            nonlocal lockout_triggered, lockout_ts_min
            lockout_triggered = True
            lockout_reasons.append(f"{rule_id}:{message}")
            if lockout_ts_min is None and ts_val is not None:
                lockout_ts_min = ts_val
            findings.append(
                {
                    "rule_id": rule_id,
                    "zone": zone_name,
                    "ts_min": ts_val,
                    "message": message,
                }
            )

        if zone_inv_units[zone_name] > 0 and len(z_reads) == 0:
            _record_finding(
                "KIOSK-HACCP-003",
                f"zone={zone_name} holds {zone_inv_units[zone_name]} units with zero telemetry readings",
                None,
            )

        prev_ts: Optional[int] = None
        prev_temp: Optional[Decimal] = None
        prev_above = False

        for r in z_reads:
            if max_observed is None or r.temp_c > max_observed:
                max_observed = r.temp_c

            if prev_ts is not None:
                if r.ts_min < prev_ts:
                    _record_finding(
                        "KIOSK-HACCP-001",
                        f"zone={zone_name} timestamp regressed from {prev_ts} to {r.ts_min}",
                        r.ts_min,
                    )
                elif r.ts_min == prev_ts and prev_temp is not None and r.temp_c != prev_temp:
                    _record_finding(
                        "KIOSK-HACCP-002",
                        f"zone={zone_name} conflicting readings at ts_min={r.ts_min}: {prev_temp}C vs {r.temp_c}C",
                        r.ts_min,
                    )
                else:
                    gap = r.ts_min - prev_ts
                    if gap > max_gap_observed:
                        max_gap_observed = gap
                    if gap > gap_limit:
                        _record_finding(
                            "KIOSK-HACCP-004",
                            f"zone={zone_name} telemetry blackout gap {gap}min > {gap_limit}min",
                            r.ts_min,
                        )
                    if prev_above:
                        excursion_minutes += gap

            if r.temp_c >= instant_crit:
                _record_finding(
                    "KIOSK-HACCP-006",
                    f"zone={zone_name} instant temp {r.temp_c}C >= {instant_crit}C",
                    r.ts_min,
                )
            elif excursion_minutes > max_min:
                _record_finding(
                    "KIOSK-HACCP-005",
                    f"zone={zone_name} cumulative excursion {excursion_minutes}min > {max_min}min",
                    r.ts_min,
                )

            if prev_ts is None or r.ts_min > prev_ts:
                prev_ts = r.ts_min
                prev_temp = r.temp_c
                prev_above = r.temp_c > max_safe
            elif r.ts_min == prev_ts:
                if prev_temp is None or r.temp_c > prev_temp:
                    prev_temp = r.temp_c
                prev_above = prev_above or (r.temp_c > max_safe)

        if lockout_triggered:
            locked_zones.append(zone_name)
        zone_reports[zone_name] = {
            "reading_count": len(z_reads),
            "active_inventory_units": zone_inv_units[zone_name],
            "max_safe_c": str(max_safe),
            "max_observed_c": str(max_observed) if max_observed is not None else None,
            "max_gap_observed_min": max_gap_observed,
            "max_allowed_gap_min": gap_limit,
            "cumulative_excursion_min": excursion_minutes,
            "max_allowed_excursion_min": max_min,
            "lockout_triggered": lockout_triggered,
            "lockout_reasons": lockout_reasons,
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
        "schema": STRICT_HACCP_SCHEMA,
        "cli_version": CLI_VERSION,
        "currency": "USD",
        "dispensing_locked": len(locked_zones) > 0,
        "locked_zones": locked_zones,
        "finding_count": len(findings),
        "findings": findings,
        "zones": zone_reports,
        "spoilage_writeoff_units": writeoff_units,
        "spoilage_writeoff_usd": str(writeoff_usd),
        "dumped_skus": dumped_skus,
    }
    raw = json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
    _require_no_chr36(raw.decode("utf-8"), "audit_haccp_telemetry")
    sha = hashlib.sha256(raw).hexdigest()
    report["strict_receipt_id"] = f"KHACCP-STRICT-{sha[:12].upper()}"
    report["strict_sha256"] = sha
    return report


def build_sarif_report(
    audit_report: Mapping[str, Any],
    artifact_uri: str = "telemetry.json",
) -> Dict[str, Any]:
    """Convert a strict HACCP audit report into OASIS SARIF 2.1.0 (zero chr(36))."""
    safe_uri = sanitize_sarif_uri(artifact_uri, default="telemetry.json")
    results: List[Dict[str, Any]] = []
    for idx, finding in enumerate(audit_report.get("findings", []), start=1):
        results.append(
            {
                "ruleId": finding["rule_id"],
                "level": "error",
                "message": {"text": finding["message"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": safe_uri},
                            "region": {"startLine": idx},
                        }
                    }
                ],
                "properties": {
                    "zone": finding["zone"],
                    "ts_min": finding["ts_min"],
                },
            }
        )

    sarif: Dict[str, Any] = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "kiosk-haccp-sim",
                        "version": CLI_VERSION,
                        "rules": list(HACCP_RULES),
                    }
                },
                "results": results,
                "properties": {
                    "strict_receipt_id": audit_report.get("strict_receipt_id"),
                    "strict_sha256": audit_report.get("strict_sha256"),
                    "dispensing_locked": audit_report.get("dispensing_locked"),
                    "spoilage_writeoff_usd": audit_report.get("spoilage_writeoff_usd"),
                    "currency": "USD",
                },
            }
        ],
    }
    serialized = json.dumps(sarif, sort_keys=True, ensure_ascii=True, allow_nan=False)
    _require_no_chr36(serialized, "build_sarif_report")
    return sarif


def _load_telemetry_file(path: pathlib.Path) -> tuple[List[TempReading], Dict[str, int]]:
    data = _read_bounded_json_file(path)
    raw_readings = data.get("readings", [])
    if not isinstance(raw_readings, list):
        raise ValueError("telemetry JSON 'readings' must be a list")
    if len(raw_readings) > MAX_TELEMETRY_READINGS:
        raise ValueError(f"telemetry JSON readings count exceeds {MAX_TELEMETRY_READINGS}")
    readings: List[TempReading] = []
    for idx, item in enumerate(raw_readings):
        if not isinstance(item, dict):
            raise ValueError(f"readings[{idx}] must be an object")
        if "ts_min" not in item or "zone" not in item or "temp_c" not in item:
            raise ValueError(f"readings[{idx}] missing required keys (ts_min, zone, temp_c)")
        if not isinstance(item["zone"], str):
            raise ValueError(f"readings[{idx}].zone must be a string")
        ts_val = _require_strict_int(item["ts_min"], f"readings[{idx}].ts_min", min_val=0)
        raw_temp = item["temp_c"]
        temp_val = _require_finite_decimal(
            str(raw_temp) if isinstance(raw_temp, float) else raw_temp,
            f"readings[{idx}].temp_c",
            min_val=MIN_PHYSICAL_TEMP_C,
            max_val=MAX_PHYSICAL_TEMP_C,
        )
        readings.append(
            TempReading(
                ts_min=ts_val,
                zone=item["zone"],
                temp_c=temp_val,
            )
        )
    raw_inv = data.get("inventory", {})
    if not isinstance(raw_inv, dict):
        raise ValueError("telemetry JSON 'inventory' must be an object")
    inventory = {
        str(k): _require_strict_int(v, f"inventory[{k}]", min_val=0)
        for k, v in raw_inv.items()
    }
    return readings, inventory


def _cmd_simulate(args: argparse.Namespace) -> int:
    archs = build_default_architectures()
    if args.arch not in archs:
        raise ValueError(f"unknown arch: {_safe_err_val(args.arch)}")
    sc = ScenarioConfig(
        scenario_id=f"CLI_{args.arch}",
        mean_daily_arrivals=float(args.arrivals),
        seed=int(args.seed),
    )
    res = simulate_single_year(archs[args.arch], build_default_menu(), sc, seed=int(args.seed))
    out = json.dumps(res, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)
    _require_no_chr36(out, "cli_output")
    print(out)
    return 0


def _cmd_haccp(args: argparse.Namespace) -> int:
    in_path = pathlib.Path(args.input)
    readings, inventory = _load_telemetry_file(in_path)
    audit = audit_haccp_telemetry(readings, inventory, max_gap_min=int(args.max_gap_min))
    payload: Any = build_sarif_report(audit, artifact_uri=in_path.name) if args.sarif else audit
    out = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)
    _require_no_chr36(out, "cli_output")
    print(out)
    return 2 if audit["dispensing_locked"] else 0


def _cmd_optimize(args: argparse.Namespace) -> int:
    buffers = tuple(float(x.strip()) for x in str(args.buffers).split(",") if x.strip())
    res = optimize_restock_buffer(
        arch_id=args.arch,
        mean_daily_arrivals=float(args.arrivals),
        candidate_buffers=buffers,
        seed=int(args.seed),
    )
    out = json.dumps(res, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)
    _require_no_chr36(out, "cli_output")
    print(out)
    return 0


def _cmd_cip_tariff(args: argparse.Namespace) -> int:
    if args.audit_input:
        in_path = pathlib.Path(args.audit_input)
        raw_data = _read_bounded_json_file(in_path)
        raw_records = raw_data.get("records", [])
        if not isinstance(raw_records, list):
            raise ValueError("CIP audit JSON 'records' must be a list")
        if len(raw_records) > MAX_CIP_RECORDS:
            raise ValueError(f"CIP audit JSON records count exceeds {MAX_CIP_RECORDS}")
        if "current_time_min" not in raw_data:
            raise ValueError("CIP audit JSON missing required key 'current_time_min'")
        current_t = _require_strict_int(raw_data["current_time_min"], "current_time_min")
        ht_cert = raw_data.get("heat_treatment_certified", True)
        if not isinstance(ht_cert, bool):
            raise ValueError("heat_treatment_certified must be a bool")
        recs: List[CipCycleRecord] = []
        for idx, r in enumerate(raw_records):
            if not isinstance(r, dict):
                raise ValueError(f"records[{idx}] must be an object")
            for req_k in (
                "cycle_id",
                "timestamp_min",
                "cycle_type",
                "peak_temp_c",
                "hold_minutes",
                "cooldown_end_temp_c",
                "cooldown_minutes",
            ):
                if req_k not in r:
                    raise ValueError(f"records[{idx}] missing required key {req_k!r}")
            if not isinstance(r["cycle_id"], str):
                raise ValueError(f"records[{idx}].cycle_id must be a string")
            if not isinstance(r["cycle_type"], str):
                raise ValueError(f"records[{idx}].cycle_type must be a string")
            raw_pt = r["peak_temp_c"]
            raw_ct = r["cooldown_end_temp_c"]
            recs.append(
                CipCycleRecord(
                    cycle_id=r["cycle_id"],
                    timestamp_min=_require_strict_int(r["timestamp_min"], f"records[{idx}].timestamp_min"),
                    cycle_type=r["cycle_type"],
                    peak_temp_c=_require_finite_decimal(
                        str(raw_pt) if isinstance(raw_pt, float) else raw_pt,
                        f"records[{idx}].peak_temp_c",
                    ),
                    hold_minutes=_require_strict_int(r["hold_minutes"], f"records[{idx}].hold_minutes", min_val=0),
                    cooldown_end_temp_c=_require_finite_decimal(
                        str(raw_ct) if isinstance(raw_ct, float) else raw_ct,
                        f"records[{idx}].cooldown_end_temp_c",
                    ),
                    cooldown_minutes=_require_strict_int(r["cooldown_minutes"], f"records[{idx}].cooldown_minutes", min_val=0),
                )
            )
        audit = audit_cip_compliance(
            recs,
            current_time_min=current_t,
            heat_treatment_certified=ht_cert,
        )
        payload = build_cip_sarif_report(audit, artifact_uri=in_path.name) if args.sarif else audit
        out = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)
        _require_no_chr36(out, "cli_output")
        print(out)
        return 2 if audit["dispensing_locked"] else 0

    arrivals_dec = _require_finite_decimal(str(args.arrivals), "arrivals", min_val=Decimal("0"))
    opt = optimize_cip_tou_schedule(
        arch_id=args.arch,
        tariff_id=args.tariff,
        mean_daily_arrivals=arrivals_dec,
    )
    out = json.dumps(opt, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)
    _require_no_chr36(out, "cli_output")
    print(out)
    return 0


def _cmd_self_test(_args: argparse.Namespace) -> int:
    safe_readings = [
        TempReading(0, "chilled", Decimal("3.0")),
        TempReading(10, "chilled", Decimal("3.4")),
        TempReading(0, "frozen", Decimal("-15.0")),
        TempReading(10, "frozen", Decimal("-14.8")),
    ]
    inv = {"TT-WAFFLE-VANILLA-01": 10, "TT-SORBET-BERRY-03": 5}
    audit = audit_haccp_telemetry(safe_readings, inv)
    if audit["dispensing_locked"]:
        raise RuntimeError("self-test failed: safe telemetry triggered dispensing_locked")
    sarif = build_sarif_report(audit)
    if sarif["version"] != "2.1.0" or len(sarif["runs"][0]["results"]) != 0:
        raise RuntimeError("self-test failed: unexpected SARIF output")
    opt = optimize_restock_buffer(arch_id="GANTRY-3AXIS-V1", mean_daily_arrivals=65.0)
    summary = {
        "status": "PASS",
        "cli_version": CLI_VERSION,
        "currency": "USD",
        "strict_receipt_id": audit["strict_receipt_id"],
        "optimizer_receipt_id": opt["optimizer_receipt_id"],
        "best_buffer": opt["best_policy"]["restock_buffer_factor"],
        "best_annual_net_profit_usd": opt["best_policy"]["annual_net_profit_usd"],
    }
    out = json.dumps(summary, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)
    _require_no_chr36(out, "cli_output")
    print(out)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kiosk-cli",
        description="KONU-9 Robotic Dessert Kiosk Simulator & Fail-Closed HACCP SARIF CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_sim = sub.add_parser("simulate", help="Run 365-day M/G/1 + FIFO spoilage simulation")
    p_sim.add_argument("--arch", default="GANTRY-3AXIS-V1", choices=["GANTRY-3AXIS-V1", "COBOT-6DOF-V1"])
    p_sim.add_argument("--arrivals", type=float, default=65.0)
    p_sim.add_argument("--seed", type=int, default=20261204)
    p_sim.set_defaults(func=_cmd_simulate)

    p_haccp = sub.add_parser("haccp", help="Run strict fail-closed HACCP cold-chain telemetry audit")
    p_haccp.add_argument("--input", required=True, help="Path to telemetry JSON file")
    p_haccp.add_argument("--max-gap-min", type=int, default=DEFAULT_MAX_TELEMETRY_GAP_MIN)
    p_haccp.add_argument("--sarif", action="store_true", help="Emit OASIS SARIF 2.1.0 output")
    p_haccp.set_defaults(func=_cmd_haccp)

    p_opt = sub.add_parser("optimize", help="Sweep restock_buffer_factor grid for max USD profit")
    p_opt.add_argument("--arch", default="GANTRY-3AXIS-V1", choices=["GANTRY-3AXIS-V1", "COBOT-6DOF-V1"])
    p_opt.add_argument("--arrivals", type=float, default=65.0)
    p_opt.add_argument("--buffers", default="0.95,1.05,1.15,1.25,1.35")
    p_opt.add_argument("--seed", type=int, default=20261204)
    p_opt.set_defaults(func=_cmd_optimize)

    p_cip = sub.add_parser("cip-tariff", help="Audit CIP sanitation compliance or optimize 3-tier TOU CIP schedule")
    p_cip.add_argument("--arch", default="GANTRY-3AXIS-V1", choices=["GANTRY-3AXIS-V1", "COBOT-6DOF-V1"])
    p_cip.add_argument("--tariff", default="STANDARD_3TIER_TOU", choices=["STANDARD_3TIER_TOU", "HIGH_PEAK_MALL_TOU"])
    p_cip.add_argument("--arrivals", default="65")
    p_cip.add_argument("--audit-input", default=None, help="Optional CIP log JSON for fail-closed audit")
    p_cip.add_argument("--sarif", action="store_true", help="Emit OASIS SARIF 2.1.0 output for CIP audit")
    p_cip.set_defaults(func=_cmd_cip_tariff)

    p_st = sub.add_parser("self-test", help="Run deterministic self-test")
    p_st.set_defaults(func=_cmd_self_test)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())

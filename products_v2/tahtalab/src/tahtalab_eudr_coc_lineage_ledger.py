#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""TahtaLab EUDR v1.3.2 — Chain-of-Custody (CoC) Mass-Balance & Split/Merge Lot Lineage Ledger.

Pure Python stdlib (zero external dependencies), USD-only (0 chr(36)), fail-closed under python3 -O
(0 ast.Assert). Enforces EU Regulation 2023/1115 (EUDR) Articles 3, 9, and 10 supply-chain invariants:

- TL-COC-001 (DAG Acyclicity): Kahn's topological sort + 3-color trace DFS reject circular timber laundering.
- TL-COC-002 (No Double-Spending / Overspend): Sum of outgoing consumed masses <= parent lot mass.
- TL-COC-003 (Exact-Decimal Mass Conservation): output_mass_kg + waste_mass_kg == sum(input_mass_kg).
- TL-COC-004 (Zero-Mixing Segregation): Any NON_COMPLIANT/UNKNOWN or cutoff_verified=False ancestor
  transitively taints all downstream lots (EUDR forbids FSC-style mass-balance mixing).
- TL-COC-005 (Temporal Monotonicity): Every child event_date >= every parent event_date.
- TL-COC-006 (Process Yield Ceiling & Node Coupling): Exact Fraction cross-multiplication enforces
  physical process yield ceilings; passthrough processes cannot launder HS commodity codes.
- TL-COC-007 (Strict Input Hygiene): Rejects bool/NaN/Infinity/negative/extreme-exponent masses,
  duplicate JSON keys, symlinks, invalid ISO-3166-1 alpha-2 country codes, non-timber HS codes,
  missing HARVEST species_scientific (EUDR Art. 9(1)(a)), single-parent MERGE, chr(36), and control chars.

MASA-4 Remediation History:
- v1.3.1 (NK-K9-TAHTALAB-EUDR-COC-V130-5CE-20261206): Closed CE-1..CE-5.
- v1.3.2 (NK-K9-TAHTALAB-EUDR-COC-V131-5NEWCE-20261206): Closed CE-6..CE-10.
"""

from __future__ import annotations

import argparse
from collections import defaultdict, deque
from datetime import date
from decimal import Decimal, InvalidOperation, Overflow, ROUND_HALF_UP, localcontext
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, Sequence


SCHEMA_VERSION = "tahtalab.eudr.coc.v1"
TOOL_NAME = "tahtalab-eudr-coc-cli"
TOOL_VERSION = "1.3.3"
FORBIDDEN_BYTE = bytes([36])

MAX_ABS_DECIMAL_ADJUSTED = 36
MAX_ABS_DECIMAL_EXPONENT = 36

VALID_NODE_TYPES = frozenset({"HARVEST", "TRANSFORM", "MERGE", "SPLIT", "EXPORT"})
VALID_COMPLIANCE_STATUSES = frozenset({"COMPLIANT", "NON_COMPLIANT", "UNKNOWN"})
PASSTHROUGH_PROCESS_TYPES = frozenset({"merge_lot", "split_lot", "export_passthrough"})

# Physical upper-bound conversion yields (output_mass_kg / total_input_mass_kg) per timber process
PROCESS_YIELD_CEILINGS: dict[str, Decimal] = {
    "harvest": Decimal("1.0000"),
    "sawlog_to_sawnwood": Decimal("0.6500"),
    "sawnwood_to_kiln_dried": Decimal("0.9200"),
    "sawnwood_to_plywood": Decimal("0.8500"),
    "plywood_to_furniture": Decimal("0.8800"),
    "veneer_peeling": Decimal("0.7000"),
    "chip_to_particleboard": Decimal("0.9500"),
    "split_lot": Decimal("1.0000"),
    "merge_lot": Decimal("1.0000"),
    "export_passthrough": Decimal("1.0000"),
}

# CE-3: Strict node_type <-> process_type coupling prevents yield-ceiling spoofing
ALLOWED_PROCESS_TYPES_BY_NODE_TYPE: dict[str, frozenset[str]] = {
    "HARVEST": frozenset({"harvest"}),
    "TRANSFORM": frozenset({
        "sawlog_to_sawnwood",
        "sawnwood_to_kiln_dried",
        "sawnwood_to_plywood",
        "plywood_to_furniture",
        "veneer_peeling",
        "chip_to_particleboard",
    }),
    "MERGE": frozenset({
        "merge_lot",
        "sawnwood_to_plywood",
        "plywood_to_furniture",
        "chip_to_particleboard",
    }),
    "SPLIT": frozenset({"split_lot"}),
    "EXPORT": frozenset({"export_passthrough"}),
}

# EUDR Annex I wood/timber HS prefixes (Chapter 44, 47, 48, 49, 9401, 9403)
TIMBER_HS_PREFIXES = ("44", "47", "48", "49", "9401", "9403")
ISO2_RE = re.compile(r"[A-Z]{2}")
HS_RE = re.compile(r"[0-9]{4,10}")
ISO_DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")

SARIF_RULES: dict[str, dict[str, str]] = {
    "TL-COC-001": {
        "name": "CycleDetectedInLineage",
        "shortDescription": "Circular lot reference detected in EUDR Chain-of-Custody DAG.",
        "level": "error",
    },
    "TL-COC-002": {
        "name": "LotOverspendDoubleSpend",
        "shortDescription": "Total consumed mass across child lots exceeds parent lot mass.",
        "level": "error",
    },
    "TL-COC-003": {
        "name": "MassConservationViolation",
        "shortDescription": "Lot output_mass_kg + waste_mass_kg does not equal total consumed input mass.",
        "level": "error",
    },
    "TL-COC-004": {
        "name": "ZeroMixingTaintViolation",
        "shortDescription": "Lot is tainted by a NON_COMPLIANT, UNKNOWN, or unverified-cutoff ancestor (EUDR Art. 3).",
        "level": "error",
    },
    "TL-COC-005": {
        "name": "TemporalMonotonicityViolation",
        "shortDescription": "Child lot event_date precedes one or more parent lot event_dates.",
        "level": "error",
    },
    "TL-COC-006": {
        "name": "ProcessYieldCeilingExceeded",
        "shortDescription": "Conversion yield ratio exceeds ceiling, process_type is invalid for node_type, or passthrough alters HS code.",
        "level": "error",
    },
    "TL-COC-007": {
        "name": "StrictSchemaOrInputHygieneViolation",
        "shortDescription": "Invalid schema, numeric type/exponent, country/HS/species field, chr(36)/control chars, or missing reference.",
        "level": "error",
    },
}


def _has_ctrl_or_chr36(val: str) -> bool:
    for ch in val:
        code = ord(ch)
        if code < 32 or code == 127 or code == 36 or code in (0x2028, 0x2029):
            return True
    return False


def _sanitize_text(val: Any) -> str:
    if not isinstance(val, str):
        val = str(val)
    out: list[str] = []
    for ch in val:
        code = ord(ch)
        if code == 36:
            out.append("<ASCII36>")
        elif code < 32 or code == 127 or code in (0x2028, 0x2029):
            out.append("_")
        else:
            out.append(ch)
    return "".join(out)


def _count_chr36_in_obj(obj: Any) -> int:
    if isinstance(obj, str):
        return obj.count(chr(36))
    if isinstance(obj, dict):
        total = 0
        for k, v in obj.items():
            total += _count_chr36_in_obj(k) + _count_chr36_in_obj(v)
        return total
    if isinstance(obj, (list, tuple)):
        return sum(_count_chr36_in_obj(x) for x in obj)
    return 0


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"Duplicate JSON key detected: {key!r}")
        out[key] = value
    return out


def strict_json_loads(raw_text: str) -> Any:
    """Parse JSON rejecting duplicate object keys and NaN/Infinity constants."""
    def _bad_const(val: str) -> Any:
        raise ValueError(f"Non-standard JSON numeric constant forbidden: {val!r}")

    return json.loads(
        raw_text,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_bad_const,
    )


def _parse_exact_decimal(value: Any, field_name: str, allow_zero: bool = False) -> Decimal:
    if isinstance(value, bool) or value is None:
        raise ValueError(f"{field_name}: boolean or null not allowed")
    if isinstance(value, float):
        raise ValueError(f"{field_name}: binary float forbidden; pass exact decimal string or integer")
    if not isinstance(value, (str, int, Decimal)):
        raise ValueError(f"{field_name}: unsupported numeric type {type(value).__name__}")
    raw_str = str(value)
    if len(raw_str) > 128:
        raise ValueError(f"{field_name}: decimal literal exceeds maximum length 128")
    try:
        dec = Decimal(raw_str)
    except (InvalidOperation, Overflow, ValueError) as exc:
        raise ValueError(f"{field_name}: invalid decimal {value!r}") from exc
    if not dec.is_finite():
        raise ValueError(f"{field_name}: non-finite decimal forbidden")
    # CE-7: Bound decimal exponents to prevent InvalidOperation / Overflow DoS
    exp = dec.as_tuple().exponent
    if not isinstance(exp, int):
        raise ValueError(f"{field_name}: non-finite decimal exponent forbidden")
    if abs(exp) > MAX_ABS_DECIMAL_EXPONENT or abs(dec.adjusted()) > MAX_ABS_DECIMAL_ADJUSTED:
        raise ValueError(
            f"{field_name}: decimal exponent/magnitude out of safe bounds (max_abs={MAX_ABS_DECIMAL_ADJUSTED})"
        )
    if allow_zero:
        if dec < Decimal("0"):
            raise ValueError(f"{field_name}: negative value {dec} forbidden")
    else:
        if dec <= Decimal("0"):
            raise ValueError(f"{field_name}: must be strictly positive, got {dec}")
    return dec


def _parse_iso_date(value: Any, field_name: str) -> date:
    if not isinstance(value, str) or ISO_DATE_RE.fullmatch(value) is None:
        raise ValueError(f"{field_name}: expected YYYY-MM-DD, got {value!r}")
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"{field_name}: invalid calendar date {value!r}") from exc


def _finding(rule_id: str, lot_id: str, message: str) -> dict[str, str]:
    return {
        "rule_id": rule_id,
        "level": SARIF_RULES[rule_id]["level"],
        "lot_id": _sanitize_text(lot_id),
        "message": _sanitize_text(message),
    }


def _merkle_root(digests: Sequence[str]) -> str:
    """RFC 6962 domain-separated Merkle Tree Hash (immune to odd-leaf duplication malleability)."""
    if not digests:
        return _sha256_bytes(b"EMPTY_TAHTALAB_COC_LEDGER")
    leaves = [bytes.fromhex(d) for d in digests]

    def _mth(start: int, end: int) -> bytes:
        n = end - start
        if n == 1:
            return hashlib.sha256(b"\x00" + leaves[start]).digest()
        k = 1 << ((n - 1).bit_length() - 1)
        left = _mth(start, start + k)
        right = _mth(start + k, end)
        return hashlib.sha256(b"\x01" + left + right).digest()

    return _mth(0, len(leaves)).hex()


def audit_coc_ledger(ledger: dict[str, Any]) -> dict[str, Any]:
    """Audit an EUDR Chain-of-Custody split/merge lot ledger with fail-closed invariants."""
    findings: list[dict[str, str]] = []
    input_chr36_count = _count_chr36_in_obj(ledger)
    if input_chr36_count > 0:
        findings.append(
            _finding(
                "TL-COC-007",
                "<root>",
                f"KURAL-3 violation: forbidden ASCII-36 byte detected in ledger input (count={input_chr36_count}).",
            )
        )

    if not isinstance(ledger, dict):
        findings.append(_finding("TL-COC-007", "<root>", "Ledger root must be a JSON object."))
        return _finalize_report(findings, {}, [], {}, Decimal("0.0000"), input_chr36_count)

    if ledger.get("schema") != SCHEMA_VERSION:
        findings.append(
            _finding("TL-COC-007", "<root>", f"Expected schema={SCHEMA_VERSION}, got {ledger.get('schema')!r}")
        )
    if ledger.get("currency") != "USD":
        findings.append(
            _finding("TL-COC-007", "<root>", f"USD-only policy violated: currency={ledger.get('currency')!r}")
        )

    raw_lots = ledger.get("lots")
    if not isinstance(raw_lots, list) or len(raw_lots) == 0:
        findings.append(_finding("TL-COC-007", "<root>", "Ledger 'lots' must be a non-empty list."))
        return _finalize_report(findings, {}, [], {}, Decimal("0.0000"), input_chr36_count)

    parsed_lots: dict[str, dict[str, Any]] = {}
    for idx, raw in enumerate(raw_lots):
        if not isinstance(raw, dict):
            findings.append(_finding("TL-COC-007", f"<idx:{idx}>", "Lot entry must be an object."))
            continue
        lot_id = raw.get("lot_id")
        if not isinstance(lot_id, str) or not lot_id.strip():
            findings.append(_finding("TL-COC-007", f"<idx:{idx}>", "Missing or empty lot_id."))
            continue
        if _has_ctrl_or_chr36(lot_id):
            findings.append(
                _finding("TL-COC-007", lot_id, f"Forbidden control char or ASCII-36 in lot_id: {lot_id!r}")
            )
        if lot_id in parsed_lots:
            findings.append(_finding("TL-COC-007", lot_id, f"Duplicate lot_id: {lot_id}"))
            continue

        node_type = raw.get("node_type")
        if node_type not in VALID_NODE_TYPES:
            findings.append(_finding("TL-COC-007", lot_id, f"Invalid node_type: {node_type!r}"))
            continue

        compliance_status = raw.get("compliance_status")
        if compliance_status not in VALID_COMPLIANCE_STATUSES:
            findings.append(_finding("TL-COC-007", lot_id, f"Invalid compliance_status: {compliance_status!r}"))
            continue

        cutoff_verified = raw.get("cutoff_verified")
        if not isinstance(cutoff_verified, bool):
            findings.append(_finding("TL-COC-007", lot_id, "cutoff_verified must be a boolean."))
            continue

        country_iso2 = raw.get("country_iso2")
        if not isinstance(country_iso2, str) or ISO2_RE.fullmatch(country_iso2) is None:
            findings.append(_finding("TL-COC-007", lot_id, f"Invalid ISO-3166-1 alpha-2 country: {country_iso2!r}"))
            continue

        hs_code = raw.get("hs_code")
        if not isinstance(hs_code, str) or HS_RE.fullmatch(hs_code) is None or not hs_code.startswith(TIMBER_HS_PREFIXES):
            findings.append(_finding("TL-COC-007", lot_id, f"Invalid EUDR timber HS code: {hs_code!r}"))
            continue

        process_type = raw.get("process_type")
        if not isinstance(process_type, str) or process_type not in PROCESS_YIELD_CEILINGS:
            findings.append(_finding("TL-COC-007", lot_id, f"Unknown process_type: {process_type!r}"))
            continue

        # CE-3: Enforce strict node_type <-> process_type coupling
        if process_type not in ALLOWED_PROCESS_TYPES_BY_NODE_TYPE[node_type]:
            findings.append(
                _finding(
                    "TL-COC-006",
                    lot_id,
                    f"Process type {process_type!r} is not permitted for node_type {node_type!r} (yield-ceiling decoupling blocked).",
                )
            )

        try:
            ev_date = _parse_iso_date(raw.get("event_date"), "event_date")
            mass_kg = _parse_exact_decimal(raw.get("mass_kg"), "mass_kg", allow_zero=False)
            waste_mass_kg = _parse_exact_decimal(raw.get("waste_mass_kg", "0"), "waste_mass_kg", allow_zero=True)
            unit_val_usd = _parse_exact_decimal(raw.get("unit_value_usd_per_kg", "0"), "unit_value_usd_per_kg", allow_zero=True)
        except ValueError as exc:
            findings.append(_finding("TL-COC-007", lot_id, str(exc)))
            continue

        raw_inputs = raw.get("inputs", [])
        if not isinstance(raw_inputs, list):
            findings.append(_finding("TL-COC-007", lot_id, "inputs must be a list."))
            continue

        parsed_inputs: list[tuple[str, Decimal]] = []
        inputs_ok = True
        seen_parents: set[str] = set()
        for inp in raw_inputs:
            if not isinstance(inp, dict):
                findings.append(_finding("TL-COC-007", lot_id, "Input edge must be an object."))
                inputs_ok = False
                continue
            pid = inp.get("parent_lot_id")
            if not isinstance(pid, str) or not pid.strip():
                findings.append(_finding("TL-COC-007", lot_id, "Input edge missing parent_lot_id."))
                inputs_ok = False
                continue
            if _has_ctrl_or_chr36(pid):
                findings.append(_finding("TL-COC-007", lot_id, f"Forbidden char in parent_lot_id: {pid!r}"))
            if pid == lot_id:
                findings.append(_finding("TL-COC-001", lot_id, f"Self-loop detected on {lot_id}."))
                inputs_ok = False
                continue
            if pid in seen_parents:
                findings.append(_finding("TL-COC-007", lot_id, f"Duplicate parent_lot_id {pid} in inputs."))
                inputs_ok = False
                continue
            seen_parents.add(pid)
            try:
                c_mass = _parse_exact_decimal(inp.get("consumed_mass_kg"), "consumed_mass_kg", allow_zero=False)
            except ValueError as exc:
                findings.append(_finding("TL-COC-007", lot_id, str(exc)))
                inputs_ok = False
                continue
            parsed_inputs.append((pid, c_mass))

        if not inputs_ok:
            continue

        if node_type == "HARVEST" and len(parsed_inputs) != 0:
            findings.append(_finding("TL-COC-007", lot_id, "HARVEST node cannot have parent inputs."))
        if node_type != "HARVEST" and len(parsed_inputs) == 0:
            findings.append(_finding("TL-COC-007", lot_id, f"{node_type} node must declare at least one parent input."))
        # CE-8: MERGE node requires at least 2 distinct parent lots
        if node_type == "MERGE" and len(parsed_inputs) < 2:
            findings.append(
                _finding("TL-COC-007", lot_id, f"MERGE node requires at least 2 distinct parent inputs, got {len(parsed_inputs)}.")
            )
        if node_type == "HARVEST":
            if not isinstance(raw.get("plot_id"), str) or not str(raw.get("plot_id")).strip():
                findings.append(_finding("TL-COC-007", lot_id, "HARVEST node requires non-empty plot_id."))
            if not isinstance(raw.get("dds_ref"), str) or not str(raw.get("dds_ref")).strip():
                findings.append(_finding("TL-COC-007", lot_id, "HARVEST node requires non-empty dds_ref."))

        # CE-10: EUDR Art. 9(1)(a) mandatory non-empty string species_scientific on HARVEST (no None->'None' coercion)
        raw_species = raw.get("species_scientific")
        if node_type == "HARVEST":
            if not isinstance(raw_species, str) or not raw_species.strip():
                findings.append(
                    _finding(
                        "TL-COC-007",
                        lot_id,
                        "HARVEST node requires non-empty string species_scientific (EUDR Art. 9(1)(a)).",
                    )
                )
                species_val = ""
            else:
                species_val = raw_species.strip()
        else:
            if raw_species is None:
                species_val = ""
            elif isinstance(raw_species, str):
                species_val = raw_species.strip()
            else:
                findings.append(
                    _finding(
                        "TL-COC-007",
                        lot_id,
                        f"species_scientific must be a string, got {type(raw_species).__name__}.",
                    )
                )
                species_val = ""

        plot_val = raw.get("plot_id").strip() if isinstance(raw.get("plot_id"), str) and raw.get("plot_id").strip() else None
        dds_val = raw.get("dds_ref").strip() if isinstance(raw.get("dds_ref"), str) and raw.get("dds_ref").strip() else None
        for fld_name, fld_val in (("species_scientific", species_val), ("plot_id", plot_val), ("dds_ref", dds_val)):
            if isinstance(fld_val, str) and _has_ctrl_or_chr36(fld_val):
                findings.append(_finding("TL-COC-007", lot_id, f"Forbidden control char or ASCII-36 in {fld_name}."))

        parsed_lots[lot_id] = {
            "lot_id": lot_id,
            "node_type": node_type,
            "event_date": ev_date,
            "event_date_str": ev_date.isoformat(),
            "country_iso2": country_iso2,
            "hs_code": hs_code,
            "species_scientific": species_val,
            "process_type": process_type,
            "mass_kg": mass_kg,
            "waste_mass_kg": waste_mass_kg,
            "unit_value_usd_per_kg": unit_val_usd,
            "compliance_status": compliance_status,
            "cutoff_verified": cutoff_verified,
            "plot_id": plot_val,
            "dds_ref": dds_val,
            "inputs": sorted(parsed_inputs, key=lambda x: x[0]),
        }

    # Build adjacency & verify parent existence
    children_map: dict[str, list[str]] = defaultdict(list)
    indegree: dict[str, int] = {lid: 0 for lid in parsed_lots}
    outgoing_consumed: dict[str, Decimal] = {lid: Decimal("0") for lid in parsed_lots}

    for lid, lot in parsed_lots.items():
        for pid, c_mass in lot["inputs"]:
            if pid not in parsed_lots:
                findings.append(_finding("TL-COC-007", lid, f"Referenced parent_lot_id {pid!r} not found in ledger."))
                continue
            children_map[pid].append(lid)
            indegree[lid] += 1
            with localcontext() as ctx:
                ctx.prec = 100
                outgoing_consumed[pid] = outgoing_consumed[pid] + c_mass

    # G1: Kahn's topological sort for cycle detection
    queue: deque[str] = deque(sorted(lid for lid, deg in indegree.items() if deg == 0))
    topo_order: list[str] = []
    while queue:
        curr = queue.popleft()
        topo_order.append(curr)
        for nxt in sorted(children_map.get(curr, ())):
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                queue.append(nxt)

    if len(topo_order) != len(parsed_lots):
        cycle_nodes = sorted(set(parsed_lots.keys()) - set(topo_order))
        findings.append(
            _finding(
                "TL-COC-001",
                cycle_nodes[0],
                f"Cycle detected involving {len(cycle_nodes)} lot(s): {cycle_nodes}",
            )
        )

    # G2: No double-spending / overspend on any parent lot
    for lid in sorted(parsed_lots.keys()):
        lot = parsed_lots[lid]
        if Fraction(outgoing_consumed[lid]) > Fraction(lot["mass_kg"]):
            findings.append(
                _finding(
                    "TL-COC-002",
                    lid,
                    f"Parent lot {lid} overspent: consumed={outgoing_consumed[lid]} kg > available={lot['mass_kg']} kg",
                )
            )

    # Evaluate topological properties: mass conservation, yield ceiling, temporal monotonicity, taint & hash chain
    node_hashes: dict[str, str] = {}
    tainted_by: dict[str, set[str]] = {}
    total_export_value_usd = Decimal("0.0000")

    for lid in topo_order:
        lot = parsed_lots[lid]
        inputs = lot["inputs"]
        valid_inputs = [(pid, cm) for pid, cm in inputs if pid in parsed_lots]

        # G3: Zero-mixing taint propagation
        local_taint: set[str] = set()
        if lot["compliance_status"] != "COMPLIANT" or not lot["cutoff_verified"]:
            local_taint.add(lid)
        for pid, _ in valid_inputs:
            local_taint.update(tainted_by.get(pid, set()))
        tainted_by[lid] = local_taint

        if local_taint:
            findings.append(
                _finding(
                    "TL-COC-004",
                    lid,
                    f"Lot {lid} tainted by non-compliant/unverified-cutoff lot(s): {sorted(local_taint)}",
                )
            )

        if lot["node_type"] != "HARVEST" and valid_inputs:
            with localcontext() as ctx:
                ctx.prec = 100
                total_in = sum((cm for _, cm in valid_inputs), Decimal("0"))
                total_out = lot["mass_kg"] + lot["waste_mass_kg"]
            # G2/G3: Exact mass conservation
            if Fraction(total_out) != Fraction(total_in):
                findings.append(
                    _finding(
                        "TL-COC-003",
                        lid,
                        f"Mass conservation failed on {lid}: output({lot['mass_kg']}) + waste({lot['waste_mass_kg']}) = {total_out} != input({total_in})",
                    )
                )
            # CE-6: Exact arbitrary-precision Fraction cross-multiplication for yield ceiling
            ceiling = PROCESS_YIELD_CEILINGS[lot["process_type"]]
            if total_in > Decimal("0") and Fraction(lot["mass_kg"]) > Fraction(ceiling) * Fraction(total_in):
                with localcontext() as ctx:
                    ctx.prec = 100
                    actual_yield = (lot["mass_kg"] / total_in).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
                findings.append(
                    _finding(
                        "TL-COC-006",
                        lid,
                        f"Yield ratio {actual_yield} exceeds ceiling {ceiling} for process {lot['process_type']}",
                    )
                )
            # CE-12: SPLIT node_type must have exactly one parent input (cannot merge multiple parents)
            if lot["node_type"] == "SPLIT" and len(inputs) != 1:
                findings.append(
                    _finding(
                        "TL-COC-006",
                        lid,
                        f"SPLIT lot {lid} must consume from exactly 1 parent lot, got {len(inputs)} input(s).",
                    )
                )
            # CE-8 / CE-11: Passthrough processes cannot launder or mix HS commodity codes at 100% yield
            if lot["process_type"] in PASSTHROUGH_PROCESS_TYPES:
                parent_hs_codes = {parsed_lots[pid]["hs_code"] for pid, _ in valid_inputs}
                if parent_hs_codes != {lot["hs_code"]}:
                    findings.append(
                        _finding(
                            "TL-COC-006",
                            lid,
                            f"Passthrough process {lot['process_type']!r} requires homogeneous parent HS codes matching {lot['hs_code']!r}, got {sorted(parent_hs_codes)}.",
                        )
                    )
            # G4: Temporal monotonicity
            for pid, _ in valid_inputs:
                p_date = parsed_lots[pid]["event_date"]
                if lot["event_date"] < p_date:
                    findings.append(
                        _finding(
                            "TL-COC-005",
                            lid,
                            f"Backdated event on {lid} ({lot['event_date_str']}) precedes parent {pid} ({p_date.isoformat()})",
                        )
                    )

        if lot["node_type"] == "EXPORT":
            with localcontext() as ctx:
                ctx.prec = 100
                lot_val = (lot["mass_kg"] * lot["unit_value_usd_per_kg"]).quantize(
                    Decimal("0.0001"), rounding=ROUND_HALF_UP
                )
                total_export_value_usd = (total_export_value_usd + lot_val).quantize(
                    Decimal("0.0001"), rounding=ROUND_HALF_UP
                )

        # CE-1: Deterministic topological node digest binding ALL EUDR Art. 9/10 fields & mass split
        parent_hashes = sorted(node_hashes[pid] for pid, _ in valid_inputs if pid in node_hashes)
        bound_inputs = [
            {
                "parent_lot_id": _sanitize_text(pid),
                "consumed_mass_kg": str(cm),
                "parent_hash": node_hashes[pid],
            }
            for pid, cm in valid_inputs
            if pid in node_hashes
        ]
        digest_payload = {
            "lot_id": _sanitize_text(lid),
            "node_type": lot["node_type"],
            "event_date": lot["event_date_str"],
            "country_iso2": lot["country_iso2"],
            "hs_code": lot["hs_code"],
            "species_scientific": _sanitize_text(lot["species_scientific"]),
            "plot_id": _sanitize_text(lot["plot_id"]) if lot["plot_id"] is not None else None,
            "dds_ref": _sanitize_text(lot["dds_ref"]) if lot["dds_ref"] is not None else None,
            "process_type": lot["process_type"],
            "mass_kg": str(lot["mass_kg"]),
            "waste_mass_kg": str(lot["waste_mass_kg"]),
            "unit_value_usd_per_kg": str(lot["unit_value_usd_per_kg"]),
            "compliance_status": lot["compliance_status"],
            "cutoff_verified": lot["cutoff_verified"],
            "inputs": bound_inputs,
            "parent_hashes": parent_hashes,
        }
        node_hashes[lid] = _sha256_bytes(_canonical_json_bytes(digest_payload))

    return _finalize_report(findings, parsed_lots, topo_order, node_hashes, total_export_value_usd, input_chr36_count)


def _finalize_report(
    findings: list[dict[str, str]],
    parsed_lots: dict[str, dict[str, Any]],
    topo_order: list[str],
    node_hashes: dict[str, str],
    total_export_value_usd: Decimal,
    input_chr36_count: int = 0,
) -> dict[str, Any]:
    ordered_digests = [node_hashes[lid] for lid in topo_order if lid in node_hashes]
    merkle_root = _merkle_root(ordered_digests)
    export_count = sum(1 for lot in parsed_lots.values() if lot["node_type"] == "EXPORT")
    overall_passed = (len(findings) == 0) and (input_chr36_count == 0)

    with localcontext() as ctx:
        ctx.prec = 100
        export_val_str = f"{total_export_value_usd:.4f} USD"

    sanitized_node_hashes = {_sanitize_text(lid): node_hashes[lid] for lid in sorted(node_hashes.keys())}
    report: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "currency": "USD",
        "input_chr36_count": input_chr36_count,
        "overall_passed": overall_passed,
        "lot_count": len(parsed_lots),
        "export_lot_count": export_count,
        "finding_count": len(findings),
        "total_export_value_usd": export_val_str,
        "ledger_merkle_root": merkle_root,
        "node_hashes": sanitized_node_hashes,
        "findings": findings,
    }
    # CE-5: Dynamically measure emitted chr(36) count rather than hardcoding 0
    emitted_chr36 = _canonical_json_bytes(report).count(FORBIDDEN_BYTE)
    report["chr36_count"] = emitted_chr36
    if emitted_chr36 > 0:
        report["overall_passed"] = False
    receipt_sha256 = _sha256_bytes(_canonical_json_bytes(report))
    report["receipt_sha256"] = receipt_sha256
    report["receipt_id"] = f"TL-COC-{receipt_sha256[:12].upper()}"
    return report


def trace_lot_lineage(ledger: dict[str, Any], target_lot_id: str) -> dict[str, Any]:
    """Fail-closed trace of transitive origin plots, upstream DDS refs, ancestors, cycles, and taint."""
    input_chr36_count = _count_chr36_in_obj(ledger) + (target_lot_id.count(chr(36)) if isinstance(target_lot_id, str) else 0)
    lots_by_id: dict[str, list[dict[str, Any]]] = defaultdict(list)
    raw_lots = ledger.get("lots", []) if isinstance(ledger, dict) else []
    if isinstance(raw_lots, list):
        for item in raw_lots:
            if isinstance(item, dict) and isinstance(item.get("lot_id"), str) and item["lot_id"].strip():
                lots_by_id[item["lot_id"]].append(item)
    if target_lot_id not in lots_by_id:
        raise KeyError(f"Target lot_id not found: {_sanitize_text(target_lot_id)!r}")

    # CE-9: Iterative 3-color DFS (0=unvisited, 1=visiting/active stack, 2=done) for fail-closed cycle detection
    color: dict[str, int] = {}
    visited: set[str] = set()
    origin_plots: set[str] = set()
    upstream_dds: set[str] = set()
    tainted: set[str] = set()
    missing_parents: set[str] = set()
    duplicate_lot_ids: set[str] = set()
    ungrounded_roots: set[str] = set()
    cycle_nodes: set[str] = set()

    stack: list[tuple[str, int]] = [(target_lot_id, 0)]
    parent_lists: dict[str, list[str]] = {}

    while stack:
        curr, idx = stack.pop()
        if idx == 0:
            c_state = color.get(curr, 0)
            if c_state == 2:
                continue
            if c_state == 1:
                cycle_nodes.add(curr)
                tainted.add(curr)
                continue
            color[curr] = 1
            visited.add(curr)
            entries = lots_by_id.get(curr, [])
            if not entries:
                missing_parents.add(curr)
                tainted.add(curr)
                color[curr] = 2
                continue
            if len(entries) > 1:
                duplicate_lot_ids.add(curr)
                tainted.add(curr)
            parents_for_curr: list[str] = []
            for node in entries:
                if node.get("compliance_status") != "COMPLIANT" or node.get("cutoff_verified") is not True:
                    tainted.add(curr)
                plot_val = node.get("plot_id")
                if isinstance(plot_val, str) and plot_val.strip():
                    origin_plots.add(_sanitize_text(plot_val.strip()))
                dds_val = node.get("dds_ref")
                if isinstance(dds_val, str) and dds_val.strip():
                    upstream_dds.add(_sanitize_text(dds_val.strip()))

                node_type = node.get("node_type")
                raw_inputs = node.get("inputs", [])
                if node_type == "HARVEST":
                    species_val = node.get("species_scientific")
                    if (
                        not (isinstance(plot_val, str) and plot_val.strip())
                        or not (isinstance(dds_val, str) and dds_val.strip())
                        or not (isinstance(species_val, str) and species_val.strip())
                    ):
                        ungrounded_roots.add(curr)
                        tainted.add(curr)
                else:
                    if not isinstance(raw_inputs, list) or len(raw_inputs) == 0:
                        ungrounded_roots.add(curr)
                        tainted.add(curr)

                if isinstance(raw_inputs, list):
                    for inp in raw_inputs:
                        if not isinstance(inp, dict) or not isinstance(inp.get("parent_lot_id"), str) or not inp["parent_lot_id"].strip():
                            missing_parents.add("<INVALID_PARENT_EDGE>")
                            tainted.add(curr)
                            continue
                        pid = inp["parent_lot_id"]
                        if pid not in lots_by_id:
                            missing_parents.add(pid)
                            tainted.add(pid)
                        else:
                            parents_for_curr.append(pid)
            parent_lists[curr] = parents_for_curr

        plist = parent_lists.get(curr, [])
        if idx < len(plist):
            stack.append((curr, idx + 1))
            pid = plist[idx]
            p_state = color.get(pid, 0)
            if p_state == 1:
                cycle_nodes.add(curr)
                cycle_nodes.add(pid)
                tainted.add(curr)
                tainted.add(pid)
            elif p_state == 0:
                stack.append((pid, 0))
        else:
            color[curr] = 2

    ancestors = sorted(_sanitize_text(x) for x in (visited - {target_lot_id}))
    # CE-13: Fail-closed binding to full audit_coc_ledger (blocks overspend, backdate, HS-launder)
    audit_rep = audit_coc_ledger(ledger)
    audit_overall_passed = bool(audit_rep.get("overall_passed") is True)
    audit_finding_count = int(audit_rep.get("finding_count", 0))
    compliant = (
        len(tainted) == 0
        and len(missing_parents) == 0
        and len(duplicate_lot_ids) == 0
        and len(ungrounded_roots) == 0
        and len(cycle_nodes) == 0
        and len(origin_plots) > 0
        and len(upstream_dds) > 0
        and input_chr36_count == 0
        and audit_overall_passed
        and audit_finding_count == 0
    )
    return {
        "schema": SCHEMA_VERSION,
        "target_lot_id": _sanitize_text(target_lot_id),
        "compliant": compliant,
        "audit_overall_passed": audit_overall_passed,
        "audit_finding_count": audit_finding_count,
        "input_chr36_count": input_chr36_count,
        "ancestor_lots": ancestors,
        "origin_plots": sorted(origin_plots),
        "upstream_dds_refs": sorted(upstream_dds),
        "tainted_ancestors": sorted(_sanitize_text(x) for x in tainted),
        "missing_parents": sorted(_sanitize_text(x) for x in missing_parents),
        "duplicate_lot_ids": sorted(_sanitize_text(x) for x in duplicate_lot_ids),
        "ungrounded_roots": sorted(_sanitize_text(x) for x in ungrounded_roots),
        "cycle_nodes": sorted(_sanitize_text(x) for x in cycle_nodes),
    }


def to_sarif_210(report: dict[str, Any]) -> dict[str, Any]:
    """Convert CoC audit report into SARIF 2.1.0 JSON."""
    rules_list = [
        {
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["shortDescription"]},
            "defaultConfiguration": {"level": meta["level"]},
        }
        for rid, meta in sorted(SARIF_RULES.items())
    ]
    results = [
        {
            "ruleId": f["rule_id"],
            "level": f["level"],
            "message": {"text": _sanitize_text(f["message"])},
            "locations": [
                {
                    "logicalLocations": [
                        {"name": _sanitize_text(f["lot_id"]), "kind": "lot"}
                    ]
                }
            ],
        }
        for f in report.get("findings", [])
    ]
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "rules": rules_list,
                    }
                },
                "results": results,
            }
        ],
    }


def _load_safe_json_file(path: Path) -> dict[str, Any]:
    if path.is_symlink():
        raise PermissionError(f"Symlink input forbidden: {path}")
    if not path.is_file():
        raise FileNotFoundError(f"Input file not found: {path}")
    raw = path.read_text(encoding="utf-8")
    data = strict_json_loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Input JSON root must be an object")
    return data


def run_self_test() -> dict[str, Any]:
    sample = {
        "schema": SCHEMA_VERSION,
        "currency": "USD",
        "lots": [
            {
                "lot_id": "H1",
                "node_type": "HARVEST",
                "event_date": "2026-01-10",
                "country_iso2": "FI",
                "hs_code": "440321",
                "species_scientific": "Pinus sylvestris",
                "process_type": "harvest",
                "mass_kg": "1000.000",
                "waste_mass_kg": "0.000",
                "unit_value_usd_per_kg": "0.5000",
                "compliance_status": "COMPLIANT",
                "cutoff_verified": True,
                "plot_id": "FI-PLOT-01",
                "dds_ref": "EU-DDS-FI-01",
                "inputs": [],
            },
            {
                "lot_id": "S1",
                "node_type": "TRANSFORM",
                "event_date": "2026-01-20",
                "country_iso2": "FI",
                "hs_code": "440711",
                "species_scientific": "Pinus sylvestris",
                "process_type": "sawlog_to_sawnwood",
                "mass_kg": "600.000",
                "waste_mass_kg": "400.000",
                "unit_value_usd_per_kg": "1.2500",
                "compliance_status": "COMPLIANT",
                "cutoff_verified": True,
                "inputs": [{"parent_lot_id": "H1", "consumed_mass_kg": "1000.000"}],
            },
            {
                "lot_id": "E1",
                "node_type": "EXPORT",
                "event_date": "2026-02-01",
                "country_iso2": "DE",
                "hs_code": "440711",
                "species_scientific": "Pinus sylvestris",
                "process_type": "export_passthrough",
                "mass_kg": "600.000",
                "waste_mass_kg": "0.000",
                "unit_value_usd_per_kg": "1.5000",
                "compliance_status": "COMPLIANT",
                "cutoff_verified": True,
                "inputs": [{"parent_lot_id": "S1", "consumed_mass_kg": "600.000"}],
            },
        ],
    }
    rep = audit_coc_ledger(sample)
    tr = trace_lot_lineage(sample, "E1")
    ok = bool(rep["overall_passed"] and tr["compliant"] and tr["origin_plots"] == ["FI-PLOT-01"])
    return {
        "status": "PASS" if ok else "FAIL",
        "version": TOOL_VERSION,
        "receipt_id": rep["receipt_id"],
        "ledger_merkle_root": rep["ledger_merkle_root"],
        "total_export_value_usd": rep["total_export_value_usd"],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TahtaLab EUDR v1.3.2 Chain-of-Custody Lineage Ledger CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_audit = sub.add_parser("audit", help="Audit an EUDR CoC ledger JSON file")
    p_audit.add_argument("--input", type=Path, required=True)
    p_audit.add_argument("--sarif", type=Path, default=None)

    p_trace = sub.add_parser("trace", help="Trace transitive lineage for a lot_id")
    p_trace.add_argument("--input", type=Path, required=True)
    p_trace.add_argument("--lot-id", type=str, required=True)

    sub.add_parser("self-test", help="Run built-in deterministic self-test")

    args = parser.parse_args(argv)
    if args.cmd == "self-test":
        res = run_self_test()
        out_str = json.dumps(res, indent=2, sort_keys=True)
        if FORBIDDEN_BYTE in out_str.encode("utf-8"):
            return 2
        print(out_str)
        return 0 if res["status"] == "PASS" else 1

    try:
        ledger = _load_safe_json_file(args.input)
    except (PermissionError, FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": _sanitize_text(str(exc))}, sort_keys=True), file=sys.stderr)
        return 2

    if args.cmd == "audit":
        rep = audit_coc_ledger(ledger)
        if args.sarif is not None:
            if args.sarif.is_symlink():
                print(json.dumps({"error": f"Symlink output forbidden: {_sanitize_text(str(args.sarif))}"}), file=sys.stderr)
                return 2
            sarif_bytes = (json.dumps(to_sarif_210(rep), indent=2, sort_keys=True) + "\n").encode("utf-8")
            if FORBIDDEN_BYTE in sarif_bytes:
                return 2
            args.sarif.write_bytes(sarif_bytes)
        out_str = json.dumps(rep, indent=2, sort_keys=True)
        if FORBIDDEN_BYTE in out_str.encode("utf-8"):
            return 2
        print(out_str)
        return 0 if rep["overall_passed"] else 1

    if args.cmd == "trace":
        try:
            tr = trace_lot_lineage(ledger, args.lot_id)
        except KeyError as exc:
            print(json.dumps({"error": _sanitize_text(str(exc))}, sort_keys=True), file=sys.stderr)
            return 2
        out_str = json.dumps(tr, indent=2, sort_keys=True)
        if FORBIDDEN_BYTE in out_str.encode("utf-8"):
            return 2
        print(out_str)
        return 0 if tr["compliant"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())

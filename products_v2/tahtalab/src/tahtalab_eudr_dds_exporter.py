#!/usr/bin/env python3
"""Tahta Lab EUDR Due Diligence Statement (DDS) Exporter, Verifier & SARIF 2.1.0 CLI.

Regulatory & Standards Grounding:
  - Regulation (EU) 2023/1115 (EUDR Annex I wood/furniture, Art. 2(28), Art. 3, Art. 9(1)(d))
  - Regulation (EU) 2024/3234 & Regulation (EU) 2025/2650 (2026-12-30 main/EUTR-timber
    application date; 2027-06-30 micro/small non-EUTR date; Art. 4a(5) low-risk postal
    fallback; Art. 37 pre-2023-06-29 transitional rule)
  - RFC 7946 Section 3.1.6 / 3.1.9 (GeoJSON WGS-84 right-hand winding rule, holes, antimeridian)
  - OASIS SARIF v2.1.0 (machine-readable static compliance findings)

Design Guarantees (v1.2.1 Security & Compliance Hardening — TL-SEC-01..08):
  - Pure Python 3.11+ standard library (zero external dependencies).
  - Exact finite Decimal arithmetic for coordinates, winding orientation, area, CoC mass-balance,
    and USD compliance/unit economics (fail-closed on NaN/Infinity/exponent DoS/bool).
  - Strict ASCII coordinate parser (rejects underscore precision spoofing and non-ASCII digits).
  - XXE/DTD/PI-hardened XML verification, strict hex SHA-256 & receipt regex, POSIX FIFO &
    size-capped file reading, and XML 1.0 control-character rejection.
  - Strict RFC 8259 canonical JSON (allow_nan=False, lone UTF-16 surrogate guard) and
    SARIF 2.1.0 path-traversal sanitization.
  - Zero ASCII-36 characters in source and serialized outputs.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import date
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple
import xml.etree.ElementTree as ET


PACKAGE_VERSION = "1.2.2"
SCHEMA_VERSION = "TAHTALAB-EUDR-DDS-V1"
SARIF_VERSION = "2.1.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
MAX_XML_BYTES = 2 * 1024 * 1024  # 2 MB XML guard
EUDR_MAX_GEOJSON_BYTES = 25 * 1024 * 1024  # 25 MB TRACES NT DDS cap
MAX_COORD_STR_LEN = 64
MAX_RING_VERTICES = 2000
MAX_RINGS_PER_POLYGON = 64
MAX_POLYGONS_PER_MULTIPOLYGON = 128
MAX_DECIMAL_ADJUSTED_EXP = 18

EUDR_DEFORESTATION_CUTOFF = date(2020, 12, 31)
EUDR_ENTRY_INTO_FORCE = date(2023, 6, 29)
EUDR_MAIN_APPLICATION_DATE = date(2026, 12, 30)
EUDR_MICRO_SMALL_NON_EUTR_DATE = date(2027, 6, 30)
EUDR_EUTR_TRANSITIONAL_END = date(2029, 12, 31)

EUDR_POLYGON_THRESHOLD_HA = Decimal("4.0000")
EUDR_MIN_COORD_DECIMALS = 6

VALID_OPERATOR_TIERS = frozenset({"large_medium", "micro_small"})
VALID_SUPPLY_CHAIN_ROLES = frozenset({"first_operator", "downstream_operator_or_trader"})
VALID_COUNTRY_RISK_TIERS = frozenset({"low", "standard", "high"})

_ASCII_DECIMAL_RE = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)")
_ISO2_RE = re.compile(r"[A-Z]{2}")
_EORI_RE = re.compile(r"[A-Z]{2}[A-Za-z0-9-]{1,20}")
_HS_CODE_RE = re.compile(r"[0-9]{4}(?:\.?[0-9]{2}(?:\.?[0-9]{2})?)?")
_RECEIPT_RE = re.compile(r"TL-EUDR-DDS-V1-[0-9A-F]{12}")
_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_XML_FORBIDDEN_RE = re.compile(
    r"<!\s*(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)\b|\b(?:SYSTEM|PUBLIC)\s+['\"]|<\?\s*xml-stylesheet\b",
    re.IGNORECASE,
)
_XML_INVALID_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_XML_PI_RE = re.compile(r"<\?(?!xml\b)[^?]*\?>", re.IGNORECASE)
_ALLOWED_DDS_CHILDREN = frozenset({"Operator", "Summary", "TimberLots"})
_SARIF_SAFE_CHAR_RE = re.compile(r"[^A-Za-z0-9._-]")

# Annex I Wood & Wooden Furniture HS-4 catalog -> (description, eutr_legacy_2026_12_30_all_sizes)
EUDR_ANNEX1_WOOD_HS4: Dict[str, Tuple[str, bool]] = {
    "4401": ("Fuel wood, wood chips, sawdust and wood waste", True),
    "4402": ("Wood charcoal", False),
    "4403": ("Wood in the rough", True),
    "4404": ("Hoopwood; split poles; piles, pickets and stakes", False),
    "4405": ("Wood wool; wood flour", False),
    "4406": ("Railway or tramway sleepers of wood", True),
    "4407": ("Wood sawn or chipped lengthwise, thickness > 6 mm", True),
    "4408": ("Sheets for veneering and plywood, thickness <= 6 mm", True),
    "4409": ("Wood continuously shaped (tongued, grooved, beaded)", True),
    "4410": ("Particle board, OSB and similar board of wood", True),
    "4411": ("Fibreboard of wood or other ligneous materials", True),
    "4412": ("Plywood, veneered panels and similar laminated wood", True),
    "4413": ("Densified wood, in blocks, plates, strips or profile shapes", True),
    "4414": ("Wooden frames for paintings, photographs, mirrors", True),
    "4415": ("Packing cases, boxes, crates, drums and pallets of wood", True),
    "4416": ("Casks, barrels, vats, tubs and coopers products of wood", True),
    "4417": ("Tools, tool bodies, tool handles, broom or brush bodies", False),
    "4418": ("Builders joinery and carpentry of wood", True),
    "4419": ("Tableware and kitchenware of wood", False),
    "4420": ("Wood marquetry, inlaid wood, caskets and ornaments", False),
    "4421": ("Other articles of wood", False),
    "9401": ("Seats with wooden frames", False),
    "9403": ("Wooden furniture and parts thereof", True),
}

RULE_DESCRIPTIONS: Dict[str, str] = {
    "EUDR_ART2_28_POLYGON_REQUIRED_OVER_4HA": "Plots > 4.0 ha require a closed GeoJSON Polygon (EUDR Art. 2(28)).",
    "EUDR_COORD_PRECISION_BELOW_6_DECIMALS": "WGS-84 coordinates must provide at least 6 decimal digits (EUDR Art. 2(28)).",
    "POLYGON_RING_NOT_CLOSED": "Polygon ring first and last coordinates must match exactly.",
    "POLYGON_RING_SELF_INTERSECTING": "Polygon ring must not self-intersect.",
    "POLYGON_OUTER_RING_NOT_CCW": "RFC 7946 Sec. 3.1.6 requires exterior polygon ring counter-clockwise (CCW) winding.",
    "POLYGON_HOLE_RING_NOT_CW": "RFC 7946 Sec. 3.1.6 requires interior hole ring clockwise (CW) winding.",
    "POLYGON_ANTIMERIDIAN_CROSSING": "RFC 7946 Sec. 3.1.9 rejects polygon edges spanning more than 180 degrees longitude.",
    "POLYGON_HOLE_INTERSECTS_EXTERIOR": "RFC 7946 Sec. 3.1.6(d) prohibits interior hole rings from intersecting the exterior ring.",
    "POLYGON_HOLE_OUTSIDE_EXTERIOR": "RFC 7946 Sec. 3.1.6(d) requires every interior hole ring to lie strictly inside the exterior ring.",
    "POLYGON_HOLES_OVERLAP": "RFC 7946 Sec. 3.1.6(d) prohibits overlapping or nested interior hole rings.",
    "MULTIPOLYGON_POLYGONS_OVERLAP": "TRACES NT MultiPolygon parts must be pairwise disjoint (enclaves allowed only inside holes).",
    "INVALID_POLYGON_RINGS": "Polygon coordinates must be a non-empty array of linear rings within size bounds.",
    "POLYGON_RING_FEWER_THAN_4_VERTICES": "RFC 7946 Sec. 3.1.6 requires at least 4 coordinate positions per linear ring.",
    "POLYGON_RING_EXCEEDS_MAX_VERTICES": "Polygon ring vertex count exceeds safe algorithmic DoS cap.",
    "POLYGON_DUPLICATE_CONSECUTIVE_VERTEX": "Polygon ring contains degenerate duplicate consecutive vertices.",
    "INVALID_MULTIPOLYGON_COORDINATES": "MultiPolygon coordinates must be a non-empty list of polygons within size bounds.",
    "INVALID_POINT_COORDINATES": "Point coordinates must contain at least [longitude, latitude].",
    "INVALID_DECLARED_AREA_NON_POSITIVE": "Declared plot area must be a finite, strictly positive Decimal in hectares.",
    "INVALID_GEOMETRY_OBJECT": "GeoJSON geometry must be a JSON object with type and coordinates.",
    "INVALID_ALTITUDE_COORD": "Optional RFC 7946 third altitude coordinate must be a finite numeric value.",
    "UNSUPPORTED_GEOMETRY_TYPE": "Only GeoJSON Point, Polygon, and MultiPolygon geometries are supported for TRACES NT DDS.",
    "POLYGON_AREA_MISMATCH_OVER_25PCT": "Computed polygon area diverges from declared area by more than 25 percent.",
    "POLYGON_ZERO_AREA": "Polygon area must be strictly positive.",
    "EUDR_ART3A_DEFORESTATION_FREE_UNVERIFIED": "Post-2020-12-31 harvest requires verified deforestation-free status (Art. 3(a)).",
    "EUDR_ART3B_LEGALITY_UNVERIFIED": "Legal production verification is mandatory (Art. 3(b)).",
    "EUDR_ART9_1D_MISSING_GEOJSON": "First operator must provide TRACES NT GeoJSON unless Art. 4a(5) fallback applies.",
    "EUDR_DOWNSTREAM_MISSING_UPSTREAM_DDS_REF": "Downstream operator/trader must cite a valid upstream DDS reference.",
    "COC_MASS_BALANCE_EXCEEDED": "Downstream output volume exceeds verified upstream input volume after yield loss.",
    "COC_NEGATIVE_OR_INVALID_VOLUME": "Chain-of-custody timber volumes must be finite, strictly positive and yield loss in [0, 1).",
    "DUPLICATE_LOT_ID": "Duplicate normalized lot_id detected in DDS batch.",
    "INVALID_LOT_ID": "Lot identifier must be a non-empty string without control characters.",
    "INVALID_OPERATOR_EORI": "Operator EORI must match ISO-3166-1 alpha-2 prefix plus 1-15 alphanumeric characters.",
    "INVALID_OPERATOR_NAME": "Operator name must be a non-empty string without XML control characters.",
    "INVALID_OPERATOR_TIER": "Operator tier must be 'large_medium' or 'micro_small'.",
    "INVALID_SUPPLY_CHAIN_ROLE": "Supply chain role must be 'first_operator' or 'downstream_operator_or_trader'.",
    "INVALID_COUNTRY_RISK_TIER": "Country risk tier must be 'low', 'standard', or 'high'.",
    "INVALID_COUNTRY_OF_PRODUCTION_ISO2": "Country of production must be a valid uppercase ISO-3166-1 alpha-2 code.",
    "INVALID_VERIFICATION_BOOLEAN": "EUDR Art. 3 verification flags must be strict Python booleans.",
    "HARVEST_AFTER_MARKET_PLACEMENT_DATE": "Harvest date cannot be later than EU market placement date.",
    "INVALID_HS_CODE_FORMAT": "HS code must contain 4, 6, or 8 ASCII digits with optional dot separators.",
    "INVALID_COMPLIANCE_COST_USD": "Compliance cost must be a finite, non-negative Decimal in USD.",
    "TRACES_NT_PAYLOAD_EXCEEDS_25MB": "GeoJSON payload exceeds TRACES NT 25 MB DDS limit.",
    "WGS84_COORD_OUT_OF_BOUNDS": "Coordinates out of WGS-84 bounds (lon [-180,180], lat [-90,90]).",
    "NON_NUMERIC_OR_NON_FINITE_COORD": "Non-numeric, boolean, NaN, Inf, non-ASCII, underscore, or scientific-notation coordinate rejected.",
    "XML_SECURITY_XXE_REJECTED": "XML payload contains forbidden DOCTYPE/ENTITY/ELEMENT/SYSTEM/PUBLIC/stylesheet declaration.",
    "FORBIDDEN_ASCII36_IN_INPUT": "KURAL-3 forbids ASCII-36 characters in EUDR DDS inputs and outputs.",
    "INVALID_SCIENTIFIC_NAME": "EUDR Art. 9(1)(a) requires a non-empty scientific name without control characters or surrogates.",
}


class EudrExportError(ValueError):
    """Raised when a fail-closed EUDR DDS validation or export check fails."""


def _has_lone_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _check_no_surrogates_recursive(obj: Any) -> None:
    if isinstance(obj, str):
        if _has_lone_surrogate(obj):
            raise EudrExportError("INVALID_UTF16_SURROGATE")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _check_no_surrogates_recursive(k)
            _check_no_surrogates_recursive(v)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _check_no_surrogates_recursive(item)


def _is_finite_decimal(val: object, max_exp: int = MAX_DECIMAL_ADJUSTED_EXP) -> bool:
    if not isinstance(val, Decimal):
        return False
    if val.is_nan() or val.is_infinite():
        return False
    if val != Decimal("0") and abs(val.adjusted()) > max_exp:
        return False
    return True


def _q4(val: Decimal) -> Decimal:
    if not _is_finite_decimal(val):
        raise EudrExportError("NON_FINITE_DECIMAL_VALUE")
    return val.quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)


def _canonical_json_bytes(obj: Any) -> bytes:
    _check_no_surrogates_recursive(obj)
    try:
        rendered = json.dumps(
            obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise EudrExportError(f"CANONICAL_JSON_ERROR:{exc}") from exc
    return rendered.encode("utf-8")


def _sanitize_sarif_uri_segment(raw_id: object) -> str:
    if not isinstance(raw_id, str):
        return "invalid_lot_id"
    cleaned = _SARIF_SAFE_CHAR_RE.sub("_", raw_id.strip())
    while ".." in cleaned:
        cleaned = cleaned.replace("..", "_")
    cleaned = cleaned.lstrip(".")[:128]
    return cleaned if cleaned else "invalid_lot_id"


def _parse_coord_with_decimals(raw_value: object) -> Tuple[bool, int, Optional[Decimal]]:
    if isinstance(raw_value, bool):
        return False, 0, None
    if isinstance(raw_value, int):
        if abs(raw_value) > 10**6:
            return False, 0, None
        return True, 0, Decimal(raw_value)
    if isinstance(raw_value, float):
        if math.isnan(raw_value) or math.isinf(raw_value):
            return False, 0, None
        s = repr(raw_value)
    elif isinstance(raw_value, Decimal):
        if raw_value.is_nan() or raw_value.is_infinite():
            return False, 0, None
        if raw_value != Decimal("0") and abs(raw_value.adjusted()) > 6:
            return False, 0, None
        s = format(raw_value, "f")
    elif isinstance(raw_value, str):
        s = raw_value.strip()
    else:
        return False, 0, None

    if not s or len(s) > MAX_COORD_STR_LEN:
        return False, 0, None
    if not _ASCII_DECIMAL_RE.fullmatch(s):
        return False, 0, None
    try:
        dec = Decimal(s)
    except InvalidOperation:
        return False, 0, None
    if not _is_finite_decimal(dec, max_exp=6):
        return False, 0, None
    if "." not in s:
        return True, 0, dec
    return True, len(s.split(".", 1)[1]), dec


def _is_valid_optional_altitude(pt: Sequence[Any]) -> bool:
    if len(pt) < 3:
        return True
    alt = pt[2]
    if isinstance(alt, bool):
        return False
    if isinstance(alt, int):
        return abs(alt) <= 10**7
    if isinstance(alt, float):
        return math.isfinite(alt) and abs(alt) <= 1e7
    if isinstance(alt, Decimal):
        return _is_finite_decimal(alt, max_exp=7)
    if isinstance(alt, str):
        s = alt.strip()
        if not s or len(s) > MAX_COORD_STR_LEN or not _ASCII_DECIMAL_RE.fullmatch(s):
            return False
        try:
            dec = Decimal(s)
        except InvalidOperation:
            return False
        return _is_finite_decimal(dec, max_exp=7)
    return False


def _signed_shoelace_twice(ring: Sequence[Tuple[Decimal, Decimal]]) -> Decimal:
    """Return 2 * signed area in lon/lat plane: >0 means CCW, <0 means CW."""
    acc = Decimal("0")
    for i in range(len(ring) - 1):
        x1, y1 = ring[i]
        x2, y2 = ring[i + 1]
        acc += x1 * y2 - x2 * y1
    return acc


def _segments_intersect(
    a: Tuple[Decimal, Decimal],
    b: Tuple[Decimal, Decimal],
    c: Tuple[Decimal, Decimal],
    d: Tuple[Decimal, Decimal],
) -> bool:
    def orient(p: Tuple[Decimal, Decimal], q: Tuple[Decimal, Decimal], r: Tuple[Decimal, Decimal]) -> Decimal:
        return (q[0] - p[0]) * (r[1] - p[1]) - (q[1] - p[1]) * (r[0] - p[0])

    def on_seg(p: Tuple[Decimal, Decimal], q: Tuple[Decimal, Decimal], r: Tuple[Decimal, Decimal]) -> bool:
        return (
            min(p[0], r[0]) <= q[0] <= max(p[0], r[0])
            and min(p[1], r[1]) <= q[1] <= max(p[1], r[1])
        )

    o1, o2, o3, o4 = orient(a, b, c), orient(a, b, d), orient(c, d, a), orient(c, d, b)
    if (o1 > 0 and o2 < 0 or o1 < 0 and o2 > 0) and (o3 > 0 and o4 < 0 or o3 < 0 and o4 > 0):
        return True
    if o1 == 0 and on_seg(a, c, b):
        return True
    if o2 == 0 and on_seg(a, d, b):
        return True
    if o3 == 0 and on_seg(c, a, d):
        return True
    if o4 == 0 and on_seg(c, b, d):
        return True
    return False


def _ring_self_intersects(ring: Sequence[Tuple[Decimal, Decimal]]) -> bool:
    n_edges = len(ring) - 1
    for i in range(n_edges):
        a, b = ring[i], ring[i + 1]
        for j in range(i + 2, n_edges):
            if i == 0 and j == n_edges - 1:
                continue
            c, d = ring[j], ring[j + 1]
            if _segments_intersect(a, b, c, d):
                return True
    return False


def estimate_ring_area_ha(ring: Sequence[Tuple[Decimal, Decimal]]) -> Decimal:
    """Equirectangular WGS-84 authalic area in hectares (exact Decimal accumulation)."""
    if len(ring) < 4:
        return Decimal("0.0000")
    mean_lat = sum((pt[1] for pt in ring[:-1]), Decimal("0")) / Decimal(len(ring) - 1)
    cos_lat = Decimal(str(math.cos(math.radians(float(mean_lat)))))
    m_per_deg_lat = Decimal("111195.0797")
    m_per_deg_lon = m_per_deg_lat * cos_lat
    area_acc = Decimal("0")
    for i in range(len(ring) - 1):
        x1, y1 = ring[i][0] * m_per_deg_lon, ring[i][1] * m_per_deg_lat
        x2, y2 = ring[i + 1][0] * m_per_deg_lon, ring[i + 1][1] * m_per_deg_lat
        area_acc += x1 * y2 - x2 * y1
    return _q4((abs(area_acc) / Decimal("2")) / Decimal("10000"))


def _point_on_ring_boundary(
    pt: Tuple[Decimal, Decimal],
    ring: Sequence[Tuple[Decimal, Decimal]],
) -> bool:
    px, py = pt
    for i in range(len(ring) - 1):
        ax, ay = ring[i]
        bx, by = ring[i + 1]
        cross = (bx - ax) * (py - ay) - (by - ay) * (px - ax)
        if cross == Decimal("0") and min(ax, bx) <= px <= max(ax, bx) and min(ay, by) <= py <= max(ay, by):
            return True
    return False


def _point_strictly_inside_ring(
    pt: Tuple[Decimal, Decimal],
    ring: Sequence[Tuple[Decimal, Decimal]],
) -> bool:
    """Exact Decimal ray-casting test returning True iff pt is strictly inside ring."""
    if _point_on_ring_boundary(pt, ring):
        return False
    px, py = pt
    inside = False
    for i in range(len(ring) - 1):
        x1, y1 = ring[i]
        x2, y2 = ring[i + 1]
        if (y1 > py) != (y2 > py):
            lhs = (px - x1) * (y2 - y1)
            rhs = (x2 - x1) * (py - y1)
            if (y2 > y1 and lhs < rhs) or (y2 < y1 and lhs > rhs):
                inside = not inside
    return inside


def _rings_edges_intersect(
    ring_a: Sequence[Tuple[Decimal, Decimal]],
    ring_b: Sequence[Tuple[Decimal, Decimal]],
) -> bool:
    for i in range(len(ring_a) - 1):
        a1, a2 = ring_a[i], ring_a[i + 1]
        for j in range(len(ring_b) - 1):
            if _segments_intersect(a1, a2, ring_b[j], ring_b[j + 1]):
                return True
    return False


def _ring_crosses_antimeridian(ring: Sequence[Tuple[Decimal, Decimal]]) -> bool:
    """RFC 7946 Section 3.1.9: reject edges spanning more than 180 degrees longitude."""
    for i in range(len(ring) - 1):
        if abs(ring[i + 1][0] - ring[i][0]) > Decimal("180"):
            return True
    return False


def _validate_polygon_rings(
    raw_rings: Any,
    violations: List[str],
) -> Tuple[Optional[Decimal], Optional[str], Optional[List[Tuple[Decimal, Decimal]]], List[List[Tuple[Decimal, Decimal]]]]:
    """Validate one GeoJSON Polygon coordinate array (outer ring + optional interior holes)."""
    if not isinstance(raw_rings, (list, tuple)) or len(raw_rings) == 0 or len(raw_rings) > MAX_RINGS_PER_POLYGON:
        violations.append("INVALID_POLYGON_RINGS")
        return None, None, None, []

    outer_area_ha = Decimal("0.0000")
    holes_area_ha = Decimal("0.0000")
    winding_order: Optional[str] = None
    outer_ring: Optional[List[Tuple[Decimal, Decimal]]] = None
    hole_rings: List[List[Tuple[Decimal, Decimal]]] = []

    for ring_idx, raw_ring in enumerate(raw_rings):
        if not isinstance(raw_ring, (list, tuple)) or len(raw_ring) < 4:
            violations.append("POLYGON_RING_FEWER_THAN_4_VERTICES")
            continue
        if len(raw_ring) > MAX_RING_VERTICES:
            violations.append("POLYGON_RING_EXCEEDS_MAX_VERTICES")
            continue
        parsed: List[Tuple[Decimal, Decimal]] = []
        bad_coord = False
        for pt in raw_ring:
            if not isinstance(pt, (list, tuple)) or len(pt) < 2:
                bad_coord = True
                break
            ok_x, dx, vx = _parse_coord_with_decimals(pt[0])
            ok_y, dy, vy = _parse_coord_with_decimals(pt[1])
            if not (ok_x and ok_y) or vx is None or vy is None:
                bad_coord = True
                break
            if not _is_valid_optional_altitude(pt):
                violations.append("INVALID_ALTITUDE_COORD")
            if not (Decimal("-180") <= vx <= Decimal("180") and Decimal("-90") <= vy <= Decimal("90")):
                violations.append("WGS84_COORD_OUT_OF_BOUNDS")
            if dx < EUDR_MIN_COORD_DECIMALS or dy < EUDR_MIN_COORD_DECIMALS:
                violations.append("EUDR_COORD_PRECISION_BELOW_6_DECIMALS")
            parsed.append((vx, vy))
        if bad_coord:
            violations.append("NON_NUMERIC_OR_NON_FINITE_COORD")
            continue
        if parsed[0] != parsed[-1]:
            violations.append("POLYGON_RING_NOT_CLOSED")
            continue
        if any(parsed[i] == parsed[i + 1] for i in range(len(parsed) - 1)):
            violations.append("POLYGON_DUPLICATE_CONSECUTIVE_VERTEX")
            continue
        if _ring_crosses_antimeridian(parsed):
            violations.append("POLYGON_ANTIMERIDIAN_CROSSING")
            continue
        if _ring_self_intersects(parsed):
            violations.append("POLYGON_RING_SELF_INTERSECTING")
            continue
        signed2 = _signed_shoelace_twice(parsed)
        if signed2 == Decimal("0"):
            violations.append("POLYGON_ZERO_AREA")
            continue
        if ring_idx == 0:
            winding_order = "CCW" if signed2 > 0 else "CW"
            if signed2 < 0:
                violations.append("POLYGON_OUTER_RING_NOT_CCW")
            outer_area_ha = estimate_ring_area_ha(parsed)
            outer_ring = parsed
        else:
            if signed2 > 0:
                violations.append("POLYGON_HOLE_RING_NOT_CW")
            holes_area_ha += estimate_ring_area_ha(parsed)
            hole_rings.append(parsed)

    # RFC 7946 Section 3.1.6(d) topological containment & hole disjointness
    if outer_ring is not None and hole_rings:
        for hole in hole_rings:
            if _rings_edges_intersect(hole, outer_ring):
                violations.append("POLYGON_HOLE_INTERSECTS_EXTERIOR")
            if any(not _point_strictly_inside_ring(v, outer_ring) for v in hole[:-1]):
                violations.append("POLYGON_HOLE_OUTSIDE_EXTERIOR")
        for i in range(len(hole_rings)):
            for j in range(i + 1, len(hole_rings)):
                hi, hj = hole_rings[i], hole_rings[j]
                if (
                    _rings_edges_intersect(hi, hj)
                    or any(_point_strictly_inside_ring(v, hj) for v in hi[:-1])
                    or any(_point_strictly_inside_ring(v, hi) for v in hj[:-1])
                ):
                    violations.append("POLYGON_HOLES_OVERLAP")

    if outer_area_ha > Decimal("0.0000"):
        net_area = _q4(outer_area_ha - holes_area_ha)
        if net_area <= Decimal("0.0000"):
            violations.append("POLYGON_ZERO_AREA")
        return net_area, winding_order, outer_ring, hole_rings
    return None, winding_order, outer_ring, hole_rings


def _point_in_solid_polygon(
    pt: Tuple[Decimal, Decimal],
    outer: Sequence[Tuple[Decimal, Decimal]],
    holes: Sequence[Sequence[Tuple[Decimal, Decimal]]],
) -> bool:
    """Return True iff pt is inside outer ring (or boundary) and NOT strictly inside any hole."""
    if not (_point_strictly_inside_ring(pt, outer) or _point_on_ring_boundary(pt, outer)):
        return False
    for h in holes:
        if _point_strictly_inside_ring(pt, h):
            return False
    return True


def validate_rfc7946_traces_geometry(
    geometry: Dict[str, Any],
    declared_area_ha: Decimal,
    payload_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    """Fail-closed TRACES NT GeoJSON & RFC 7946 Section 3.1.6 / 3.1.9 topology validator."""
    violations: List[str] = []
    if payload_bytes is not None and (isinstance(payload_bytes, bool) or payload_bytes < 0 or payload_bytes > EUDR_MAX_GEOJSON_BYTES):
        violations.append("TRACES_NT_PAYLOAD_EXCEEDS_25MB")

    valid_declared_area = _is_finite_decimal(declared_area_ha) and declared_area_ha > Decimal("0")
    if not valid_declared_area:
        violations.append("INVALID_DECLARED_AREA_NON_POSITIVE")

    if not isinstance(geometry, dict):
        violations.append("INVALID_GEOMETRY_OBJECT")
        return {
            "valid": False,
            "geometry_type": type(geometry).__name__,
            "winding_order": None,
            "declared_area_ha": str(_q4(declared_area_ha)) if valid_declared_area else None,
            "computed_area_ha": None,
            "violations": sorted(set(violations)),
        }

    gtype = geometry.get("type")
    coords = geometry.get("coordinates")
    computed_area_ha: Optional[Decimal] = None
    winding_order: Optional[str] = None

    if gtype == "Point":
        if valid_declared_area and declared_area_ha > EUDR_POLYGON_THRESHOLD_HA:
            violations.append("EUDR_ART2_28_POLYGON_REQUIRED_OVER_4HA")
        if not isinstance(coords, (list, tuple)) or len(coords) < 2:
            violations.append("INVALID_POINT_COORDINATES")
        else:
            ok_x, dx, vx = _parse_coord_with_decimals(coords[0])
            ok_y, dy, vy = _parse_coord_with_decimals(coords[1])
            if not (ok_x and ok_y) or vx is None or vy is None:
                violations.append("NON_NUMERIC_OR_NON_FINITE_COORD")
            else:
                if not _is_valid_optional_altitude(coords):
                    violations.append("INVALID_ALTITUDE_COORD")
                if not (Decimal("-180") <= vx <= Decimal("180") and Decimal("-90") <= vy <= Decimal("90")):
                    violations.append("WGS84_COORD_OUT_OF_BOUNDS")
                if dx < EUDR_MIN_COORD_DECIMALS or dy < EUDR_MIN_COORD_DECIMALS:
                    violations.append("EUDR_COORD_PRECISION_BELOW_6_DECIMALS")
    elif gtype == "Polygon":
        net_area, winding_order, _outer, _holes = _validate_polygon_rings(coords, violations)
        if net_area is not None:
            computed_area_ha = net_area
            if net_area > Decimal("0.0000") and valid_declared_area:
                rel_diff = abs(net_area - declared_area_ha) / declared_area_ha
                if rel_diff > Decimal("0.25"):
                    violations.append("POLYGON_AREA_MISMATCH_OVER_25PCT")
    elif gtype == "MultiPolygon":
        if not isinstance(coords, (list, tuple)) or len(coords) == 0 or len(coords) > MAX_POLYGONS_PER_MULTIPOLYGON:
            violations.append("INVALID_MULTIPOLYGON_COORDINATES")
        else:
            total_net = Decimal("0.0000")
            valid_polys: List[Tuple[List[Tuple[Decimal, Decimal]], List[List[Tuple[Decimal, Decimal]]]]] = []
            windings: List[str] = []
            any_area = False
            for raw_poly in coords:
                p_net, p_wind, p_outer, p_holes = _validate_polygon_rings(raw_poly, violations)
                if p_wind is not None:
                    windings.append(p_wind)
                if p_net is not None:
                    any_area = True
                    total_net = _q4(total_net + p_net)
                if p_outer is not None:
                    valid_polys.append((p_outer, p_holes))
            if windings:
                winding_order = windings[0] if len(set(windings)) == 1 else "MIXED"
            # Pairwise disjointness check across MultiPolygon parts (allows valid enclave inside a hole)
            for i in range(len(valid_polys)):
                outer_i, holes_i = valid_polys[i]
                for j in range(i + 1, len(valid_polys)):
                    outer_j, holes_j = valid_polys[j]
                    if (
                        _rings_edges_intersect(outer_i, outer_j)
                        or any(_rings_edges_intersect(outer_i, hj) for hj in holes_j)
                        or any(_rings_edges_intersect(outer_j, hi) for hi in holes_i)
                        or any(_point_in_solid_polygon(v, outer_j, holes_j) for v in outer_i[:-1])
                        or any(_point_in_solid_polygon(v, outer_i, holes_i) for v in outer_j[:-1])
                    ):
                        violations.append("MULTIPOLYGON_POLYGONS_OVERLAP")
            if any_area:
                computed_area_ha = total_net
                if total_net <= Decimal("0.0000"):
                    violations.append("POLYGON_ZERO_AREA")
                elif valid_declared_area:
                    rel_diff = abs(total_net - declared_area_ha) / declared_area_ha
                    if rel_diff > Decimal("0.25"):
                        violations.append("POLYGON_AREA_MISMATCH_OVER_25PCT")
    else:
        violations.append("UNSUPPORTED_GEOMETRY_TYPE")

    return {
        "valid": len(violations) == 0,
        "geometry_type": str(gtype),
        "winding_order": winding_order,
        "declared_area_ha": str(_q4(declared_area_ha)) if valid_declared_area else None,
        "computed_area_ha": str(computed_area_ha) if computed_area_ha is not None else None,
        "violations": sorted(set(violations)),
    }


@dataclass(frozen=True)
class DdsTimberLot:
    lot_id: str
    hs_code: str
    scientific_name: str
    country_of_production: str  # ISO-3166-1 alpha-2
    harvest_date: date
    market_placement_date: date
    operator_tier: str  # "large_medium" | "micro_small"
    supply_chain_role: str  # "first_operator" | "downstream_operator_or_trader"
    country_risk_tier: str  # "low" | "standard" | "high"
    deforestation_free_verified: bool
    legally_produced_verified: bool
    declared_plot_area_ha: Decimal
    upstream_verified_input_m3: Decimal
    downstream_output_m3: Decimal
    process_yield_loss_ratio: Decimal  # e.g. Decimal("0.12") for 12 percent kiln/planing loss
    compliance_cost_usd: Decimal
    geojson_geometry: Optional[Dict[str, Any]] = None
    postal_address_fallback: Optional[str] = None
    upstream_dds_ref: Optional[str] = None


def audit_coc_mass_balance(
    upstream_verified_input_m3: Decimal,
    downstream_output_m3: Decimal,
    process_yield_loss_ratio: Decimal,
) -> Dict[str, Any]:
    """Exact finite Decimal Chain-of-Custody (CoC) timber mass-balance verification."""
    violations: List[str] = []
    in_ok = _is_finite_decimal(upstream_verified_input_m3)
    out_ok = _is_finite_decimal(downstream_output_m3)
    loss_ok = _is_finite_decimal(process_yield_loss_ratio)
    if (
        not (in_ok and out_ok and loss_ok)
        or upstream_verified_input_m3 <= Decimal("0")
        or downstream_output_m3 <= Decimal("0")
        or process_yield_loss_ratio < Decimal("0")
        or process_yield_loss_ratio >= Decimal("1")
    ):
        violations.append("COC_NEGATIVE_OR_INVALID_VOLUME")
        max_allowed = Decimal("0.0000")
    else:
        max_allowed = _q4(upstream_verified_input_m3 * (Decimal("1") - process_yield_loss_ratio))
        if downstream_output_m3 > max_allowed:
            violations.append("COC_MASS_BALANCE_EXCEEDED")
    return {
        "passed": len(violations) == 0,
        "upstream_verified_input_m3": str(_q4(upstream_verified_input_m3)) if in_ok else None,
        "downstream_output_m3": str(_q4(downstream_output_m3)) if out_ok else None,
        "process_yield_loss_ratio": str(_q4(process_yield_loss_ratio)) if loss_ok else None,
        "max_allowed_output_m3": str(max_allowed),
        "violations": violations,
    }


def evaluate_dds_lot(lot: DdsTimberLot, as_of: date = date(2026, 12, 4)) -> Dict[str, Any]:
    violations: List[str] = []
    notes: List[str] = []

    raw_hs = lot.hs_code.strip() if isinstance(lot.hs_code, str) else ""
    if not _HS_CODE_RE.fullmatch(raw_hs):
        return {
            "lot_id": lot.lot_id,
            "hs_code": str(lot.hs_code),
            "hs4": "",
            "in_eudr_scope": True,
            "decision": "LOCKOUT_NON_COMPLIANT",
            "violations": ["INVALID_HS_CODE_FORMAT"],
            "notes": ["HS code failed strict ASCII digit format validation."],
        }

    hs4 = "".join(ch for ch in raw_hs if ch.isdigit())[:4]
    if hs4 not in EUDR_ANNEX1_WOOD_HS4:
        return {
            "lot_id": lot.lot_id,
            "hs4": hs4,
            "in_eudr_scope": False,
            "decision": "OUT_OF_EUDR_ANNEX1_WOOD_SCOPE",
            "violations": [],
            "notes": ["HS code outside EUDR Annex I timber/furniture catalog."],
        }

    if not isinstance(lot.lot_id, str) or not lot.lot_id.strip() or _XML_INVALID_CTRL_RE.search(lot.lot_id):
        violations.append("INVALID_LOT_ID")
    if (
        not isinstance(lot.scientific_name, str)
        or len(lot.scientific_name.strip()) < 2
        or _XML_INVALID_CTRL_RE.search(lot.scientific_name)
        or _has_lone_surrogate(lot.scientific_name)
    ):
        violations.append("INVALID_SCIENTIFIC_NAME")
    for _raw_field in (
        lot.lot_id,
        lot.hs_code,
        lot.scientific_name,
        lot.country_of_production,
        lot.postal_address_fallback,
        lot.upstream_dds_ref,
    ):
        if isinstance(_raw_field, str) and chr(36) in _raw_field:
            violations.append("FORBIDDEN_ASCII36_IN_INPUT")
            break
    if lot.geojson_geometry is not None:
        try:
            if chr(36).encode("ascii") in _canonical_json_bytes(lot.geojson_geometry):
                violations.append("FORBIDDEN_ASCII36_IN_INPUT")
        except EudrExportError:
            violations.append("INVALID_GEOMETRY_OBJECT")
    if lot.operator_tier not in VALID_OPERATOR_TIERS:
        violations.append("INVALID_OPERATOR_TIER")
    if lot.supply_chain_role not in VALID_SUPPLY_CHAIN_ROLES:
        violations.append("INVALID_SUPPLY_CHAIN_ROLE")
    if lot.country_risk_tier not in VALID_COUNTRY_RISK_TIERS:
        violations.append("INVALID_COUNTRY_RISK_TIER")
    if not isinstance(lot.country_of_production, str) or not _ISO2_RE.fullmatch(lot.country_of_production):
        violations.append("INVALID_COUNTRY_OF_PRODUCTION_ISO2")
    if type(lot.deforestation_free_verified) is not bool or type(lot.legally_produced_verified) is not bool:
        violations.append("INVALID_VERIFICATION_BOOLEAN")
    if lot.harvest_date > lot.market_placement_date:
        violations.append("HARVEST_AFTER_MARKET_PLACEMENT_DATE")

    cost_valid = _is_finite_decimal(lot.compliance_cost_usd) and lot.compliance_cost_usd >= Decimal("0")
    if not cost_valid:
        violations.append("INVALID_COMPLIANCE_COST_USD")

    hs_desc, is_eutr_legacy = EUDR_ANNEX1_WOOD_HS4[hs4]
    if lot.harvest_date < EUDR_ENTRY_INTO_FORCE and lot.market_placement_date < EUDR_EUTR_TRANSITIONAL_END:
        deadline = EUDR_EUTR_TRANSITIONAL_END
        deadline_rule = "ART37_PRE_2023_06_29_EUTR_TRANSITIONAL"
    elif lot.operator_tier == "micro_small" and not is_eutr_legacy:
        deadline = EUDR_MICRO_SMALL_NON_EUTR_DATE
        deadline_rule = "REG2025_2650_MICRO_SMALL_NON_EUTR_2027_06_30"
    else:
        deadline = EUDR_MAIN_APPLICATION_DATE
        deadline_rule = (
            "REG2025_2650_EUTR_TIMBER_NO_SME_DELAY_2026_12_30"
            if (lot.operator_tier == "micro_small" and is_eutr_legacy)
            else "REG2025_2650_MAIN_APPLICATION_2026_12_30"
        )

    if lot.harvest_date > EUDR_DEFORESTATION_CUTOFF and lot.deforestation_free_verified is not True:
        violations.append("EUDR_ART3A_DEFORESTATION_FREE_UNVERIFIED")
    if lot.legally_produced_verified is not True:
        violations.append("EUDR_ART3B_LEGALITY_UNVERIFIED")

    geo_report: Optional[Dict[str, Any]] = None
    if lot.supply_chain_role == "downstream_operator_or_trader":
        if not isinstance(lot.upstream_dds_ref, str) or len(lot.upstream_dds_ref.strip()) < 6:
            violations.append("EUDR_DOWNSTREAM_MISSING_UPSTREAM_DDS_REF")
        else:
            notes.append("Downstream trader relies on upstream DDS reference.")
    elif lot.supply_chain_role == "first_operator":
        if (
            lot.operator_tier == "micro_small"
            and lot.country_risk_tier == "low"
            and isinstance(lot.postal_address_fallback, str)
            and len(lot.postal_address_fallback.strip()) >= 8
            and lot.geojson_geometry is None
        ):
            notes.append("Art. 4a(5) low-risk micro/small postal fallback applied.")
        elif lot.geojson_geometry is None:
            violations.append("EUDR_ART9_1D_MISSING_GEOJSON")
        else:
            geo_report = validate_rfc7946_traces_geometry(lot.geojson_geometry, lot.declared_plot_area_ha)
            if not geo_report["valid"]:
                violations.extend(geo_report["violations"])

    coc_report = audit_coc_mass_balance(
        lot.upstream_verified_input_m3,
        lot.downstream_output_m3,
        lot.process_yield_loss_ratio,
    )
    if not coc_report["passed"]:
        violations.extend(coc_report["violations"])

    uniq_violations = sorted(set(violations))
    return {
        "lot_id": lot.lot_id,
        "hs_code": lot.hs_code,
        "hs4": hs4,
        "hs_description": hs_desc,
        "scientific_name": lot.scientific_name,
        "country_of_production": lot.country_of_production,
        "is_eutr_legacy_timber": is_eutr_legacy,
        "in_eudr_scope": True,
        "applicable_deadline": deadline.isoformat(),
        "deadline_rule": deadline_rule,
        "days_to_deadline": (deadline - as_of).days,
        "decision": "PASS_DDS_READY" if not uniq_violations else "LOCKOUT_NON_COMPLIANT",
        "violations": uniq_violations,
        "notes": notes,
        "geojson_validation": geo_report,
        "coc_mass_balance": coc_report,
        "compliance_cost_usd": str(_q4(lot.compliance_cost_usd)) if cost_valid else None,
    }


def build_dds_bundle(
    operator_eori: str,
    operator_name: str,
    lots: Sequence[DdsTimberLot],
    as_of: date = date(2026, 12, 4),
) -> Dict[str, Any]:
    """Evaluate all lots, build RFC 7946 FeatureCollection, USD rollup, and canonical receipt."""
    seen_ids: set[str] = set()
    batch_violations: List[str] = []
    lot_reports: List[Dict[str, Any]] = []
    geojson_features: List[Dict[str, Any]] = []
    total_input_m3 = Decimal("0.0000")
    total_output_m3 = Decimal("0.0000")
    total_cost_usd = Decimal("0.0000")

    if (isinstance(operator_eori, str) and chr(36) in operator_eori) or (isinstance(operator_name, str) and chr(36) in operator_name):
        batch_violations.append("FORBIDDEN_ASCII36_IN_INPUT")
    if not isinstance(operator_eori, str) or not _EORI_RE.fullmatch(operator_eori.strip()):
        batch_violations.append("INVALID_OPERATOR_EORI")
    if (
        not isinstance(operator_name, str)
        or not operator_name.strip()
        or _XML_INVALID_CTRL_RE.search(operator_name)
        or _has_lone_surrogate(operator_name)
    ):
        batch_violations.append("INVALID_OPERATOR_NAME")

    for lot in lots:
        norm_id = lot.lot_id.strip() if isinstance(lot.lot_id, str) else ""
        if not norm_id or _XML_INVALID_CTRL_RE.search(norm_id):
            batch_violations.append("INVALID_LOT_ID")
        elif norm_id in seen_ids:
            batch_violations.append("DUPLICATE_LOT_ID")
        else:
            seen_ids.add(norm_id)
        rep = evaluate_dds_lot(lot, as_of=as_of)
        lot_reports.append(rep)
        if _is_finite_decimal(lot.upstream_verified_input_m3) and lot.upstream_verified_input_m3 > Decimal("0"):
            total_input_m3 += lot.upstream_verified_input_m3
        if _is_finite_decimal(lot.downstream_output_m3) and lot.downstream_output_m3 > Decimal("0"):
            total_output_m3 += lot.downstream_output_m3
        if _is_finite_decimal(lot.compliance_cost_usd) and lot.compliance_cost_usd >= Decimal("0"):
            total_cost_usd += lot.compliance_cost_usd
        if lot.geojson_geometry is not None and isinstance(lot.geojson_geometry, dict):
            declared_str = (
                str(_q4(lot.declared_plot_area_ha))
                if (_is_finite_decimal(lot.declared_plot_area_ha) and lot.declared_plot_area_ha > Decimal("0"))
                else None
            )
            geojson_features.append({
                "type": "Feature",
                "properties": {
                    "lot_id": lot.lot_id,
                    "hs_code": lot.hs_code,
                    "scientific_name": lot.scientific_name,
                    "country_of_production": lot.country_of_production,
                    "declared_area_ha": declared_str,
                },
                "geometry": lot.geojson_geometry,
            })

    feature_collection = {"type": "FeatureCollection", "features": geojson_features}
    fc_bytes = len(_canonical_json_bytes(feature_collection))
    if fc_bytes > EUDR_MAX_GEOJSON_BYTES:
        batch_violations.append("TRACES_NT_PAYLOAD_EXCEEDS_25MB")

    passed_lots = sum(1 for r in lot_reports if r["decision"] == "PASS_DDS_READY")
    overall_passed = (len(batch_violations) == 0) and (passed_lots == len(lot_reports)) and (len(lot_reports) > 0)

    bundle: Dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "as_of": as_of.isoformat(),
        "operator_eori": operator_eori,
        "operator_name": operator_name,
        "overall_passed": overall_passed,
        "lot_count": len(lot_reports),
        "passed_lot_count": passed_lots,
        "batch_violations": sorted(set(batch_violations)),
        "total_upstream_input_m3": str(_q4(total_input_m3)),
        "total_downstream_output_m3": str(_q4(total_output_m3)),
        "total_compliance_cost_usd": f"{_q4(total_cost_usd)} USD",
        "geojson_payload_bytes": fc_bytes,
        "lots": lot_reports,
        "geojson_feature_collection": feature_collection,
    }
    digest = hashlib.sha256(_canonical_json_bytes(bundle)).hexdigest()
    bundle["canonical_sha256"] = digest
    bundle["canonical_receipt"] = f"TL-EUDR-DDS-V1-{digest[:12].upper()}"
    return bundle


def _assert_xml_safe_text(val: str) -> str:
    if _XML_INVALID_CTRL_RE.search(val) or _has_lone_surrogate(val):
        raise EudrExportError("INVALID_XML_CONTROL_CHAR")
    return val


def export_dds_xml(bundle: Dict[str, Any]) -> str:
    """Serialize a DDS bundle to deterministic TRACES NT-aligned XML."""
    if bundle.get("schema") != SCHEMA_VERSION:
        raise EudrExportError("INVALID_BUNDLE_SCHEMA")
    root = ET.Element(
        "DueDiligenceStatement",
        {
            "schemaVersion": SCHEMA_VERSION,
            "asOf": _assert_xml_safe_text(str(bundle["as_of"])),
            "receipt": _assert_xml_safe_text(str(bundle["canonical_receipt"])),
            "sha256": _assert_xml_safe_text(str(bundle["canonical_sha256"])),
        },
    )
    op = ET.SubElement(root, "Operator")
    ET.SubElement(op, "EORI").text = _assert_xml_safe_text(str(bundle["operator_eori"]))
    ET.SubElement(op, "Name").text = _assert_xml_safe_text(str(bundle["operator_name"]))

    summary = ET.SubElement(root, "Summary")
    ET.SubElement(summary, "OverallPassed").text = "true" if bundle["overall_passed"] else "false"
    ET.SubElement(summary, "LotCount").text = str(bundle["lot_count"])
    ET.SubElement(summary, "TotalUpstreamInputM3").text = str(bundle["total_upstream_input_m3"])
    ET.SubElement(summary, "TotalDownstreamOutputM3").text = str(bundle["total_downstream_output_m3"])
    ET.SubElement(summary, "TotalComplianceCostUSD").text = _assert_xml_safe_text(str(bundle["total_compliance_cost_usd"]))

    lots_el = ET.SubElement(root, "TimberLots")
    for lot in bundle["lots"]:
        l_el = ET.SubElement(
            lots_el,
            "Lot",
            {
                "id": _assert_xml_safe_text(str(lot["lot_id"])),
                "decision": _assert_xml_safe_text(str(lot["decision"])),
            },
        )
        ET.SubElement(l_el, "HSCode").text = _assert_xml_safe_text(str(lot.get("hs_code", "")))
        ET.SubElement(l_el, "ScientificName").text = _assert_xml_safe_text(str(lot.get("scientific_name", "")))
        ET.SubElement(l_el, "CountryOfProduction").text = _assert_xml_safe_text(str(lot.get("country_of_production", "")))
        ET.SubElement(l_el, "ApplicableDeadline").text = _assert_xml_safe_text(str(lot.get("applicable_deadline", "")))
        v_el = ET.SubElement(l_el, "Violations")
        for code in lot.get("violations", []):
            ET.SubElement(v_el, "Violation").text = _assert_xml_safe_text(str(code))

    xml_str = ET.tostring(root, encoding="unicode", xml_declaration=True)
    if chr(36) in xml_str:
        raise EudrExportError("FORBIDDEN_ASCII36_IN_XML")
    return xml_str


def _read_xml_file_safe(path: Path, max_bytes: int = MAX_XML_BYTES) -> str:
    """Non-blocking regular-file reader rejecting POSIX FIFOs, devices, and oversized XML."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise EudrExportError(f"XML_FILE_OPEN_ERROR:{exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise EudrExportError("XML_FILE_NOT_REGULAR_FILE")
        if st.st_size > max_bytes:
            raise EudrExportError("XML_PAYLOAD_EXCEEDS_2MB")
        chunks: List[bytes] = []
        total = 0
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            total += len(block)
            if total > max_bytes:
                raise EudrExportError("XML_PAYLOAD_EXCEEDS_2MB")
            chunks.append(block)
    finally:
        os.close(fd)
    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EudrExportError(f"XML_UTF8_DECODE_ERROR:{exc}") from exc


def verify_dds_xml(xml_text: str) -> Dict[str, Any]:
    """XXE/DTD/PI-hardened structural & integrity verifier for Tahta Lab EUDR DDS XML."""
    reasons: List[str] = []
    if not isinstance(xml_text, str):
        return {"valid": False, "reasons": ["XML_INVALID_TYPE"]}
    if _has_lone_surrogate(xml_text):
        return {"valid": False, "reasons": ["INVALID_UTF16_SURROGATE"]}
    raw_bytes = xml_text.encode("utf-8")
    if len(raw_bytes) > MAX_XML_BYTES:
        return {"valid": False, "reasons": ["XML_PAYLOAD_EXCEEDS_2MB"]}
    if _XML_INVALID_CTRL_RE.search(xml_text):
        reasons.append("INVALID_XML_CONTROL_CHAR")
    if _XML_FORBIDDEN_RE.search(xml_text):
        reasons.append("XML_SECURITY_XXE_REJECTED")
    if _XML_PI_RE.search(xml_text):
        reasons.append("XML_PROCESSING_INSTRUCTION_REJECTED")
    if chr(36) in xml_text:
        reasons.append("FORBIDDEN_ASCII36_IN_XML")
    if reasons:
        return {"valid": False, "reasons": sorted(set(reasons))}

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        return {"valid": False, "reasons": [f"XML_PARSE_ERROR:{exc}"]}

    if root.tag != "DueDiligenceStatement":
        reasons.append("UNEXPECTED_ROOT_TAG")
    if root.attrib.get("schemaVersion") != SCHEMA_VERSION:
        reasons.append("UNEXPECTED_SCHEMA_VERSION")
    as_of_raw = root.attrib.get("asOf", "")
    try:
        date.fromisoformat(as_of_raw)
    except ValueError:
        reasons.append("INVALID_OR_MISSING_AS_OF_DATE")
    receipt = root.attrib.get("receipt", "")
    sha = root.attrib.get("sha256", "")
    if not _RECEIPT_RE.fullmatch(receipt) or not _HEX64_RE.fullmatch(sha):
        reasons.append("INVALID_RECEIPT_OR_SHA256")
    elif not sha.startswith(receipt.replace("TL-EUDR-DDS-V1-", "").lower()):
        reasons.append("RECEIPT_SHA256_MISMATCH")

    child_counts: Dict[str, int] = {}
    for child in list(root):
        if child.tag not in _ALLOWED_DDS_CHILDREN:
            reasons.append(f"XML_SMUGGLED_CHILD:DueDiligenceStatement:{child.tag}")
        else:
            child_counts[child.tag] = child_counts.get(child.tag, 0) + 1
    for req_tag in sorted(_ALLOWED_DDS_CHILDREN):
        cnt = child_counts.get(req_tag, 0)
        if cnt == 0:
            reasons.append(f"MISSING_REQUIRED_NODE:{req_tag}")
        elif cnt > 1:
            reasons.append(f"DUPLICATE_REQUIRED_NODE:{req_tag}")
    lots_node = root.find("TimberLots")
    lot_nodes = list(lots_node.findall("Lot")) if lots_node is not None else []
    if not lot_nodes:
        reasons.append("NO_TIMBER_LOTS_IN_XML")

    return {
        "valid": len(reasons) == 0,
        "receipt": receipt,
        "sha256": sha,
        "lot_count": len(lot_nodes),
        "reasons": sorted(set(reasons)),
    }


def export_sarif_report(bundle: Dict[str, Any]) -> Dict[str, Any]:
    """Export OASIS SARIF 2.1.0 report (zero ASCII-36, sanitized URIs, uses schemaUri key)."""
    results: List[Dict[str, Any]] = []
    seen_rules: set[str] = set()

    for code in bundle.get("batch_violations", []):
        seen_rules.add(code)
        results.append({
            "ruleId": code,
            "level": "error",
            "message": {"text": RULE_DESCRIPTIONS.get(code, code)},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "dds_batch.json"}}}],
        })

    for lot in bundle.get("lots", []):
        safe_seg = _sanitize_sarif_uri_segment(lot.get("lot_id"))
        for code in lot.get("violations", []):
            seen_rules.add(code)
            results.append({
                "ruleId": code,
                "level": "error",
                "message": {"text": f"Lot {safe_seg}: {RULE_DESCRIPTIONS.get(code, code)}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f"lots/{safe_seg}.json"}}}],
            })

    rules = [
        {"id": rid, "shortDescription": {"text": RULE_DESCRIPTIONS.get(rid, rid)}}
        for rid in sorted(seen_rules)
    ]
    sarif_obj = {
        "schemaUri": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "tahtalab-eudr-dds",
                        "version": PACKAGE_VERSION,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "canonical_receipt": bundle.get("canonical_receipt"),
                    "overall_passed": bundle.get("overall_passed"),
                },
            }
        ],
    }
    if chr(36).encode("ascii") in _canonical_json_bytes(sarif_obj):
        raise EudrExportError("FORBIDDEN_ASCII36_IN_SARIF")
    return sarif_obj


def build_reference_sample_lots() -> List[DdsTimberLot]:
    """Two fully compliant reference lots (5.5 ha CCW Oak Polygon + 2.2 ha Walnut Point)."""
    oak_ccw_polygon = {
        "type": "Polygon",
        "coordinates": [[
            ["31.608000", "40.735000"],
            ["31.610786", "40.735000"],
            ["31.610786", "40.737113"],
            ["31.608000", "40.737113"],
            ["31.608000", "40.735000"],
        ]],
    }
    return [
        DdsTimberLot(
            lot_id="TL-DDS-2026-OAK-01",
            hs_code="9403.60",
            scientific_name="Quercus robur",
            country_of_production="TR",
            harvest_date=date(2025, 11, 15),
            market_placement_date=date(2026, 12, 30),
            operator_tier="micro_small",
            supply_chain_role="first_operator",
            country_risk_tier="standard",
            deforestation_free_verified=True,
            legally_produced_verified=True,
            declared_plot_area_ha=Decimal("5.5000"),
            upstream_verified_input_m3=Decimal("12.5000"),
            downstream_output_m3=Decimal("10.2000"),
            process_yield_loss_ratio=Decimal("0.1500"),
            compliance_cost_usd=Decimal("120.0000"),
            geojson_geometry=oak_ccw_polygon,
        ),
        DdsTimberLot(
            lot_id="TL-DDS-2026-WALNUT-02",
            hs_code="4407.99",
            scientific_name="Juglans regia",
            country_of_production="TR",
            harvest_date=date(2026, 2, 10),
            market_placement_date=date(2026, 12, 30),
            operator_tier="micro_small",
            supply_chain_role="first_operator",
            country_risk_tier="standard",
            deforestation_free_verified=True,
            legally_produced_verified=True,
            declared_plot_area_ha=Decimal("2.2000"),
            upstream_verified_input_m3=Decimal("6.0000"),
            downstream_output_m3=Decimal("5.1000"),
            process_yield_loss_ratio=Decimal("0.1200"),
            compliance_cost_usd=Decimal("75.0000"),
            geojson_geometry={"type": "Point", "coordinates": ["29.061234", "40.182654"]},
        ),
    ]


def run_self_test() -> Dict[str, Any]:
    bundle = build_dds_bundle(
        operator_eori="DE123456789012345",
        operator_name="Tahta Lab Solid Timber Craft",
        lots=build_reference_sample_lots(),
    )
    xml_out = export_dds_xml(bundle)
    xml_check = verify_dds_xml(xml_out)
    sarif_out = export_sarif_report(bundle)
    if bundle["overall_passed"] is not True:
        raise EudrExportError("SELF_TEST_BUNDLE_FAILED")
    if xml_check["valid"] is not True:
        raise EudrExportError("SELF_TEST_XML_FAILED")
    if len(sarif_out["runs"][0]["results"]) != 0:
        raise EudrExportError("SELF_TEST_SARIF_FAILED")
    return {
        "self_test_passed": True,
        "package_version": PACKAGE_VERSION,
        "schema": SCHEMA_VERSION,
        "canonical_receipt": bundle["canonical_receipt"],
        "canonical_sha256": bundle["canonical_sha256"],
        "lot_count": bundle["lot_count"],
        "total_compliance_cost_usd": bundle["total_compliance_cost_usd"],
        "xml_bytes": len(xml_out.encode("utf-8")),
        "sarif_findings": len(sarif_out["runs"][0]["results"]),
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Tahta Lab EUDR DDS Exporter & Verifier CLI")
    parser.add_argument("--self-test", action="store_true", help="Run deterministic self-test")
    parser.add_argument("--export-sample", action="store_true", help="Export reference DDS sample")
    parser.add_argument("--format", choices=("json", "xml", "sarif", "geojson"), default="json")
    parser.add_argument("--verify-xml", type=str, default=None, help="Verify a DDS XML file")
    args = parser.parse_args(argv)

    if args.verify_xml:
        try:
            xml_text = _read_xml_file_safe(Path(args.verify_xml))
        except EudrExportError as exc:
            err_out = json.dumps({"valid": False, "reasons": [str(exc)]}, indent=2, ensure_ascii=True, allow_nan=False)
            if chr(36) in err_out:
                raise EudrExportError("FORBIDDEN_ASCII36_IN_OUTPUT")
            print(err_out)
            return 1
        res = verify_dds_xml(xml_text)
        ver_out = json.dumps(res, indent=2, ensure_ascii=True, allow_nan=False)
        if chr(36) in ver_out:
            raise EudrExportError("FORBIDDEN_ASCII36_IN_OUTPUT")
        print(ver_out)
        return 0 if res["valid"] else 1

    if args.export_sample:
        bundle = build_dds_bundle(
            operator_eori="DE123456789012345",
            operator_name="Tahta Lab Solid Timber Craft",
            lots=build_reference_sample_lots(),
        )
        if args.format == "xml":
            out_str = export_dds_xml(bundle)
        elif args.format == "sarif":
            out_str = json.dumps(export_sarif_report(bundle), indent=2, ensure_ascii=True, allow_nan=False)
        elif args.format == "geojson":
            out_str = json.dumps(bundle["geojson_feature_collection"], indent=2, ensure_ascii=True, allow_nan=False)
        else:
            out_str = json.dumps(bundle, indent=2, ensure_ascii=True, allow_nan=False)
        if chr(36) in out_str:
            raise EudrExportError("FORBIDDEN_ASCII36_IN_OUTPUT")
        print(out_str)
        return 0

    res = run_self_test()
    rendered = json.dumps(res, indent=2, ensure_ascii=True, allow_nan=False)
    if chr(36) in rendered:
        raise EudrExportError("FORBIDDEN_ASCII36_IN_OUTPUT")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

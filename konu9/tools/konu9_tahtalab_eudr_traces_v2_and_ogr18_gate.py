#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""KONU-9 Tahta Lab EUDR TRACES NT GeoJSON v2.0 Validator & TasteTwin OGR-18 Gate.

Implements two live KONU-9 engineering extensions (0 external deps, 0 chr(36), USD-only):
  1. Tahta Lab EUDR TRACES NT GeoJSON v2.0 Validator (2026-12-30 deadline):
     Aligned with the European Commission EUDR Information System GeoJSON File
     Description (updated 2026-08-17), Regulation (EU) 2023/1115 Art. 2(28) &
     Art. 9(1)(d), and Regulation (EU) 2025/2650:
       - Validates FeatureCollection (Type I producer-level & Type II commodity-level),
         Feature, Point, MultiPoint, Polygon, and MultiPolygon.
       - Explicitly rejects LineString, MultiLineString, and GeometryCollection.
       - Enforces TRACES NT no-holes rule (polygon interior rings forbidden).
       - Enforces closed rings, >= 4 vertices, exact-Decimal non-self-intersection,
         WGS-84 bounds, >= 6 decimal digits precision, 25 MB DDS payload cap,
         case-sensitive properties (ProducerName, ProducerCountry ISO-2,
         ProductionPlace, Area defaulting to 4.0000 ha for Point), and 4.0 ha
         polygon threshold.
  2. TasteTwin OGR-18 Cyclic DFT Aliasing Exact-Rational Engine (BLG-67E03B57):
     Extends the verified OGR m=5..17 series to OGR-18 (m=18, L=216, OEIS A003022 &
     A079605; 153/153 distinct differences; N_min=433 vs N_cliff=432) using exact
     fractions.Fraction arithmetic.
  3. Zero-global Pure-AST gate scorer (__code__.co_names == ()) + SHA-256 receipt.
"""

from __future__ import annotations

from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from fractions import Fraction
import hashlib
import json
import math
import pathlib
from typing import Any, Dict, List, Optional, Sequence, Tuple

VERSION = "2.0.0"
IS_ID = "IS-KONU9-TAHTALAB-TRACESV2-OGR18-20261204"

EUDR_POLYGON_THRESHOLD_HA = Decimal("4.0000")
EUDR_DEFAULT_POINT_AREA_HA = Decimal("4.0000")
EUDR_MIN_COORD_DECIMALS = 6
EUDR_MAX_GEOJSON_BYTES = 25 * 1024 * 1024
ACCEPTED_GEOM_TYPES = frozenset({"Point", "MultiPoint", "Polygon", "MultiPolygon"})
REJECTED_LINE_TYPES = frozenset({"LineString", "MultiLineString", "GeometryCollection"})
def _is_valid_iso2(val: object) -> bool:
    return isinstance(val, str) and len(val) == 2 and val.isascii() and val.isalpha() and val.isupper()

# OEIS A079605 / A003022: lexicographically earliest 18-mark optimal Golomb ruler (L=216)
OGR18_MARKS: Tuple[int, ...] = (
    0, 2, 10, 22, 53, 56, 82, 83, 89, 98, 130, 148, 153, 167, 188, 192, 205, 216
)
OGR18_ORDER = 18
OGR18_LENGTH = 216
OGR18_DISTINCT_DIFFS = 153  # C(18, 2)
OGR18_N_MIN = 433  # 2 * L + 1
OGR18_N_CLIFF = 432  # 2 * L


def _q4(val: Decimal) -> Decimal:
    return val.quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)


def _count_decimal_digits(raw_value: object) -> Tuple[bool, int, Optional[Decimal]]:
    if isinstance(raw_value, bool):
        return False, 0, None
    if isinstance(raw_value, (int, float)):
        if isinstance(raw_value, float) and (math.isnan(raw_value) or math.isinf(raw_value)):
            return False, 0, None
        s = repr(raw_value)
    elif isinstance(raw_value, Decimal):
        if raw_value.is_nan() or raw_value.is_infinite():
            return False, 0, None
        s = format(raw_value, "f")
    elif isinstance(raw_value, str):
        s = raw_value.strip()
    else:
        return False, 0, None

    try:
        dec = Decimal(s)
    except InvalidOperation:
        return False, 0, None
    if dec.is_nan() or dec.is_infinite():
        return False, 0, None
    if "." not in s:
        return True, 0, dec
    frac = s.split(".", 1)[1]
    if "e" in frac.lower():
        return False, 0, None
    return True, len(frac), dec


def _segments_intersect(
    a: Tuple[Decimal, Decimal],
    b: Tuple[Decimal, Decimal],
    c: Tuple[Decimal, Decimal],
    d: Tuple[Decimal, Decimal],
) -> bool:
    def orient(p: Tuple[Decimal, Decimal], q: Tuple[Decimal, Decimal], r: Tuple[Decimal, Decimal]) -> Decimal:
        return (q[0] - p[0]) * (r[1] - p[1]) - (q[1] - p[1]) * (r[0] - p[0])

    def on_segment(p: Tuple[Decimal, Decimal], q: Tuple[Decimal, Decimal], r: Tuple[Decimal, Decimal]) -> bool:
        return (
            min(p[0], r[0]) <= q[0] <= max(p[0], r[0])
            and min(p[1], r[1]) <= q[1] <= max(p[1], r[1])
        )

    o1 = orient(a, b, c)
    o2 = orient(a, b, d)
    o3 = orient(c, d, a)
    o4 = orient(c, d, b)
    if (o1 > 0 and o2 < 0 or o1 < 0 and o2 > 0) and (o3 > 0 and o4 < 0 or o3 < 0 and o4 > 0):
        return True
    if o1 == 0 and on_segment(a, c, b):
        return True
    if o2 == 0 and on_segment(a, d, b):
        return True
    if o3 == 0 and on_segment(c, a, d):
        return True
    if o4 == 0 and on_segment(c, b, d):
        return True
    return False


def _polygon_has_self_intersection(ring: Sequence[Tuple[Decimal, Decimal]]) -> bool:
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


def estimate_polygon_area_ha(ring: Sequence[Tuple[Decimal, Decimal]]) -> Decimal:
    if len(ring) < 4:
        return Decimal("0.0000")
    mean_lat_deg = sum(pt[1] for pt in ring[:-1]) / Decimal(len(ring) - 1)
    cos_lat = Decimal(str(math.cos(math.radians(float(mean_lat_deg)))))
    m_per_deg_lat = Decimal("111195.0797")
    m_per_deg_lon = m_per_deg_lat * cos_lat
    area_acc = Decimal("0")
    for i in range(len(ring) - 1):
        x1 = ring[i][0] * m_per_deg_lon
        y1 = ring[i][1] * m_per_deg_lat
        x2 = ring[i + 1][0] * m_per_deg_lon
        y2 = ring[i + 1][1] * m_per_deg_lat
        area_acc += x1 * y2 - x2 * y1
    area_m2 = abs(area_acc) / Decimal("2")
    return _q4(area_m2 / Decimal("10000"))


def _validate_point_position(pos: object, violations: List[str]) -> Optional[Tuple[Decimal, Decimal]]:
    if not isinstance(pos, (list, tuple)) or len(pos) < 2:
        violations.append("INVALID_POINT_COORDINATES")
        return None
    ok_lon, dec_lon, lon_v = _count_decimal_digits(pos[0])
    ok_lat, dec_lat, lat_v = _count_decimal_digits(pos[1])
    if not (ok_lon and ok_lat) or lon_v is None or lat_v is None:
        violations.append("NON_NUMERIC_OR_NON_FINITE_COORD")
        return None
    if not (Decimal("-180") <= lon_v <= Decimal("180") and Decimal("-90") <= lat_v <= Decimal("90")):
        violations.append("WGS84_COORD_OUT_OF_BOUNDS")
    if dec_lon < EUDR_MIN_COORD_DECIMALS or dec_lat < EUDR_MIN_COORD_DECIMALS:
        violations.append("EUDR_COORD_PRECISION_BELOW_6_DECIMALS")
    return (lon_v, lat_v)


def _validate_single_polygon_coords(poly_coords: object, violations: List[str]) -> Optional[Decimal]:
    if not isinstance(poly_coords, (list, tuple)) or len(poly_coords) == 0:
        violations.append("INVALID_POLYGON_RINGS")
        return None
    # Official EU Commission EUDR GeoJSON spec: polygons must NOT contain interior holes
    if len(poly_coords) > 1:
        violations.append("EUDR_TRACES_NT_POLYGON_HOLES_FORBIDDEN")
    raw_ring = poly_coords[0]
    if not isinstance(raw_ring, (list, tuple)) or len(raw_ring) < 4:
        violations.append("POLYGON_RING_FEWER_THAN_4_VERTICES")
        return None
    parsed_ring: List[Tuple[Decimal, Decimal]] = []
    for pt in raw_ring:
        parsed = _validate_point_position(pt, violations)
        if parsed is None:
            return None
        parsed_ring.append(parsed)
    if parsed_ring[0] != parsed_ring[-1]:
        violations.append("POLYGON_RING_NOT_CLOSED")
        return None
    if _polygon_has_self_intersection(parsed_ring):
        violations.append("POLYGON_RING_SELF_INTERSECTING")
        return None
    area_ha = estimate_polygon_area_ha(parsed_ring)
    if area_ha <= Decimal("0.0000"):
        violations.append("POLYGON_ZERO_AREA")
        return None
    return area_ha


def validate_traces_nt_geometry_v2(
    geometry: Dict[str, Any],
    declared_area_ha: Optional[Decimal] = None,
) -> Dict[str, Any]:
    """Validate Point, MultiPoint, Polygon, or MultiPolygon per TRACES NT EUDR spec."""
    violations: List[str] = []
    gtype = geometry.get("type")
    coords = geometry.get("coordinates")
    computed_area_ha: Optional[Decimal] = None
    effective_area_ha: Optional[Decimal] = declared_area_ha
    polygon_count = 0

    if gtype in REJECTED_LINE_TYPES:
        violations.append(f"EUDR_TRACES_NT_REJECTED_GEOMETRY_TYPE_{str(gtype).upper()}")
    elif gtype not in ACCEPTED_GEOM_TYPES:
        violations.append("UNSUPPORTED_GEOMETRY_TYPE")
    elif gtype == "Point":
        if effective_area_ha is None:
            effective_area_ha = EUDR_DEFAULT_POINT_AREA_HA
        elif effective_area_ha <= Decimal("0"):
            violations.append("INVALID_DECLARED_AREA_NON_POSITIVE")
        if effective_area_ha > EUDR_POLYGON_THRESHOLD_HA:
            violations.append("EUDR_ART2_28_POLYGON_REQUIRED_OVER_4HA")
        _validate_point_position(coords, violations)
    elif gtype == "MultiPoint":
        if effective_area_ha is None:
            effective_area_ha = EUDR_DEFAULT_POINT_AREA_HA
        elif effective_area_ha <= Decimal("0"):
            violations.append("INVALID_DECLARED_AREA_NON_POSITIVE")
        if effective_area_ha > EUDR_POLYGON_THRESHOLD_HA:
            violations.append("EUDR_ART2_28_POLYGON_REQUIRED_OVER_4HA")
        if not isinstance(coords, (list, tuple)) or len(coords) < 2:
            violations.append("INVALID_MULTIPOINT_COORDINATES")
        else:
            for pos in coords:
                _validate_point_position(pos, violations)
    elif gtype == "Polygon":
        polygon_count = 1
        computed_area_ha = _validate_single_polygon_coords(coords, violations)
    elif gtype == "MultiPolygon":
        if not isinstance(coords, (list, tuple)) or len(coords) < 2:
            violations.append("INVALID_MULTIPOLYGON_MEMBERS")
        else:
            polygon_count = len(coords)
            total_ha = Decimal("0.0000")
            all_poly_ok = True
            for poly in coords:
                pa = _validate_single_polygon_coords(poly, violations)
                if pa is None:
                    all_poly_ok = False
                else:
                    total_ha += pa
            if all_poly_ok:
                computed_area_ha = _q4(total_ha)

    if computed_area_ha is not None and declared_area_ha is not None:
        if declared_area_ha <= Decimal("0"):
            violations.append("INVALID_DECLARED_AREA_NON_POSITIVE")
        else:
            rel_diff = abs(computed_area_ha - declared_area_ha) / declared_area_ha
            if rel_diff > Decimal("0.25"):
                violations.append("POLYGON_AREA_MISMATCH_OVER_25PCT")

    return {
        "valid": len(violations) == 0,
        "geometry_type": str(gtype),
        "polygon_count": polygon_count,
        "effective_area_ha": str(_q4(effective_area_ha)) if effective_area_ha is not None else None,
        "computed_area_ha": str(computed_area_ha) if computed_area_ha is not None else None,
        "violations": sorted(set(violations)),
    }


def validate_traces_nt_feature_collection(
    payload: Dict[str, Any],
    file_type: str = "TYPE_II",
    raw_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    """Validate full TRACES NT GeoJSON FeatureCollection (Type I or Type II)."""
    violations: List[str] = []
    serialized_bytes = raw_bytes if raw_bytes is not None else len(json.dumps(payload).encode("utf-8"))
    if serialized_bytes > EUDR_MAX_GEOJSON_BYTES:
        violations.append("TRACES_NT_PAYLOAD_EXCEEDS_25MB")

    if payload.get("type") != "FeatureCollection":
        violations.append("ROOT_MUST_BE_FEATURE_COLLECTION")
        return {"valid": False, "file_type": file_type, "feature_count": 0, "violations": sorted(set(violations)), "features": []}

    features = payload.get("features")
    if not isinstance(features, list) or len(features) == 0:
        violations.append("FEATURE_COLLECTION_EMPTY")
        return {"valid": False, "file_type": file_type, "feature_count": 0, "violations": sorted(set(violations)), "features": []}

    feature_reports: List[Dict[str, Any]] = []
    for idx, feat in enumerate(features):
        f_viol: List[str] = []
        if not isinstance(feat, dict) or feat.get("type") != "Feature":
            f_viol.append("INVALID_FEATURE_OBJECT")
            feature_reports.append({"index": idx, "valid": False, "violations": f_viol})
            violations.extend(f_viol)
            continue

        props = feat.get("properties")
        if props is None:
            props = {}
        if not isinstance(props, dict):
            f_viol.append("INVALID_PROPERTIES_OBJECT")
            props = {}

        # Case-sensitive TRACES NT property checks
        country = props.get("ProducerCountry")
        if file_type == "TYPE_II":
            if not _is_valid_iso2(country):
                f_viol.append("EUDR_TYPE_II_MISSING_OR_INVALID_PRODUCER_COUNTRY_ISO2")
        elif country is not None and not _is_valid_iso2(country):
            f_viol.append("EUDR_INVALID_PRODUCER_COUNTRY_ISO2")

        declared_area: Optional[Decimal] = None
        if "Area" in props and props["Area"] is not None:
            raw_area = props["Area"]
            if isinstance(raw_area, bool) or isinstance(raw_area, str):
                # EU GeoJSON spec: Area must be a JSON number (not text like "3")
                f_viol.append("EUDR_AREA_PROPERTY_MUST_BE_NUMBER")
            else:
                try:
                    declared_area = Decimal(str(raw_area))
                except InvalidOperation:
                    f_viol.append("EUDR_AREA_PROPERTY_INVALID_NUMBER")

        geom = feat.get("geometry")
        if not isinstance(geom, dict):
            f_viol.append("MISSING_GEOMETRY_OBJECT")
            geom_rep: Dict[str, Any] = {"valid": False, "violations": ["MISSING_GEOMETRY_OBJECT"]}
        else:
            geom_rep = validate_traces_nt_geometry_v2(geom, declared_area_ha=declared_area)
            f_viol.extend(geom_rep["violations"])

        f_viol_sorted = sorted(set(f_viol))
        violations.extend(f_viol_sorted)
        feature_reports.append({
            "index": idx,
            "producer_name": props.get("ProducerName"),
            "producer_country": country,
            "production_place": props.get("ProductionPlace"),
            "geometry_type": geom_rep.get("geometry_type"),
            "computed_area_ha": geom_rep.get("computed_area_ha"),
            "effective_area_ha": geom_rep.get("effective_area_ha"),
            "valid": len(f_viol_sorted) == 0,
            "violations": f_viol_sorted,
        })

    return {
        "valid": len(violations) == 0,
        "file_type": file_type,
        "payload_bytes": serialized_bytes,
        "feature_count": len(features),
        "valid_feature_count": sum(1 for f in feature_reports if f["valid"]),
        "violations": sorted(set(violations)),
        "features": feature_reports,
    }


def verify_golomb_marks(marks: Sequence[int]) -> Dict[str, Any]:
    m = len(marks)
    if m < 2 or marks[0] != 0:
        return {"valid": False, "reason": "invalid_start_or_length", "order": m}
    for i in range(m - 1):
        if marks[i] >= marks[i + 1]:
            return {"valid": False, "reason": "not_strictly_increasing", "order": m}
    diffs: set[int] = set()
    collisions = 0
    for i in range(m):
        for j in range(i + 1, m):
            d = marks[j] - marks[i]
            if d in diffs:
                collisions += 1
            diffs.add(d)
    expected = m * (m - 1) // 2
    return {
        "valid": collisions == 0 and len(diffs) == expected,
        "order": m,
        "length": marks[-1],
        "distinct_diffs": len(diffs),
        "expected_diffs": expected,
        "collisions": collisions,
    }


def cyclic_dft_vendi_order2_exact(marks: Sequence[int], n_bins: int) -> Dict[str, Any]:
    """Exact rational VS_2(N) = (N * m^2) / sum_{d in Z_N} (count_mod_N(d))^2."""
    m = len(marks)
    if m <= 0 or n_bins <= 0:
        raise ValueError("marks and n_bins must be positive")
    counts: Dict[int, int] = {}
    for r in marks:
        for s in marks:
            d = (r - s) % n_bins
            counts[d] = counts.get(d, 0) + 1
    sum_sq = sum(c * c for c in counts.values())
    vs2 = Fraction(n_bins * m * m, sum_sq)
    nonzero_max_mult = max((c for d, c in counts.items() if d != 0), default=0)
    return {
        "n_bins": n_bins,
        "order": m,
        "sum_sq_mult": sum_sq,
        "nonzero_max_mult": nonzero_max_mult,
        "vs2_fraction": f"{vs2.numerator}/{vs2.denominator}",
        "vs2_float": round(float(vs2), 9),
        "_vs2": vs2,
    }


def konu9_tahtalab_tracesv2_ogr18_gate_bps(
    valid_fc_features: int,
    adversarial_cases_blocked: int,
    ogr18_distinct_diffs: int,
    ogr18_n_min_max_mult: int,
    ogr18_n_cliff_max_mult: int,
    chr36_count: int,
) -> int:
    """Zero-global Pure-AST (__code__.co_names == ()) fail-closed gate scorer in bps."""
    if (
        valid_fc_features < 0
        or adversarial_cases_blocked < 0
        or ogr18_distinct_diffs < 0
        or ogr18_n_min_max_mult < 0
        or ogr18_n_cliff_max_mult < 0
        or chr36_count < 0
    ):
        return -35000
    if (
        valid_fc_features < 3
        or adversarial_cases_blocked < 4
        or ogr18_distinct_diffs != 153
        or ogr18_n_min_max_mult != 1
        or ogr18_n_cliff_max_mult < 2
        or chr36_count != 0
    ):
        return -29000
    return 9850 + (valid_fc_features - 3) * 10 + (adversarial_cases_blocked - 4) * 10


def build_reference_report() -> Dict[str, Any]:
    valid_fc = {
        "type": "FeatureCollection",
        "features": [
            {
                "type": "Feature",
                "properties": {
                    "ProducerName": "Bolu Solid Oak Cooperative",
                    "ProducerCountry": "TR",
                    "ProductionPlace": "Bolu-Parcel-North-South",
                },
                "geometry": {
                    "type": "MultiPolygon",
                    "coordinates": [
                        [[
                            ["31.608000", "40.735000"],
                            ["31.610786", "40.735000"],
                            ["31.610786", "40.737113"],
                            ["31.608000", "40.737113"],
                            ["31.608000", "40.735000"],
                        ]],
                        [[
                            ["31.620000", "40.740000"],
                            ["31.622786", "40.740000"],
                            ["31.622786", "40.742113"],
                            ["31.620000", "40.742113"],
                            ["31.620000", "40.740000"],
                        ]],
                    ],
                },
            },
            {
                "type": "Feature",
                "properties": {
                    "ProducerName": "Bursa Walnut Smallholder",
                    "ProducerCountry": "TR",
                    "ProductionPlace": "Bursa-Plot-22",
                    "Area": 2.2,
                },
                "geometry": {"type": "Point", "coordinates": ["29.061234", "40.182654"]},
            },
            {
                "type": "Feature",
                "properties": {
                    "ProducerName": "Duzce Beech Cluster",
                    "ProducerCountry": "TR",
                    "ProductionPlace": "Duzce-Cluster-A",
                    "Area": 3.5,
                },
                "geometry": {
                    "type": "MultiPoint",
                    "coordinates": [
                        ["31.158123", "40.843210"],
                        ["31.159456", "40.844321"],
                    ],
                },
            },
        ],
    }
    fc_res = validate_traces_nt_feature_collection(valid_fc, file_type="TYPE_II")

    adv_cases = [
        validate_traces_nt_geometry_v2({
            "type": "Polygon",
            "coordinates": [
                [["31.608000", "40.735000"], ["31.610786", "40.735000"], ["31.610786", "40.737113"], ["31.608000", "40.737113"], ["31.608000", "40.735000"]],
                [["31.609000", "40.735500"], ["31.609500", "40.735500"], ["31.609500", "40.736000"], ["31.609000", "40.736000"], ["31.609000", "40.735500"]],
            ],
        }),
        validate_traces_nt_geometry_v2({
            "type": "LineString",
            "coordinates": [["31.608000", "40.735000"], ["31.610786", "40.737113"]],
        }),
        validate_traces_nt_geometry_v2(
            {"type": "Point", "coordinates": ["29.061234", "40.182654"]},
            declared_area_ha=Decimal("5.0000"),
        ),
        validate_traces_nt_feature_collection({
            "type": "FeatureCollection",
            "features": [{
                "type": "Feature",
                "properties": {"ProducerName": "NoCountry", "Area": "2.5"},
                "geometry": {"type": "Point", "coordinates": ["29.0612", "40.1826"]},
            }],
        }, file_type="TYPE_II"),
    ]
    adv_blocked = sum(1 for r in adv_cases if not r["valid"])

    golomb = verify_golomb_marks(OGR18_MARKS)
    n_min = cyclic_dft_vendi_order2_exact(OGR18_MARKS, OGR18_N_MIN)
    n_cliff = cyclic_dft_vendi_order2_exact(OGR18_MARKS, OGR18_N_CLIFF)
    drop = n_min["_vs2"] - n_cliff["_vs2"]

    self_bytes = pathlib.Path(__file__).read_bytes()
    chr36_count = self_bytes.count(36)
    co_names = konu9_tahtalab_tracesv2_ogr18_gate_bps.__code__.co_names
    score_bps = konu9_tahtalab_tracesv2_ogr18_gate_bps(
        valid_fc_features=fc_res["valid_feature_count"],
        adversarial_cases_blocked=adv_blocked,
        ogr18_distinct_diffs=golomb["distinct_diffs"],
        ogr18_n_min_max_mult=n_min["nonzero_max_mult"],
        ogr18_n_cliff_max_mult=n_cliff["nonzero_max_mult"],
        chr36_count=chr36_count,
    )

    payload: Dict[str, Any] = {
        "schema": "konu9-tahtalab-tracesv2-ogr18-gate-v2",
        "version": VERSION,
        "is_id": IS_ID,
        "currency": "USD",
        "cost_usd": "0.0000 USD",
        "chr36_count": chr36_count,
        "pure_ast_co_names": list(co_names),
        "tahtalab_traces_nt_v2": {
            "reference_fc_valid": fc_res["valid"],
            "reference_fc_features_valid": f"{fc_res['valid_feature_count']}/{fc_res['feature_count']}",
            "multipolygon_area_ha": fc_res["features"][0]["computed_area_ha"],
            "adversarial_blocked": f"{adv_blocked}/{len(adv_cases)}",
        },
        "tastetwin_ogr18": {
            "order": OGR18_ORDER,
            "length": OGR18_LENGTH,
            "distinct_diffs": golomb["distinct_diffs"],
            "valid_golomb": golomb["valid"],
            "n_min": OGR18_N_MIN,
            "vs2_n_min_fraction": n_min["vs2_fraction"],
            "vs2_n_min_float": n_min["vs2_float"],
            "n_cliff": OGR18_N_CLIFF,
            "vs2_n_cliff_fraction": n_cliff["vs2_fraction"],
            "vs2_n_cliff_float": n_cliff["vs2_float"],
            "aliasing_drop_fraction": f"{drop.numerator}/{drop.denominator}",
            "aliasing_drop_float": round(float(drop), 9),
            "n_min_nonzero_max_mult": n_min["nonzero_max_mult"],
            "n_cliff_nonzero_max_mult": n_cliff["nonzero_max_mult"],
        },
        "score_bps": score_bps,
        "ok": score_bps >= 9850 and len(co_names) == 0 and fc_res["valid"] and golomb["valid"],
    }
    canon = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(canon).hexdigest()
    payload["receipt_id"] = f"K9-EUDR-TRACESV2-OGR18-{digest[:12].upper()}"
    payload["receipt_sha256"] = digest
    return payload


def main() -> int:
    rep = build_reference_report()
    print(json.dumps(rep, indent=2, ensure_ascii=False))
    return 0 if rep["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())

"""Tahta Lab EUDR Batch Yield & Geodesic Overlap Anti-Laundering Auditor (v1.2.1).

Implements fail-closed multi-lot Due Diligence Statement (DDS) batch auditing
for Regulation (EU) 2023/1115 (Art. 9(1)(d), Art. 10, Art. 25) and EU Commission
EUDR Guidance (C/2024/6789):
  - TAHTA-EUDR-BATCH-001: Overlapping plot polygons across conflicting
    deforestation-free statuses (boundary-perturbation timber laundering).
  - TAHTA-EUDR-BATCH-002: Cumulative claimed timber volume (m3) across lots on
    the same plot or overlapping plot cluster (including plot-ID aliasing,
    cross-species overlap, and connected-component area dilution attacks)
    exceeds species sustainable-yield ceiling (m3/ha/yr).
  - TAHTA-EUDR-BATCH-003: Mass-balance mixing violation (segregation_mode !=
    PHYSICAL_SEGREGATION).
  - TAHTA-EUDR-BATCH-004: Post-2020-12-31 deforestation cutoff failure,
    malformed/unclosed/self-intersecting/out-of-range polygon ring, duplicate
    lot_id, invalid harvest_year, forbidden control/ASCII-36 metadata, or
    non-positive/non-finite claimed volume.

v1.2.1 red-team hardening (TL-BATCH-RT-01..05):
  - TL-BATCH-RT-01: Defeats connected-component area dilution attacks via
    canonical-ring grouping (modulo rotation/orientation) and utilization-density-
    ordered prefix sub-cluster auditing.
  - TL-BATCH-RT-02: Fail-closed ASCII-36 and control-char metadata rejection plus
    SARIF artifact_uri traversal/scheme sanitization and allow_nan=False.
  - TL-BATCH-RT-03: Whitespace normalization for lot_id, plot_id, species_code,
    and segregation_mode (closes padded duplicate lot_id and plot-split bypasses).
  - TL-BATCH-RT-04: O_NONBLOCK POSIX FIFO guard, vertex/lot DoS caps, and O(1)
    Decimal exponent/underscore/non-ASCII-digit guards.
  - TL-BATCH-RT-05: Strict allow_nan=False JSON serialization across receipts
    and SARIF output.

Pure Python 3.11+ stdlib only, exact Decimal arithmetic, zero chr(36).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import hashlib
import json
import math
import os
import re
import stat
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

BATCH_AUDITOR_VERSION = '1.2.1'
BATCH_SCHEMA_VERSION = 'TAHTALAB-EUDR-BATCH-V120'
QUANT_4 = Decimal('0.0001')
ART25_FINE_FLOOR_RATIO = Decimal('0.04')
MAX_BATCH_JSON_BYTES = 2 * 1024 * 1024
MAX_BATCH_LOTS = 5000
MAX_RING_VERTICES = 500
MAX_META_LEN = 128
MAX_DECIMAL_STR_LEN = 64
MAX_DECIMAL_ABS = Decimal('1e15')
_CLUSTER_GRID_N = 24
_ASCII_DECIMAL_RE = re.compile(r'^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]{1,4})?\Z')

SPECIES_SUSTAINABLE_YIELD_M3_PER_HA_YR: Dict[str, Decimal] = {
    'PINUS_NIGRA': Decimal('8.5000'),
    'FAGUS_ORIENTALIS': Decimal('11.0000'),
    'QUERCUS_SPP': Decimal('7.5000'),
    'POPULUS_SPP': Decimal('22.0000'),
    'PICEA_ORIENTALIS': Decimal('10.5000'),
}

BATCH_RULES: Tuple[Dict[str, Any], ...] = (
    {
        'id': 'TAHTA-EUDR-BATCH-001',
        'name': 'ConflictingPolygonOverlapLaundering',
        'shortDescription': {'text': 'Overlapping geolocation polygons with conflicting deforestation-free status.'},
        'defaultConfiguration': {'level': 'error'},
    },
    {
        'id': 'TAHTA-EUDR-BATCH-002',
        'name': 'CumulativeSustainableYieldOverclaim',
        'shortDescription': {'text': 'Cumulative claimed timber volume exceeds plot or overlapping cluster sustainable yield ceiling (m3/ha/yr).'},
        'defaultConfiguration': {'level': 'error'},
    },
    {
        'id': 'TAHTA-EUDR-BATCH-003',
        'name': 'MassBalanceMixingProhibited',
        'shortDescription': {'text': 'Lot declared non-physical segregation (mass-balance mixing forbidden under EUDR).'},
        'defaultConfiguration': {'level': 'error'},
    },
    {
        'id': 'TAHTA-EUDR-BATCH-004',
        'name': 'DeforestationCutoffOrRingInvalid',
        'shortDescription': {'text': 'Lot failed 2020-12-31 deforestation-free check, polygon ring/coordinates are invalid, or lot metadata is malformed.'},
        'defaultConfiguration': {'level': 'error'},
    },
)


def _is_finite_decimal(val: Any) -> bool:
    if not isinstance(val, Decimal) or not val.is_finite():
        return False
    try:
        return abs(val) <= MAX_DECIMAL_ABS
    except (InvalidOperation, ValueError):
        return False


def _sanitize_token(val: Any, default: str = 'INVALID', max_len: int = MAX_META_LEN) -> str:
    cleaned = ''.join(ch for ch in str(val) if ord(ch) >= 32 and ch != chr(36)).strip()
    return cleaned[:max_len] if cleaned else default


def _validate_clean_meta(val: Any) -> Optional[str]:
    if not isinstance(val, str):
        return None
    if chr(36) in val or any(ord(ch) < 32 for ch in val):
        return None
    stripped = val.strip()
    if not stripped or len(stripped) > MAX_META_LEN:
        return None
    return stripped


def sanitize_sarif_uri(uri: str, default: str = 'eudr_batch.json') -> str:
    if not isinstance(uri, str):
        return default
    cleaned = ''.join(ch for ch in uri if ord(ch) >= 32 and ch != chr(36)).strip()
    cleaned = re.sub(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', '', cleaned)
    cleaned = cleaned.replace('\\', '/')
    parts = [p for p in cleaned.split('/') if p and p not in ('.', '..')]
    if not parts:
        return default
    return '/'.join(parts)[:255]


def _require_strict_bool(val: Any, field_name: str) -> bool:
    if type(val) is not bool:
        raise ValueError(f'INVALID_STRICT_BOOL:{field_name}')
    return val


def _require_strict_int(val: Any, field_name: str, lo: int, hi: int) -> int:
    if type(val) is not int or val < lo or val > hi:
        raise ValueError(f'INVALID_STRICT_INT:{field_name}')
    return val


def _parse_strict_decimal(val: Any, field_name: str) -> Decimal:
    if isinstance(val, bool) or val is None:
        raise ValueError(f'INVALID_DECIMAL:{field_name}')
    if isinstance(val, Decimal):
        d = val
    else:
        raw = val.strip() if isinstance(val, str) else str(val)
        if not raw or len(raw) > MAX_DECIMAL_STR_LEN or '_' in raw or not _ASCII_DECIMAL_RE.match(raw):
            raise ValueError(f'INVALID_DECIMAL:{field_name}')
        try:
            d = Decimal(raw)
        except (InvalidOperation, ValueError, TypeError) as exc:
            raise ValueError(f'INVALID_DECIMAL:{field_name}') from exc
    if not _is_finite_decimal(d):
        raise ValueError(f'NON_FINITE_DECIMAL:{field_name}')
    return d


def _reject_duplicate_json_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f'DUPLICATE_JSON_KEY:{k}')
        out[k] = v
    return out


def _read_regular_file_utf8(path_str: str, max_bytes: int = MAX_BATCH_JSON_BYTES) -> str:
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    fd = os.open(path_str, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError('INPUT_NOT_REGULAR_FILE')
        if st.st_size > max_bytes:
            raise ValueError('INPUT_EXCEEDS_MAX_BYTES')
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError('INPUT_EXCEEDS_MAX_BYTES')
            chunks.append(chunk)
        return b''.join(chunks).decode('utf-8')
    finally:
        os.close(fd)


def q4(val: Decimal) -> Decimal:
    if not _is_finite_decimal(val):
        raise ValueError('NON_FINITE_DECIMAL_IN_Q4')
    return val.quantize(QUANT_4, rounding=ROUND_HALF_UP)


@dataclass(frozen=True)
class TimberLot:
    lot_id: str
    plot_id: str
    harvest_year: int
    species_code: str
    claimed_volume_m3: Decimal
    deforestation_free_2020: bool
    segregation_mode: str
    ring: Tuple[Tuple[Decimal, Decimal], ...]


def _ring_coords_valid(ring: Sequence[Tuple[Decimal, Decimal]]) -> bool:
    if not isinstance(ring, (tuple, list)) or len(ring) < 4 or len(ring) > MAX_RING_VERTICES:
        return False
    for pt in ring:
        if not isinstance(pt, (tuple, list)) or len(pt) != 2:
            return False
        lon, lat = pt[0], pt[1]
        if not _is_finite_decimal(lon) or not _is_finite_decimal(lat):
            return False
        if lon < Decimal('-180') or lon > Decimal('180') or lat < Decimal('-90') or lat > Decimal('90'):
            return False
    if ring[0] != ring[-1]:
        return False
    return True


def _canonicalize_ring(ring: Sequence[Tuple[Decimal, Decimal]]) -> Tuple[Tuple[Decimal, Decimal], ...]:
    """Canonicalize closed ring modulo cyclic vertex rotation and CW/CCW reversal."""
    open_pts = tuple((p[0].normalize(), p[1].normalize()) for p in ring[:-1])
    n = len(open_pts)
    if n == 0:
        return ()
    rev_pts = tuple(reversed(open_pts))
    candidates = [open_pts[i:] + open_pts[:i] for i in range(n)]
    candidates.extend(rev_pts[i:] + rev_pts[:i] for i in range(n))
    return min(candidates)


def _bbox(ring: Sequence[Tuple[Decimal, Decimal]]) -> Tuple[Decimal, Decimal, Decimal, Decimal]:
    xs = [p[0] for p in ring]
    ys = [p[1] for p in ring]
    return (min(xs), min(ys), max(xs), max(ys))


def _bboxes_disjoint(
    b1: Tuple[Decimal, Decimal, Decimal, Decimal],
    b2: Tuple[Decimal, Decimal, Decimal, Decimal],
) -> bool:
    return b1[2] < b2[0] or b2[2] < b1[0] or b1[3] < b2[1] or b2[3] < b1[1]


def _cross(o: Tuple[Decimal, Decimal], a: Tuple[Decimal, Decimal], b: Tuple[Decimal, Decimal]) -> Decimal:
    return (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0])


def _on_segment(p: Tuple[Decimal, Decimal], a: Tuple[Decimal, Decimal], b: Tuple[Decimal, Decimal]) -> bool:
    return (
        min(a[0], b[0]) <= p[0] <= max(a[0], b[0])
        and min(a[1], b[1]) <= p[1] <= max(a[1], b[1])
        and _cross(a, b, p) == Decimal('0')
    )


def _segments_intersect(
    a1: Tuple[Decimal, Decimal],
    a2: Tuple[Decimal, Decimal],
    b1: Tuple[Decimal, Decimal],
    b2: Tuple[Decimal, Decimal],
) -> bool:
    c1 = _cross(a1, a2, b1)
    c2 = _cross(a1, a2, b2)
    c3 = _cross(b1, b2, a1)
    c4 = _cross(b1, b2, a2)
    if (c1 > 0 and c2 < 0 or c1 < 0 and c2 > 0) and (c3 > 0 and c4 < 0 or c3 < 0 and c4 > 0):
        return True
    if c1 == 0 and _on_segment(b1, a1, a2):
        return True
    if c2 == 0 and _on_segment(b2, a1, a2):
        return True
    if c3 == 0 and _on_segment(a1, b1, b2):
        return True
    if c4 == 0 and _on_segment(a2, b1, b2):
        return True
    return False


def _ring_has_self_intersection(ring: Sequence[Tuple[Decimal, Decimal]]) -> bool:
    m = len(ring) - 1
    for i in range(m):
        if ring[i] == ring[i + 1]:
            return True
    for i in range(m):
        a1, a2 = ring[i], ring[i + 1]
        for j in range(i + 1, m):
            b1, b2 = ring[j], ring[j + 1]
            if j == i + 1:
                if _on_segment(a1, b1, b2) or _on_segment(b2, a1, a2):
                    return True
                continue
            if i == 0 and j == m - 1:
                if _on_segment(a2, b1, b2) or _on_segment(b1, a1, a2):
                    return True
                continue
            if _segments_intersect(a1, a2, b1, b2):
                return True
    return False


def point_in_ring(pt: Tuple[Decimal, Decimal], ring: Sequence[Tuple[Decimal, Decimal]]) -> bool:
    px, py = pt
    inside = False
    n = len(ring)
    for i in range(n - 1):
        a = ring[i]
        b = ring[i + 1]
        if _on_segment(pt, a, b):
            return True
        ax, ay = a
        bx, by = b
        if (ay > py) != (by > py):
            dy = by - ay
            lhs = (px - ax) * dy
            rhs = (py - ay) * (bx - ax)
            if (dy > 0 and lhs < rhs) or (dy < 0 and lhs > rhs):
                inside = not inside
    return inside


def polygons_overlap(
    ring_a: Sequence[Tuple[Decimal, Decimal]],
    ring_b: Sequence[Tuple[Decimal, Decimal]],
) -> bool:
    if _bboxes_disjoint(_bbox(ring_a), _bbox(ring_b)):
        return False
    for i in range(len(ring_a) - 1):
        for j in range(len(ring_b) - 1):
            if _segments_intersect(ring_a[i], ring_a[i + 1], ring_b[j], ring_b[j + 1]):
                return True
    if point_in_ring(ring_a[0], ring_b) or point_in_ring(ring_b[0], ring_a):
        return True
    return False


def equirectangular_area_ha(ring: Sequence[Tuple[Decimal, Decimal]]) -> Decimal:
    if not _ring_coords_valid(ring):
        raise ValueError('Polygon ring must have >= 4 finite WGS84 vertices and be closed')
    mean_lat_deg = sum((p[1] for p in ring[:-1]), Decimal('0')) / Decimal(len(ring) - 1)
    cos_lat = Decimal(str(math.cos(math.radians(float(mean_lat_deg)))))
    meters_per_deg_lat = Decimal('111132.92')
    meters_per_deg_lon = Decimal('111319.49') * cos_lat
    pts_m = [(p[0] * meters_per_deg_lon, p[1] * meters_per_deg_lat) for p in ring]
    area2 = Decimal('0')
    for i in range(len(pts_m) - 1):
        area2 += pts_m[i][0] * pts_m[i + 1][1] - pts_m[i + 1][0] * pts_m[i][1]
    area_m2 = abs(area2) / Decimal('2')
    return q4(area_m2 / Decimal('10000'))


def _estimate_cluster_union_area_ha(
    rings: Sequence[Tuple[Tuple[Decimal, Decimal], ...]],
    ring_areas: Sequence[Decimal],
) -> Decimal:
    unique_map: Dict[Tuple[Tuple[Decimal, Decimal], ...], Tuple[Tuple[Tuple[Decimal, Decimal], ...], Decimal]] = {}
    for r, a in zip(rings, ring_areas):
        ck = _canonicalize_ring(r)
        unique_map.setdefault(ck, (r, a))
    unique_rings = [v[0] for v in unique_map.values()]
    unique_areas = [v[1] for v in unique_map.values()]
    if len(unique_rings) == 1:
        return unique_areas[0]
    min_x = min(p[0] for r in unique_rings for p in r)
    max_x = max(p[0] for r in unique_rings for p in r)
    min_y = min(p[1] for r in unique_rings for p in r)
    max_y = max(p[1] for r in unique_rings for p in r)
    bbox_ring = (
        (min_x, min_y),
        (max_x, min_y),
        (max_x, max_y),
        (min_x, max_y),
        (min_x, min_y),
    )
    bbox_area = equirectangular_area_ha(bbox_ring)
    n_grid = _CLUSTER_GRID_N
    dx = (max_x - min_x) / Decimal(n_grid)
    dy = (max_y - min_y) / Decimal(n_grid)
    hits = 0
    half = Decimal('0.5')
    for ix in range(n_grid):
        cx = min_x + (Decimal(ix) + half) * dx
        for iy in range(n_grid):
            cy = min_y + (Decimal(iy) + half) * dy
            pt = (cx, cy)
            if any(point_in_ring(pt, ur) for ur in unique_rings):
                hits += 1
    est = q4(bbox_area * Decimal(hits) / Decimal(n_grid * n_grid))
    lo = max(unique_areas)
    hi = q4(sum(unique_areas, Decimal('0')))
    if est < lo:
        return lo
    if est > hi:
        return hi
    return est


def _canonical_sha256(obj: Mapping[str, Any]) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)
    if chr(36) in raw:
        raise ValueError('KURAL-3 violation: ASCII 36 found in payload')
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()


def audit_eudr_timber_batch(
    lots: Sequence[TimberLot],
    operator_eu_annual_turnover_usd: Decimal = Decimal('2500000.0000'),
) -> Dict[str, Any]:
    if len(lots) > MAX_BATCH_LOTS:
        raise ValueError(f'BATCH_EXCEEDS_MAX_LOTS:{len(lots)}')
    if not _is_finite_decimal(operator_eu_annual_turnover_usd) or operator_eu_annual_turnover_usd < Decimal('0'):
        raise ValueError('INVALID_OPERATOR_EU_ANNUAL_TURNOVER_USD')

    violations: List[Dict[str, Any]] = []
    plot_areas_ha: Dict[str, Decimal] = {}
    valid_lots: List[TimberLot] = []
    seen_lot_ids: Set[str] = set()

    if len(lots) == 0:
        violations.append({
            'rule_id': 'TAHTA-EUDR-BATCH-004',
            'lot_id': 'BATCH_EMPTY',
            'plot_id': 'BATCH_EMPTY',
            'message': 'Empty EUDR timber batch rejected fail-closed (at least 1 lot required).',
        })

    for lot in lots:
        clean_lot_id = _validate_clean_meta(lot.lot_id)
        clean_plot_id = _validate_clean_meta(lot.plot_id)
        clean_species = _validate_clean_meta(lot.species_code)
        clean_seg = _validate_clean_meta(lot.segregation_mode)
        safe_lid = _sanitize_token(lot.lot_id, default='INVALID_LOT')
        safe_pid = _sanitize_token(lot.plot_id, default='INVALID_PLOT')

        if clean_lot_id is None:
            violations.append({
                'rule_id': 'TAHTA-EUDR-BATCH-004',
                'lot_id': safe_lid,
                'plot_id': safe_pid,
                'message': 'Lot has empty, non-string, oversized, control-char, or ASCII-36 lot_id.',
            })
            continue
        if clean_lot_id in seen_lot_ids:
            violations.append({
                'rule_id': 'TAHTA-EUDR-BATCH-004',
                'lot_id': clean_lot_id,
                'plot_id': safe_pid,
                'message': f'Duplicate lot_id detected in batch: {clean_lot_id}.',
            })
            continue
        seen_lot_ids.add(clean_lot_id)

        if clean_plot_id is None or clean_species is None or clean_seg is None:
            violations.append({
                'rule_id': 'TAHTA-EUDR-BATCH-004',
                'lot_id': clean_lot_id,
                'plot_id': safe_pid,
                'message': f'Lot {clean_lot_id} has invalid, empty, control-char, or ASCII-36 plot_id/species_code/segregation_mode.',
            })
            continue

        if type(lot.deforestation_free_2020) is not bool:
            violations.append({
                'rule_id': 'TAHTA-EUDR-BATCH-004',
                'lot_id': clean_lot_id,
                'plot_id': clean_plot_id,
                'message': f'Lot {clean_lot_id} has non-boolean deforestation_free_2020.',
            })
            continue
        if type(lot.harvest_year) is not int or lot.harvest_year < 1900 or lot.harvest_year > 2100:
            violations.append({
                'rule_id': 'TAHTA-EUDR-BATCH-004',
                'lot_id': clean_lot_id,
                'plot_id': clean_plot_id,
                'message': f'Lot {clean_lot_id} has invalid harvest_year={lot.harvest_year}.',
            })
            continue
        if not _is_finite_decimal(lot.claimed_volume_m3) or lot.claimed_volume_m3 <= Decimal('0'):
            violations.append({
                'rule_id': 'TAHTA-EUDR-BATCH-004',
                'lot_id': clean_lot_id,
                'plot_id': clean_plot_id,
                'message': f'Lot {clean_lot_id} has non-positive or non-finite claimed_volume_m3.',
            })
            continue
        if not _ring_coords_valid(lot.ring):
            ring_len = len(lot.ring) if isinstance(lot.ring, (tuple, list)) else -1
            violations.append({
                'rule_id': 'TAHTA-EUDR-BATCH-004',
                'lot_id': clean_lot_id,
                'plot_id': clean_plot_id,
                'message': f'Lot {clean_lot_id} has invalid, out-of-range WGS84, oversized, or unclosed polygon ring (len={ring_len}).',
            })
            continue
        if _ring_has_self_intersection(lot.ring):
            violations.append({
                'rule_id': 'TAHTA-EUDR-BATCH-004',
                'lot_id': clean_lot_id,
                'plot_id': clean_plot_id,
                'message': f'Lot {clean_lot_id} polygon ring is self-intersecting or contains degenerate spike.',
            })
            continue
        area_ha = equirectangular_area_ha(lot.ring)
        if area_ha <= Decimal('0'):
            violations.append({
                'rule_id': 'TAHTA-EUDR-BATCH-004',
                'lot_id': clean_lot_id,
                'plot_id': clean_plot_id,
                'message': f'Lot {clean_lot_id} polygon has degenerate zero area.',
            })
            continue

        norm_lot = TimberLot(
            lot_id=clean_lot_id,
            plot_id=clean_plot_id,
            harvest_year=lot.harvest_year,
            species_code=clean_species,
            claimed_volume_m3=lot.claimed_volume_m3,
            deforestation_free_2020=lot.deforestation_free_2020,
            segregation_mode=clean_seg,
            ring=tuple(lot.ring),
        )
        plot_areas_ha[norm_lot.lot_id] = area_ha
        valid_lots.append(norm_lot)

        if not norm_lot.deforestation_free_2020:
            violations.append({
                'rule_id': 'TAHTA-EUDR-BATCH-004',
                'lot_id': norm_lot.lot_id,
                'plot_id': norm_lot.plot_id,
                'message': f'Lot {norm_lot.lot_id} failed 2020-12-31 deforestation-free cutoff.',
            })
        if norm_lot.segregation_mode != 'PHYSICAL_SEGREGATION':
            violations.append({
                'rule_id': 'TAHTA-EUDR-BATCH-003',
                'lot_id': norm_lot.lot_id,
                'plot_id': norm_lot.plot_id,
                'message': f'Lot {norm_lot.lot_id} uses prohibited segregation_mode={norm_lot.segregation_mode}.',
            })

    overlap_adj: Dict[int, List[int]] = {idx: [] for idx in range(len(valid_lots))}
    for i in range(len(valid_lots)):
        for j in range(i + 1, len(valid_lots)):
            la = valid_lots[i]
            lb = valid_lots[j]
            if polygons_overlap(la.ring, lb.ring):
                if la.harvest_year == lb.harvest_year:
                    overlap_adj[i].append(j)
                    overlap_adj[j].append(i)
                if la.deforestation_free_2020 != lb.deforestation_free_2020:
                    violations.append({
                        'rule_id': 'TAHTA-EUDR-BATCH-001',
                        'lot_id': f'{la.lot_id}+{lb.lot_id}',
                        'plot_id': f'{la.plot_id}/{lb.plot_id}',
                        'message': f'Conflicting deforestation-free status on overlapping polygons: {la.lot_id} vs {lb.lot_id}.',
                    })

    grouped: Dict[Tuple[str, int, str], List[TimberLot]] = {}
    for lot in valid_lots:
        grouped.setdefault((lot.plot_id, lot.harvest_year, lot.species_code), []).append(lot)

    yield_summaries: List[Dict[str, Any]] = []
    for (plot_id, year, species), glots in sorted(grouped.items()):
        ceil_rate = SPECIES_SUSTAINABLE_YIELD_M3_PER_HA_YR.get(species, Decimal('8.0000'))
        area_ha = min(plot_areas_ha[l.lot_id] for l in glots)
        max_allowed_m3 = q4(area_ha * ceil_rate)
        claimed_total_m3 = q4(sum((l.claimed_volume_m3 for l in glots), Decimal('0')))
        excess_m3 = q4(max(Decimal('0'), claimed_total_m3 - max_allowed_m3))
        yield_summaries.append({
            'plot_id': plot_id,
            'harvest_year': year,
            'species_code': species,
            'plot_area_ha': str(area_ha),
            'sustainable_ceiling_m3_per_ha_yr': str(ceil_rate),
            'max_allowed_m3': str(max_allowed_m3),
            'claimed_total_m3': str(claimed_total_m3),
            'excess_m3': str(excess_m3),
            'within_yield_cap': excess_m3 == Decimal('0.0000'),
        })
        if excess_m3 > Decimal('0'):
            violations.append({
                'rule_id': 'TAHTA-EUDR-BATCH-002',
                'lot_id': ','.join(l.lot_id for l in glots),
                'plot_id': plot_id,
                'message': f'Plot {plot_id} ({species}, {year}) over-claimed: claimed={claimed_total_m3} m3 > max_allowed={max_allowed_m3} m3 (excess={excess_m3} m3).',
            })

    # Anti-laundering canonical-ring grouping (modulo rotation/reversal) defeats k-way aliasing
    ring_groups: Dict[Tuple[Tuple[Tuple[Decimal, Decimal], ...], int], List[TimberLot]] = {}
    for lot in valid_lots:
        ring_groups.setdefault((_canonicalize_ring(lot.ring), lot.harvest_year), []).append(lot)
    flagged_ring_lot_sets: Set[frozenset[str]] = set()
    for (_, yr), rlots in ring_groups.items():
        if len(rlots) < 2:
            continue
        if len({(l.plot_id, l.species_code) for l in rlots}) <= 1:
            continue
        ring_area_ha = min(plot_areas_ha[l.lot_id] for l in rlots)
        ring_util = Decimal('0')
        for l in rlots:
            rate = SPECIES_SUSTAINABLE_YIELD_M3_PER_HA_YR.get(l.species_code, Decimal('8.0000'))
            ring_util += l.claimed_volume_m3 / (ring_area_ha * rate)
        if ring_util > Decimal('1'):
            flagged_ring_lot_sets.add(frozenset(l.lot_id for l in rlots))
            util_q4 = q4(ring_util)
            violations.append({
                'rule_id': 'TAHTA-EUDR-BATCH-002',
                'lot_id': ','.join(l.lot_id for l in rlots),
                'plot_id': '/'.join(sorted({l.plot_id for l in rlots})),
                'message': (
                    f'Canonical-ring alias/cross-species over-claim ({yr}): '
                    f'utilization_ratio={util_q4} > 1.0000 on ring_area={ring_area_ha} ha.'
                ),
            })

    # Anti-laundering spatial cluster + density-ordered prefix sub-cluster check
    # Defeats connected-component area dilution attacks where a large low-claim parcel
    # touches or slightly overlaps over-claimed aliased/perturbed parcels.
    visited: Set[int] = set()
    for idx in range(len(valid_lots)):
        if idx in visited:
            continue
        stack = [idx]
        comp_idxs: List[int] = []
        while stack:
            cur = stack.pop()
            if cur in visited:
                continue
            visited.add(cur)
            comp_idxs.append(cur)
            for nxt in overlap_adj[cur]:
                if nxt not in visited:
                    stack.append(nxt)
        if len(comp_idxs) < 2:
            continue
        comp_lots = [valid_lots[k] for k in sorted(comp_idxs)]
        if len({(l.plot_id, l.species_code) for l in comp_lots}) <= 1:
            continue

        def _lot_density(l: TimberLot) -> Tuple[Decimal, Decimal, str]:
            rate = SPECIES_SUSTAINABLE_YIELD_M3_PER_HA_YR.get(l.species_code, Decimal('8.0000'))
            area = plot_areas_ha[l.lot_id]
            return (-(l.claimed_volume_m3 / (area * rate)), area, l.lot_id)

        comp_by_density = sorted(comp_lots, key=_lot_density)
        for k in range(2, len(comp_by_density) + 1):
            sub_lots = comp_by_density[:k]
            if len({(l.plot_id, l.species_code) for l in sub_lots}) <= 1:
                continue
            sub_id_set = frozenset(l.lot_id for l in sub_lots)
            if sub_id_set in flagged_ring_lot_sets:
                break
            sub_area_ha = _estimate_cluster_union_area_ha(
                [l.ring for l in sub_lots],
                [plot_areas_ha[l.lot_id] for l in sub_lots],
            )
            utilization = Decimal('0')
            for l in sub_lots:
                rate = SPECIES_SUSTAINABLE_YIELD_M3_PER_HA_YR.get(l.species_code, Decimal('8.0000'))
                utilization += l.claimed_volume_m3 / (sub_area_ha * rate)
            if utilization > Decimal('1'):
                util_q4 = q4(utilization)
                violations.append({
                    'rule_id': 'TAHTA-EUDR-BATCH-002',
                    'lot_id': ','.join(l.lot_id for l in sub_lots),
                    'plot_id': '/'.join(sorted({l.plot_id for l in sub_lots})),
                    'message': (
                        f'Overlapping spatial cluster ({sub_lots[0].harvest_year}) over-claimed via plot-ID aliasing '
                        f'or cross-species overlap: utilization_ratio={util_q4} > 1.0000 on union_area={sub_area_ha} ha.'
                    ),
                })
                break

    batch_blocked = len(violations) > 0
    fine_floor_usd = q4(operator_eu_annual_turnover_usd * ART25_FINE_FLOOR_RATIO) if batch_blocked else Decimal('0.0000')
    core: Dict[str, Any] = {
        'schema': BATCH_SCHEMA_VERSION,
        'version': BATCH_AUDITOR_VERSION,
        'currency': 'USD',
        'lots_audited': len(lots),
        'batch_blocked': batch_blocked,
        'violation_count': len(violations),
        'violations': violations,
        'yield_summaries': yield_summaries,
        'art25_statutory_fine_floor_exposure_usd': str(fine_floor_usd),
    }
    digest = _canonical_sha256(core)
    core['batch_receipt_id'] = f'TL-BATCH-{digest[:16].upper()}'
    core['batch_receipt_sha256'] = digest
    return core


def build_batch_sarif_report(
    audit_result: Mapping[str, Any],
    artifact_uri: str = 'eudr_batch.json',
) -> Dict[str, Any]:
    safe_uri = sanitize_sarif_uri(artifact_uri, default='eudr_batch.json')
    results = []
    for v in audit_result.get('violations', []):
        results.append({
            'ruleId': v['rule_id'],
            'level': 'error',
            'message': {'text': v['message']},
            'locations': [{'physicalLocation': {'artifactLocation': {'uri': safe_uri}}}],
            'properties': {'lot_id': v['lot_id'], 'plot_id': v['plot_id']},
        })
    sarif: Dict[str, Any] = {
        'version': '2.1.0',
        'schema': 'https://json.schemastore.org/sarif-2.1.0.json',
        'runs': [
            {
                'tool': {
                    'driver': {
                        'name': 'tahtalab-eudr-batch-auditor',
                        'version': BATCH_AUDITOR_VERSION,
                        'rules': list(BATCH_RULES),
                    }
                },
                'results': results,
                'properties': {
                    'batch_receipt_id': audit_result['batch_receipt_id'],
                    'batch_blocked': audit_result['batch_blocked'],
                },
            }
        ],
    }
    raw = json.dumps(sarif, sort_keys=True, ensure_ascii=True, allow_nan=False)
    if chr(36) in raw:
        raise ValueError('KURAL-3 violation: ASCII 36 found in SARIF report')
    return sarif


def _self_test() -> Dict[str, Any]:
    ring_ok = (
        (Decimal('31.600000'), Decimal('40.730000')),
        (Decimal('31.603740'), Decimal('40.730000')),
        (Decimal('31.603740'), Decimal('40.732840')),
        (Decimal('31.600000'), Decimal('40.732840')),
        (Decimal('31.600000'), Decimal('40.730000')),
    )
    clean_lots = [
        TimberLot('LOT-TR-01', 'PLOT-BOLU-01', 2026, 'FAGUS_ORIENTALIS', Decimal('45.0000'), True, 'PHYSICAL_SEGREGATION', ring_ok),
        TimberLot('LOT-TR-02', 'PLOT-BOLU-01', 2026, 'FAGUS_ORIENTALIS', Decimal('40.0000'), True, 'PHYSICAL_SEGREGATION', ring_ok),
    ]
    res_ok = audit_eudr_timber_batch(clean_lots)
    if res_ok['batch_blocked']:
        raise RuntimeError('SELF_TEST_CLEAN_BATCH_BLOCKED')
    sarif_ok = build_batch_sarif_report(res_ok)
    if sarif_ok['version'] != '2.1.0' or len(sarif_ok['runs'][0]['results']) != 0:
        raise RuntimeError('SELF_TEST_SARIF_FAILED')
    return res_ok


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description='Tahta Lab EUDR Multi-Lot Yield & Geodesic Overlap Auditor v1.2.1')
    parser.add_argument('--self-test', action='store_true', help='Run deterministic self-test')
    parser.add_argument('--input', default=None, help='Path to batch JSON file')
    parser.add_argument('--sarif', action='store_true', help='Emit OASIS SARIF 2.1.0 output')
    args = parser.parse_args(argv)
    if args.self_test:
        res = _self_test()
        out = json.dumps(res, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)
        if chr(36) in out:
            raise ValueError('KURAL-3 violation: ASCII 36 found in output')
        print(out)
        return 0
    if args.input:
        raw_text = _read_regular_file_utf8(args.input, MAX_BATCH_JSON_BYTES)
        data = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
        if not isinstance(data, dict) or not isinstance(data.get('lots', []), list):
            raise ValueError('INVALID_BATCH_JSON_ROOT')
        lots: List[TimberLot] = []
        for x in data.get('lots', []):
            if not isinstance(x, dict):
                raise ValueError('INVALID_LOT_ENTRY')
            raw_ring = x.get('ring')
            if not isinstance(raw_ring, list):
                raise ValueError('INVALID_RING_LIST')
            ring_tuple = tuple(
                (_parse_strict_decimal(p[0], 'ring_lon'), _parse_strict_decimal(p[1], 'ring_lat'))
                for p in raw_ring
                if isinstance(p, list) and len(p) == 2
            )
            if len(ring_tuple) != len(raw_ring):
                raise ValueError('INVALID_RING_POINT')
            for _req_str in ('lot_id', 'plot_id', 'species_code', 'segregation_mode'):
                if not isinstance(x.get(_req_str), str) or not x[_req_str].strip():
                    raise ValueError(f'INVALID_STRICT_STR:{_req_str}')
            lots.append(
                TimberLot(
                    lot_id=x['lot_id'],
                    plot_id=x['plot_id'],
                    harvest_year=_require_strict_int(x['harvest_year'], 'harvest_year', 1900, 2100),
                    species_code=x['species_code'],
                    claimed_volume_m3=_parse_strict_decimal(x['claimed_volume_m3'], 'claimed_volume_m3'),
                    deforestation_free_2020=_require_strict_bool(x['deforestation_free_2020'], 'deforestation_free_2020'),
                    segregation_mode=x['segregation_mode'],
                    ring=ring_tuple,
                )
            )
        turnover = _parse_strict_decimal(
            data.get('operator_eu_annual_turnover_usd', '2500000.0000'),
            'operator_eu_annual_turnover_usd',
        )
        res = audit_eudr_timber_batch(lots, operator_eu_annual_turnover_usd=turnover)
        payload = build_batch_sarif_report(res, artifact_uri=args.input) if args.sarif else res
        out = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)
        if chr(36) in out:
            raise ValueError('KURAL-3 violation: ASCII 36 found in output')
        print(out)
        return 2 if res['batch_blocked'] else 0
    parser.print_help()
    return 1


if __name__ == '__main__':
    sys.exit(main())

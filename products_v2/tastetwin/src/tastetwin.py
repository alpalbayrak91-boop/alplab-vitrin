"""TasteTwin v0.9.0 (v0.9.1 TT011 Group-Menu integrated): 6D orthogonal flavor-profile matcher,
MMR & Volatility-Pyramid PM-VIG diversity reranker, EU-14 allergen fail-closed filter &
counterfactual substitution engine, TT007 v2 clone-mirage dispersion guard, hardened centered
Order-2 Vendi auditor, TT011 multi-guest Nash bargaining menu optimizer, and RFC 8785 ES6 JCS
SHA-256 receipt CLI (V3/V6 hardened).

Zero external runtime dependencies (Python 3.11+ stdlib), 0x24-free (USD-only).
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import math
import os
import pathlib
import re
import stat
import unicodedata
from decimal import Decimal, InvalidOperation
from typing import Any, Sequence

SCHEMA_VERSION = "tastetwin-v0.9.0"
TOOL_VERSION = "0.9.0"
FEATURE_COMPAT_VERSION = "0.9.1"
DEFAULT_DISPERSION_TAU = 0.25
MAX_JSON_FILE_BYTES = 16 * 1024 * 1024
MAX_EXACT_AUDIT_POOL = 24
MAX_PRICE_USD_DECIMAL = Decimal("1000000000000")
MIN_DECIMAL_EXPONENT = -18
_FORBIDDEN_CURRENCY_CP = 0x24
_ALLERGEN_COMPOUND_SPLIT_RE = re.compile(r"[,;/()\[\]&+|]+")

AXES_6D: tuple[str, ...] = (
    "citrus_acid",
    "roast_smoke",
    "sweet_cocoa",
    "floral_herbal",
    "spice_warmth",
    "umami_body",
)

VOLATILITY_TIERS: tuple[str, ...] = ("TOP", "HEART", "BASE")

EU14_ALLERGENS: frozenset[str] = frozenset(
    {
        "celery",
        "cereals_gluten",
        "crustaceans",
        "eggs",
        "fish",
        "lupin",
        "milk",
        "molluscs",
        "mustard",
        "peanuts",
        "sesame",
        "soybeans",
        "sulphites",
        "tree_nuts",
    }
)

# Regulation (EU) No 1169/2011 Annex II subtype & spelling alias normalization
EU14_ALLERGEN_ALIASES: dict[str, str] = {
    # 1. Cereals containing gluten
    "gluten": "cereals_gluten",
    "wheat": "cereals_gluten",
    "spelt": "cereals_gluten",
    "khorasan": "cereals_gluten",
    "khorasan_wheat": "cereals_gluten",
    "kamut": "cereals_gluten",
    "rye": "cereals_gluten",
    "barley": "cereals_gluten",
    "oat": "cereals_gluten",
    "oats": "cereals_gluten",
    "semolina": "cereals_gluten",
    # 2. Crustaceans
    "crustacean": "crustaceans",
    "shrimp": "crustaceans",
    "prawn": "crustaceans",
    "prawns": "crustaceans",
    "crab": "crustaceans",
    "lobster": "crustaceans",
    # 3. Eggs
    "egg": "eggs",
    # 5. Peanuts
    "peanut": "peanuts",
    "groundnut": "peanuts",
    "groundnuts": "peanuts",
    "arachis": "peanuts",
    "arachis_oil": "peanuts",
    # 6. Soybeans
    "soy": "soybeans",
    "soya": "soybeans",
    "soybean": "soybeans",
    "tofu": "soybeans",
    "edamame": "soybeans",
    # 7. Milk
    "dairy": "milk",
    "lactose": "milk",
    "whey": "milk",
    "casein": "milk",
    "butter": "milk",
    "cream": "milk",
    # 8. Tree nuts (Annex II No. 8)
    "nuts": "tree_nuts",
    "tree_nut": "tree_nuts",
    "almond": "tree_nuts",
    "almonds": "tree_nuts",
    "hazelnut": "tree_nuts",
    "hazelnuts": "tree_nuts",
    "walnut": "tree_nuts",
    "walnuts": "tree_nuts",
    "cashew": "tree_nuts",
    "cashews": "tree_nuts",
    "pecan": "tree_nuts",
    "pecans": "tree_nuts",
    "brazil_nut": "tree_nuts",
    "brazil_nuts": "tree_nuts",
    "pistachio": "tree_nuts",
    "pistachios": "tree_nuts",
    "macadamia": "tree_nuts",
    "queensland_nut": "tree_nuts",
    # 11. Sesame
    "sesame_seed": "sesame",
    "sesame_seeds": "sesame",
    # 12. Sulphur dioxide and sulphites
    "sulfite": "sulphites",
    "sulfites": "sulphites",
    "sulphite": "sulphites",
    "sulfur_dioxide": "sulphites",
    "sulphur_dioxide": "sulphites",
    "so2": "sulphites",
    # 14. Molluscs
    "mollusc": "molluscs",
    "mollusk": "molluscs",
    "mollusks": "molluscs",
    "mussel": "molluscs",
    "mussels": "molluscs",
    "oyster": "molluscs",
    "oysters": "molluscs",
    "squid": "molluscs",
    # Additional EU 1169/2011 Annex II subtype & spelling variants (v0.8.1)
    "celeriac": "celery",
    "lupine": "lupin",
    "lupins": "lupin",
    "mustard_seed": "mustard",
    "mustard_seeds": "mustard",
    "tahini": "sesame",
    "egg_white": "eggs",
    "egg_yolk": "eggs",
    "peanut_oil": "peanuts",
    "sesame_oil": "sesame",
    "soy_lecithin": "soybeans",
    "soya_lecithin": "soybeans",
    "wheat_flour": "cereals_gluten",
    "wheat_gluten": "cereals_gluten",
}

SARIF_SCHEMA_URI = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
SARIF_INFORMATION_URI = "https://github.com/alpalbayrak91-boop/tastetwin"

AUDIT_RULE_METADATA: dict[str, dict[str, str]] = {
    "TT001": {
        "name": "DuplicateItemId",
        "short": "Catalog contains duplicate item identifiers.",
    },
    "TT002": {
        "name": "InvalidFlavorVector",
        "short": "Item vector is empty, non-numeric, non-finite, or mismatched in dimension.",
    },
    "TT003": {
        "name": "ZeroNormFlavorStub",
        "short": "Zero-norm vector stub detected (antipodal mirage risk if centered unfiltered).",
    },
    "TT004": {
        "name": "DuplicateFlavorVector",
        "short": "Distinct items share an identical canonical flavor vector.",
    },
    "TT005": {
        "name": "SafetyOrPriceViolation",
        "short": "Item has invalid negative/non-finite USD price or undeclared allergens in strict mode.",
    },
    "TT006": {
        "name": "LowCenteredVendiDiversity",
        "short": "Hardened centered Order-2 Vendi score is below required minimum threshold.",
    },
    "TT007": {
        "name": "CloneMirageDispersionCollapse",
        "short": "Unit-normalized median pairwise dispersion is below tau, collapsing damped VS_2 below threshold.",
    },
    "TT008": {
        "name": "MalformedAllergenSchema",
        "short": "Item allergens or may_contain field is not a valid list of non-empty allergen strings (fail-closed).",
    },
    "TT009": {
        "name": "SimplexDilutionMirage",
        "short": "Weighted blend Order-2 Vendi score collapses relative to unweighted catalog diversity (simplex dilution mirage).",
    },
    "TT010": {
        "name": "ColdStartResolventSuboptimality",
        "short": "Caller-supplied cold-start anchor set exceeds L-optimal squared-resolvent trace suboptimality threshold.",
    },
    "TT011": {
        "name": "GroupNashMenuConstraintOrDiversityFailure",
        "short": "Group menu fails EU-14 union safety, exact USD budget cap, or damped VS_2 threshold.",
    },
}


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError(f"INVALID_DUPLICATE_JSON_KEY:{key}")
        out[key] = val
    return out


def _reject_nonfinite_json_constant(token: str) -> Any:
    raise ValueError(f"NON_FINITE_JSON_CONSTANT:{token}")


def load_json_strict(text: str) -> Any:
    """Parse JSON while failing closed on duplicate object keys and NaN/Infinity constants (V3)."""
    return json.loads(
        text,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_nonfinite_json_constant,
    )


def _assert_no_surrogates(text: str, label: str = "string") -> None:
    for ch in text:
        if 0xD800 <= ord(ch) <= 0xDFFF:
            raise ValueError(f"RFC 8785 / JSON forbids lone UTF-16 surrogate code points in {label}")


def _assert_finite_json(value: Any, path: str = "root") -> None:
    if isinstance(value, str):
        _assert_no_surrogates(value, label=path)
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Non-finite number rejected at {path}")
        return
    if isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _assert_finite_json(item, f"{path}[{idx}]")
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str):
                _assert_no_surrogates(k, label=f"{path}.<key>")
            _assert_finite_json(v, f"{path}.{k}")


def _to_finite_float(value: Any, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be a finite numeric value, got {type(value).__name__}")
    try:
        fx = float(value)
    except OverflowError as exc:
        raise ValueError(f"{label} overflows finite float") from exc
    if not math.isfinite(fx):
        raise ValueError(f"{label} must be finite")
    return 0.0 if fx == 0.0 else fx


def validate_safe_path(
    path: str | pathlib.Path,
    *,
    anchor: str | pathlib.Path | None = None,
    for_write: bool = False,
) -> pathlib.Path:
    """V6 path guard: reject target symlinks and anchor escapes without breaking parent symlinks."""
    raw_str = os.fspath(path)
    if not raw_str or "\x00" in raw_str:
        raise ValueError("Invalid empty or NUL-containing file path")
    raw = pathlib.Path(raw_str)
    if raw.name in ("", ".", ".."):
        raise ValueError(f"Invalid target file path: {raw}")
    if raw.is_symlink():
        raise ValueError(f"Symlink target rejected: {raw}")

    resolved_parent = raw.parent.resolve(strict=False)
    candidate = resolved_parent / raw.name
    if candidate.is_symlink():
        raise ValueError(f"Symlink target rejected: {raw}")

    if anchor is not None:
        anchor_str = os.fspath(anchor)
        if not anchor_str or "\x00" in anchor_str:
            raise ValueError("Invalid anchor directory path")
        resolved_anchor = pathlib.Path(anchor_str).resolve(strict=False)
        if not candidate.is_relative_to(resolved_anchor):
            raise ValueError(f"Path escapes anchor directory: {raw}")
        if not candidate.resolve(strict=False).is_relative_to(resolved_anchor):
            raise ValueError(f"Path escapes anchor directory: {raw}")

    if for_write and candidate.exists() and candidate.is_dir():
        raise ValueError(f"Output path is a directory: {raw}")
    return candidate


def load_json_file(
    path: str | pathlib.Path,
    *,
    anchor: str | pathlib.Path | None = None,
    max_bytes: int = MAX_JSON_FILE_BYTES,
) -> Any:
    """Load strict finite-only duplicate-key-free JSON from a V6-validated non-symlink regular file."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise ValueError("max_bytes must be a positive integer")
    safe_path = validate_safe_path(path, anchor=anchor, for_write=False)
    if not safe_path.exists():
        raise FileNotFoundError(f"missing file: {path}")
    if safe_path.is_dir():
        raise ValueError(f"Expected file, got directory: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(safe_path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Non-regular file rejected: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"JSON file exceeds maximum allowed size ({max_bytes} bytes): {path}")
    except Exception:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as fh:
        raw_bytes = fh.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
        raise ValueError(f"JSON file exceeds maximum allowed size ({max_bytes} bytes): {path}")
    text = raw_bytes.decode("utf-8")
    if not text.strip():
        raise ValueError(f"Empty JSON input: {path}")
    parsed = load_json_strict(text)
    _assert_finite_json(parsed)
    return parsed


def write_json_file(
    path: str | pathlib.Path,
    payload: Any,
    *,
    anchor: str | pathlib.Path | None = None,
) -> pathlib.Path:
    """Write strict finite-only JSON to a V6-validated non-symlink regular file path."""
    _assert_finite_json(payload)
    safe_path = validate_safe_path(path, anchor=anchor, for_write=True)
    serialized = json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(safe_path, flags, 0o644)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Non-regular output target rejected: {path}")
    except Exception:
        os.close(fd)
        raise
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(serialized)
    return safe_path


def format_jcs_number(value: int | float) -> str:
    """Format finite IEEE-754 binary64 float (or int) per RFC 8785 Section 3.2.2.3 (ES6, V6)."""
    if isinstance(value, bool):
        raise TypeError("Boolean is not a JSON number")
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    if not isinstance(value, float):
        raise TypeError(f"Unsupported numeric type for JCS: {type(value).__name__}")
    if not math.isfinite(value):
        raise ValueError("RFC 8785 forbids NaN/Infinity")
    if value == 0.0:
        return "0"
    sign = "-" if value < 0.0 else ""
    text = repr(abs(value))
    if "e" in text or "E" in text:
        mantissa, exp_str = text.lower().split("e", 1)
        exp10 = int(exp_str)
    else:
        mantissa, exp10 = text, 0

    if "." in mantissa:
        int_part, frac_part = mantissa.split(".", 1)
    else:
        int_part, frac_part = mantissa, ""

    raw_digits = int_part + frac_part
    stripped_lead = raw_digits.lstrip("0")
    lead_zeros = len(raw_digits) - len(stripped_lead)
    digits = stripped_lead.rstrip("0")
    k = len(digits)
    n = len(int_part) - lead_zeros + exp10

    if k <= n <= 21:
        return f"{sign}{digits}{'0' * (n - k)}"
    if 0 < n <= 21:
        return f"{sign}{digits[:n]}.{digits[n:]}"
    if -6 < n <= 0:
        return f"{sign}0.{'0' * (-n)}{digits}"
    exp_out = n - 1
    exp_sign = "+" if exp_out >= 0 else "-"
    if k == 1:
        return f"{sign}{digits}e{exp_sign}{abs(exp_out)}"
    return f"{sign}{digits[0]}.{digits[1:]}e{exp_sign}{abs(exp_out)}"


def rfc8785_jcs(value: Any) -> str:
    """Canonical JSON serialization following RFC 8785 UTF-16BE key ordering and ES6 number rules (V6)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return format_jcs_number(value)
    if isinstance(value, str):
        _assert_no_surrogates(value, label="jcs_str")
        return json.dumps(value, ensure_ascii=False, allow_nan=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(rfc8785_jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        for k in value.keys():
            if not isinstance(k, str):
                raise TypeError(f"JSON object keys must be str, got {type(k).__name__}")
            _assert_no_surrogates(k, label="jcs_key")
        keys = sorted(value.keys(), key=lambda k: k.encode("utf-16-be"))
        parts = [
            json.dumps(k, ensure_ascii=False, allow_nan=False) + ":" + rfc8785_jcs(value[k])
            for k in keys
        ]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"Unsupported JCS value type: {type(value).__name__}")


def _validate_vector(
    vec: Any,
    expected_dim: int | None = None,
    label: str = "vec",
) -> list[float]:
    if not isinstance(vec, (list, tuple)) or len(vec) == 0:
        raise ValueError(f"{label} must be a non-empty list of finite numbers")
    if expected_dim is not None and len(vec) != expected_dim:
        raise ValueError(f"{label} dimension {len(vec)} does not match expected {expected_dim}")
    out: list[float] = []
    for idx, x in enumerate(vec):
        out.append(_to_finite_float(x, f"{label}[{idx}]"))
    return out


def _norm(v: Sequence[float]) -> float:
    n = math.hypot(*v)
    if not math.isfinite(n):
        raise ValueError("Vector norm is not finite")
    return n


def _median(values: Sequence[float]) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    mid = len(s) // 2
    if len(s) % 2 == 1:
        return s[mid]
    return 0.5 * (s[mid - 1] + s[mid])


def _rbf_affinity(a: Sequence[float], b: Sequence[float], sigma: float) -> float:
    """Overflow-safe Gaussian RBF affinity exp(-||a - b||^2 / (2 * sigma^2))."""
    dist = math.hypot(*(x - y for x, y in zip(a, b)))
    if not math.isfinite(dist):
        return 0.0
    scaled = dist / sigma
    if not math.isfinite(scaled) or scaled > 38.0:
        return 0.0
    return math.exp(-0.5 * scaled * scaled)


def _vendi_score_q2_rbf(vecs: Sequence[Sequence[float]], sigma: float) -> float:
    m = len(vecs)
    if m == 0:
        return 0.0
    frob_sq = 0.0
    for i in range(m):
        frob_sq += 1.0
        for j in range(i + 1, m):
            k_ij = _rbf_affinity(vecs[i], vecs[j], sigma)
            frob_sq += 2.0 * (k_ij * k_ij)
    if frob_sq <= 1e-15:
        return float(m)
    return (m * m) / frob_sq


def cosine_sim(a: Sequence[float], b: Sequence[float]) -> float:
    """Exact cosine similarity between two finite equal-length vectors (0.0 if either norm is 0)."""
    va = _validate_vector(a, label="a")
    vb = _validate_vector(b, expected_dim=len(va), label="b")
    na = _norm(va)
    nb = _norm(vb)
    if na == 0.0 or nb == 0.0:
        return 0.0
    sim = sum((x / na) * (y / nb) for x, y in zip(va, vb))
    if not math.isfinite(sim):
        raise ValueError("Cosine similarity is not finite")
    if sim > 1.0:
        return 1.0
    if sim < -1.0:
        return -1.0
    return 0.0 if sim == 0.0 else sim


def centered_vendi_score_order2(
    vectors: Sequence[Sequence[float]],
    eps: float = 1e-12,
    dispersion_tau: float = DEFAULT_DISPERSION_TAU,
) -> dict[str, Any]:
    """Compute Hardened Centered Order-2 Vendi Score VS_2 = m^2 / Tr(K^2) with TT007 v2 damping."""
    eps_val = _to_finite_float(eps, "eps")
    if eps_val < 0.0:
        raise ValueError("eps must be a non-negative finite number")
    tau_val = _to_finite_float(dispersion_tau, "dispersion_tau")
    if tau_val < 0.0:
        raise ValueError("dispersion_tau must be a non-negative finite number")
    if not isinstance(vectors, (list, tuple)):
        raise ValueError("vectors must be a sequence of numeric vectors")
    if len(vectors) == 0:
        return {
            "vs2": 0.0,
            "damped_vs2": 0.0,
            "active_count": 0,
            "effective_residual_count": 0,
            "zero_vectors_filtered": 0,
            "zero_residuals_filtered": 0,
            "min_pairwise_distance": 0.0,
            "median_pairwise_unit_distance": 0.0,
            "dispersion_tau": round(tau_val, 6),
            "dispersion_damping": 0.0,
            "degenerate_collapse": False,
        }

    first = _validate_vector(vectors[0], label="vectors[0]")
    dim = len(first)
    validated: list[list[float]] = [first]
    for idx in range(1, len(vectors)):
        validated.append(_validate_vector(vectors[idx], expected_dim=dim, label=f"vectors[{idx}]"))

    active: list[list[float]] = []
    zero_vectors_filtered = 0
    for v in validated:
        if _norm(v) <= eps_val:
            zero_vectors_filtered += 1
        else:
            active.append(v)

    k = len(active)
    if k == 0:
        return {
            "vs2": 0.0,
            "damped_vs2": 0.0,
            "active_count": 0,
            "effective_residual_count": 0,
            "zero_vectors_filtered": zero_vectors_filtered,
            "zero_residuals_filtered": 0,
            "min_pairwise_distance": 0.0,
            "median_pairwise_unit_distance": 0.0,
            "dispersion_tau": round(tau_val, 6),
            "dispersion_damping": 0.0,
            "degenerate_collapse": False,
        }

    unit_active: list[list[float]] = []
    for v in active:
        nv = _norm(v)
        unit_active.append([x / nv for x in v])

    pairwise_dists: list[float] = []
    if k >= 2:
        min_dist = math.inf
        for i in range(k):
            for j in range(i + 1, k):
                d_ij = math.hypot(
                    *(unit_active[i][c] - unit_active[j][c] for c in range(dim))
                )
                if not math.isfinite(d_ij):
                    raise ValueError("Pairwise distance is not finite")
                pairwise_dists.append(d_ij)
                if d_ij < min_dist:
                    min_dist = d_ij
        med_dist = _median(pairwise_dists)
    else:
        min_dist = 0.0
        med_dist = 0.0

    if k == 1:
        return {
            "vs2": 1.0,
            "damped_vs2": 1.0,
            "active_count": 1,
            "effective_residual_count": 0,
            "zero_vectors_filtered": zero_vectors_filtered,
            "zero_residuals_filtered": 1,
            "min_pairwise_distance": 0.0,
            "median_pairwise_unit_distance": 0.0,
            "dispersion_tau": round(tau_val, 6),
            "dispersion_damping": 0.0,
            "degenerate_collapse": False,
        }

    if tau_val == 0.0:
        damping = 1.0
    else:
        ratio = med_dist / tau_val
        damping = 1.0 if ratio >= 1.0 else (ratio * ratio)

    mean_vec = [sum(v[c] for v in active) / k for c in range(dim)]
    if not all(math.isfinite(m_c) for m_c in mean_vec):
        raise ValueError("Mean vector is not finite")
    unit_residuals: list[list[float]] = []
    zero_residuals_filtered = 0
    for v in active:
        res = [v[c] - mean_vec[c] for c in range(dim)]
        nr = _norm(res)
        if nr <= eps_val:
            zero_residuals_filtered += 1
        else:
            unit_residuals.append([x / nr for x in res])

    m = len(unit_residuals)
    if m == 0:
        return {
            "vs2": 1.0,
            "damped_vs2": 1.0,
            "active_count": k,
            "effective_residual_count": 0,
            "zero_vectors_filtered": zero_vectors_filtered,
            "zero_residuals_filtered": zero_residuals_filtered,
            "min_pairwise_distance": round(min_dist, 6),
            "median_pairwise_unit_distance": round(med_dist, 6),
            "dispersion_tau": round(tau_val, 6),
            "dispersion_damping": round(damping, 6),
            "degenerate_collapse": True,
        }

    tr_k2 = 0.0
    for i in range(m):
        tr_k2 += 1.0
        for j in range(i + 1, m):
            dot_ij = sum(unit_residuals[i][c] * unit_residuals[j][c] for c in range(dim))
            tr_k2 += 2.0 * (dot_ij * dot_ij)

    if not math.isfinite(tr_k2) or tr_k2 <= 0.0:
        raise ValueError("Gram trace is not finite and positive")
    vs2 = (m * m) / tr_k2
    if not math.isfinite(vs2):
        raise ValueError("VS_2 score is not finite")
    vs2 = max(1.0, min(float(m), vs2))
    damped_vs2 = 1.0 + (vs2 - 1.0) * damping
    return {
        "vs2": round(vs2, 6),
        "damped_vs2": round(damped_vs2, 6),
        "active_count": k,
        "effective_residual_count": m,
        "zero_vectors_filtered": zero_vectors_filtered,
        "zero_residuals_filtered": zero_residuals_filtered,
        "min_pairwise_distance": round(min_dist, 6),
        "median_pairwise_unit_distance": round(med_dist, 6),
        "dispersion_tau": round(tau_val, 6),
        "dispersion_damping": round(damping, 6),
        "degenerate_collapse": False,
    }


def _strip_invisible_and_nfkc(token: str) -> str:
    """Normalize Unicode NFKC, fold combining marks, and strip zero-width/control/surrogate chars."""
    nfkc = unicodedata.normalize("NFKC", token)
    nfd = unicodedata.normalize("NFD", nfkc)
    cleaned = "".join(
        ch for ch in nfd
        if unicodedata.category(ch) not in ("Cc", "Cf", "Cs", "Mn")
    )
    return unicodedata.normalize("NFC", cleaned)


def _normalize_token_set(values: Sequence[str] | None) -> set[str]:
    if values is None:
        return set()
    if isinstance(values, (str, bytes)):
        raise ValueError("token collection must be a list/tuple of strings, not a bare string")
    if not isinstance(values, (list, tuple, set, frozenset)):
        raise ValueError("token collection must be a list/tuple/set of strings")
    out: set[str] = set()
    for v in values:
        if not isinstance(v, str):
            raise ValueError(f"token element must be str, got {type(v).__name__}")
        cleaned = _strip_invisible_and_nfkc(v).strip().lower()
        if cleaned:
            out.add(cleaned)
    return out


def canonicalize_allergen(token: str) -> str:
    """Canonicalize an allergen token to EU 1169/2011 Annex II canonical group (Unicode/ZW-hardened)."""
    cleaned = _strip_invisible_and_nfkc(token).strip(" \t\r\n.,;:!?()[]{}\"'`")
    norm = "_".join(cleaned.lower().replace("-", "_").split())
    return EU14_ALLERGEN_ALIASES.get(norm, norm)


def _normalize_allergen_set(values: Sequence[str] | None) -> set[str]:
    if not values:
        return set()
    if isinstance(values, (str, bytes)):
        raise ValueError("allergen collection must be a list/tuple of strings, not a bare string")
    out: set[str] = set()
    for v in values:
        if not isinstance(v, str):
            continue
        cleaned = _strip_invisible_and_nfkc(v)
        if not cleaned.strip():
            continue
        parts = [p for p in _ALLERGEN_COMPOUND_SPLIT_RE.split(cleaned) if p.strip(" \t\r\n.,;:!?\"'`")]
        if len(parts) > 1:
            for part in parts:
                canon = canonicalize_allergen(part)
                if canon:
                    out.add(canon)
        else:
            canon = canonicalize_allergen(cleaned)
            if canon:
                out.add(canon)
    return out


def _validate_allergen_field_schema(raw: Any, field_name: str) -> tuple[bool, str | None]:
    """Fail-closed schema validation for allergens / may_contain fields (rejects ZW-only stubs)."""
    if raw is None:
        return True, None
    if not isinstance(raw, list):
        code = "ALLERGEN_MALFORMED_TYPE" if field_name == "allergens" else "MAY_CONTAIN_MALFORMED_TYPE"
        return False, code
    for elem in raw:
        if not isinstance(elem, str):
            code = (
                "ALLERGEN_MALFORMED_ELEMENT"
                if field_name == "allergens"
                else "MAY_CONTAIN_MALFORMED_ELEMENT"
            )
            return False, code
        visible = _strip_invisible_and_nfkc(elem).strip(" \t\r\n.,;:!?()[]{}\"'`")
        if not visible:
            code = (
                "ALLERGEN_MALFORMED_ELEMENT"
                if field_name == "allergens"
                else "MAY_CONTAIN_MALFORMED_ELEMENT"
            )
            return False, code
    return True, None


def _validate_item_identity(item: dict[str, Any], idx: int) -> tuple[str, str]:
    """Validate catalog item id and name are non-empty control-char-free strings."""
    raw_id = item.get("id")
    raw_name = item.get("name")
    if not isinstance(raw_id, str) or not raw_id.strip():
        raise ValueError(f"catalog[{idx}].id must be a non-empty string")
    if not isinstance(raw_name, str) or not raw_name.strip():
        raise ValueError(f"catalog[{idx}].name must be a non-empty string")
    _assert_no_surrogates(raw_id, label=f"catalog[{idx}].id")
    _assert_no_surrogates(raw_name, label=f"catalog[{idx}].name")
    if any(unicodedata.category(ch) == "Cc" for ch in raw_id):
        raise ValueError(f"catalog[{idx}].id contains forbidden control characters")
    if any(unicodedata.category(ch) == "Cc" for ch in raw_name):
        raise ValueError(f"catalog[{idx}].name contains forbidden control characters")
    return raw_id, raw_name


def _validate_exact_audit_max_pool(val: Any) -> int:
    """Validate exact_audit_max_pool is a bounded non-negative int (rejects bool and DoS values)."""
    if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > MAX_EXACT_AUDIT_POOL:
        raise ValueError(
            f"exact_audit_max_pool must be an integer in [0, {MAX_EXACT_AUDIT_POOL}]"
        )
    return val


def _check_item_safety(
    item: dict[str, Any],
    exclude_allergens: set[str],
    strict_allergens: bool,
    required_tags: set[str],
    max_price_usd: float | None,
) -> list[str]:
    reasons: list[str] = []

    raw_allergens = item.get("allergens")
    allergens_ok, allergens_err = _validate_allergen_field_schema(raw_allergens, "allergens")
    if not allergens_ok and allergens_err is not None:
        reasons.append(allergens_err)
    elif strict_allergens and raw_allergens is None:
        reasons.append("ALLERGEN_UNDECLARED")

    raw_trace = item.get("may_contain")
    trace_ok, trace_err = _validate_allergen_field_schema(raw_trace, "may_contain")
    if not trace_ok and trace_err is not None:
        reasons.append(trace_err)

    if exclude_allergens:
        if allergens_ok and isinstance(raw_allergens, list):
            direct = _normalize_allergen_set(raw_allergens)
            for a in sorted(direct & exclude_allergens):
                reasons.append(f"ALLERGEN_DIRECT:{a}")
        if trace_ok and isinstance(raw_trace, list):
            trace = _normalize_allergen_set(raw_trace)
            for a in sorted(trace & exclude_allergens):
                reasons.append(f"ALLERGEN_TRACE:{a}")

    if required_tags:
        raw_tags = item.get("tags")
        if isinstance(raw_tags, list) and all(isinstance(t, str) for t in raw_tags):
            item_tags = _normalize_token_set(raw_tags)
        else:
            item_tags = set()
        for t in sorted(required_tags - item_tags):
            reasons.append(f"MISSING_TAG:{t}")

    if "price_usd" in item and item["price_usd"] is not None:
        p = item["price_usd"]
        try:
            p_dec = _to_nonneg_decimal(p, "price_usd")
        except ValueError:
            reasons.append("INVALID_PRICE_USD")
        else:
            if max_price_usd is not None:
                cap_dec = _to_nonneg_decimal(max_price_usd, "max_price_usd")
                if p_dec > cap_dec:
                    reasons.append("OVER_MAX_PRICE_USD")
    elif max_price_usd is not None:
        reasons.append("MISSING_PRICE_USD")

    return reasons


def recommend(
    query_vec: Sequence[float],
    catalog: Sequence[dict[str, Any]],
    top_k: int = 2,
    *,
    diversity_lambda: float = 0.0,
    exclude_allergens: Sequence[str] | None = None,
    strict_allergens: bool = False,
    required_tags: Sequence[str] | None = None,
    max_price_usd: float | None = None,
    volatility_pyramid: bool = False,
    candidate_pool_size: int = 25,
    rbf_sigma: float = 1.0,
) -> list[dict[str, Any]]:
    """Recommend top-k items by cosine similarity with optional safety filters, MMR, or PM-VIG pyramid."""
    report = recommend_with_report(
        query_vec,
        catalog,
        top_k=top_k,
        diversity_lambda=diversity_lambda,
        exclude_allergens=exclude_allergens,
        strict_allergens=strict_allergens,
        required_tags=required_tags,
        max_price_usd=max_price_usd,
        volatility_pyramid=volatility_pyramid,
        candidate_pool_size=candidate_pool_size,
        rbf_sigma=rbf_sigma,
        include_receipt=False,
    )
    return report["recommendations"]


def recommend_with_report(
    query_vec: Sequence[float],
    catalog: Sequence[dict[str, Any]],
    top_k: int = 2,
    *,
    diversity_lambda: float = 0.0,
    exclude_allergens: Sequence[str] | None = None,
    strict_allergens: bool = False,
    required_tags: Sequence[str] | None = None,
    max_price_usd: float | None = None,
    volatility_pyramid: bool = False,
    candidate_pool_size: int = 25,
    rbf_sigma: float = 1.0,
    dispersion_tau: float = DEFAULT_DISPERSION_TAU,
    include_receipt: bool = False,
) -> dict[str, Any]:
    """Full deterministic recommendation report with safety exclusions, diversity/pyramid metrics, and optional receipt."""
    q = _validate_vector(query_vec, label="query_vec")
    if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k < 0:
        raise ValueError("top_k must be a non-negative integer")
    lam = _to_finite_float(diversity_lambda, "diversity_lambda")
    if not (0.0 <= lam <= 1.0):
        raise ValueError("diversity_lambda must be in [0.0, 1.0]")
    tau_val = _to_finite_float(dispersion_tau, "dispersion_tau")
    if tau_val < 0.0:
        raise ValueError("dispersion_tau must be a non-negative finite number")
    if max_price_usd is not None:
        max_price_usd = _to_finite_float(max_price_usd, "max_price_usd")
        if max_price_usd < 0.0:
            raise ValueError("max_price_usd must be a non-negative finite number")
    if volatility_pyramid:
        if top_k > 0 and top_k < len(VOLATILITY_TIERS):
            raise ValueError("top_k must be at least 3 when volatility_pyramid is enabled")
        if isinstance(candidate_pool_size, bool) or not isinstance(candidate_pool_size, int) or candidate_pool_size < 1:
            raise ValueError("candidate_pool_size must be a positive integer")
        rbf_sigma = _to_finite_float(rbf_sigma, "rbf_sigma")
        if rbf_sigma <= 0.0:
            raise ValueError("rbf_sigma must be a finite positive number")
    if not isinstance(catalog, (list, tuple)):
        raise ValueError("catalog must be a list of item dicts")

    excl_set = _normalize_allergen_set(exclude_allergens)
    req_tags = _normalize_token_set(required_tags)

    eligible: list[dict[str, Any]] = []
    filtered_out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for idx, item in enumerate(catalog):
        if not isinstance(item, dict):
            raise ValueError(f"catalog[{idx}] must be an object")
        if "id" not in item or "name" not in item or "vec" not in item:
            raise ValueError(f"catalog[{idx}] missing required keys 'id', 'name', or 'vec'")
        item_id, _item_name = _validate_item_identity(item, idx)
        if volatility_pyramid and item_id in seen_ids:
            raise ValueError(f"duplicate catalog item id under volatility_pyramid: {item_id!r}")
        seen_ids.add(item_id)
        vec = _validate_vector(item["vec"], expected_dim=len(q), label=f"catalog[{idx}].vec")
        tier: str | None = None
        if volatility_pyramid:
            raw_tier = item.get("volatility_tier")
            if not isinstance(raw_tier, str) or raw_tier.strip().upper() not in VOLATILITY_TIERS:
                raise ValueError(
                    f"catalog[{idx}] volatility_tier must be one of {VOLATILITY_TIERS}, got {raw_tier!r}"
                )
            tier = raw_tier.strip().upper()
        reasons = _check_item_safety(item, excl_set, strict_allergens, req_tags, max_price_usd)
        if reasons:
            filtered_out.append({"id": item_id, "name": str(item["name"]), "reasons": reasons})
            continue
        rel = cosine_sim(q, vec)
        entry: dict[str, Any] = {
            "_idx": idx,
            "id": item_id,
            "name": str(item["name"]),
            "vec": vec,
            "score": rel,
        }
        if tier is not None:
            entry["volatility_tier"] = tier
            entry["rbf_affinity"] = _rbf_affinity(q, vec, rbf_sigma)
        eligible.append(entry)

    filtered_out.sort(key=lambda x: (x["id"], x["name"]))
    selected: list[dict[str, Any]] = []
    selected_vecs: list[list[float]] = []
    pm_vig_lam = lam if lam > 0.0 else 0.55

    if top_k > 0 and eligible:
        if volatility_pyramid:
            ordered = sorted(eligible, key=lambda x: (-x["rbf_affinity"], -x["score"], x["id"]))
            pool_cap = max(top_k, candidate_pool_size)
            remaining = ordered[:pool_cap]
            present_tiers = {c["volatility_tier"] for c in remaining}
            for t in VOLATILITY_TIERS:
                if t not in present_tiers:
                    for cand in ordered[pool_cap:]:
                        if cand["volatility_tier"] == t:
                            remaining.append(cand)
                            present_tiers.add(t)
                            break

            first = remaining.pop(0)
            selected.append(
                {
                    "id": first["id"],
                    "name": first["name"],
                    "score": round(first["score"], 6),
                    "volatility_tier": first["volatility_tier"],
                    "rbf_affinity": round(first["rbf_affinity"], 6),
                }
            )
            selected_vecs.append(first["vec"])
            selected_affs: list[float] = [first["rbf_affinity"]]
            covered_tiers = {first["volatility_tier"]}

            while remaining and len(selected) < top_k:
                slots_left = top_k - len(selected)
                missing_tiers = set(VOLATILITY_TIERS) - covered_tiers
                if slots_left <= len(missing_tiers):
                    pool = [c for c in remaining if c["volatility_tier"] in missing_tiers]
                    if not pool:
                        pool = remaining
                else:
                    pool = remaining

                best = None
                best_obj = -math.inf
                best_key: tuple[float, float, str] | None = None
                for cand in pool:
                    trial_vecs = selected_vecs + [cand["vec"]]
                    m_trial = len(trial_vecs)
                    mean_aff = (sum(selected_affs) + cand["rbf_affinity"]) / m_trial
                    vs2_rbf = _vendi_score_q2_rbf(trial_vecs, rbf_sigma)
                    obj_val = (1.0 - pm_vig_lam) * mean_aff + pm_vig_lam * (vs2_rbf / m_trial)
                    key = (-obj_val, -cand["rbf_affinity"], cand["id"])
                    if best_key is None or key < best_key:
                        best_key = key
                        best = cand
                        best_obj = obj_val
                if best is None:
                    raise RuntimeError("INTERNAL_EMPTY_VIG_CANDIDATE")
                selected.append(
                    {
                        "id": best["id"],
                        "name": best["name"],
                        "score": round(best["score"], 6),
                        "volatility_tier": best["volatility_tier"],
                        "rbf_affinity": round(best["rbf_affinity"], 6),
                        "pm_vig_objective": round(best_obj, 6),
                    }
                )
                selected_vecs.append(best["vec"])
                selected_affs.append(best["rbf_affinity"])
                covered_tiers.add(best["volatility_tier"])
                remaining = [c for c in remaining if c["_idx"] != best["_idx"]]
        elif lam == 0.0:
            ordered = sorted(eligible, key=lambda x: (-x["score"], x["id"]))
            for cand in ordered[:top_k]:
                selected.append(
                    {
                        "id": cand["id"],
                        "name": cand["name"],
                        "score": round(cand["score"], 6),
                    }
                )
                selected_vecs.append(cand["vec"])
        else:
            remaining = list(eligible)
            while remaining and len(selected) < top_k:
                if not selected:
                    best = min(remaining, key=lambda x: (-x["score"], x["id"]))
                    best_mmr = best["score"]
                else:
                    best = None
                    best_mmr = -math.inf
                    best_key = None
                    for cand in remaining:
                        max_sim = max(cosine_sim(cand["vec"], sv) for sv in selected_vecs)
                        mmr_val = (1.0 - lam) * cand["score"] - lam * max_sim
                        key = (-mmr_val, -cand["score"], cand["id"])
                        if best_key is None or key < best_key:
                            best_key = key
                            best = cand
                            best_mmr = mmr_val
                    if best is None:
                        raise RuntimeError("INTERNAL_EMPTY_MMR_CANDIDATE")
                selected.append(
                    {
                        "id": best["id"],
                        "name": best["name"],
                        "score": round(best["score"], 6),
                        "mmr_score": round(best_mmr, 6),
                    }
                )
                selected_vecs.append(best["vec"])
                remaining = [c for c in remaining if c["_idx"] != best["_idx"]]

    div_metrics = centered_vendi_score_order2(selected_vecs, dispersion_tau=dispersion_tau)
    ok = len(selected) > 0 or top_k == 0
    result: dict[str, Any] = {
        "ok": ok,
        "recommendations": selected,
        "filtered_out": filtered_out,
        "diversity_metrics": div_metrics,
        "summary": {
            "catalog_count": len(catalog),
            "eligible_count": len(eligible),
            "filtered_count": len(filtered_out),
            "returned_count": len(selected),
            "diversity_lambda": round(lam, 6),
            "currency": "USD",
        },
    }
    if volatility_pyramid:
        cov_sorted = sorted({r["volatility_tier"] for r in selected})
        miss_sorted = sorted(set(VOLATILITY_TIERS) - set(cov_sorted))
        result["pyramid_metrics"] = {
            "covered_tiers": cov_sorted,
            "missing_tiers": miss_sorted,
            "pyramid_complete": len(miss_sorted) == 0,
            "candidate_pool_size": candidate_pool_size,
            "rbf_sigma": round(rbf_sigma, 6),
            "pm_vig_lambda": round(pm_vig_lam, 6),
        }
    if not ok:
        result["reason"] = "NO_ELIGIBLE_ITEMS"

    if include_receipt:
        canonical_payload = {
            "schema_version": SCHEMA_VERSION,
            "tool_version": TOOL_VERSION,
            "result": result,
        }
        receipt_sha256 = hashlib.sha256(rfc8785_jcs(canonical_payload).encode("utf-8")).hexdigest()
        result["schema_version"] = SCHEMA_VERSION
        result["receipt_sha256"] = receipt_sha256
    return result


def _substitution_slate_objective(
    entries: Sequence[dict[str, Any]],
    lam: float,
    dispersion_tau: float,
) -> tuple[float, float, dict[str, Any]]:
    m = len(entries)
    mean_sim = sum(e["score"] for e in entries) / m
    div = centered_vendi_score_order2([e["vec"] for e in entries], dispersion_tau=dispersion_tau)
    norm_div = div["damped_vs2"] / float(m)
    obj = (1.0 - lam) * mean_sim + lam * norm_div
    return obj, mean_sim, div


def substitute_allergen(
    query_vec: Sequence[float],
    catalog: Sequence[dict[str, Any]],
    exclude_allergens: Sequence[str],
    *,
    top_k: int = 3,
    diversity_lambda: float = 0.45,
    target_id: str | None = None,
    strict_allergens: bool = True,
    required_tags: Sequence[str] | None = None,
    max_price_usd: float | None = None,
    dispersion_tau: float = DEFAULT_DISPERSION_TAU,
    min_damped_vs2: float | None = None,
    exact_audit_max_pool: int = 16,
    include_receipt: bool = False,
) -> dict[str, Any]:
    """Counterfactual EU-14 allergen-free substitution with TT007 v2 damped VS_2 and exact-vs-greedy audit."""
    q = _validate_vector(query_vec, label="query_vec")
    if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k < 1:
        raise ValueError("top_k must be a positive integer for allergen substitution")
    lam = _to_finite_float(diversity_lambda, "diversity_lambda")
    if not (0.0 <= lam <= 1.0):
        raise ValueError("diversity_lambda must be in [0.0, 1.0]")
    tau_val = _to_finite_float(dispersion_tau, "dispersion_tau")
    if tau_val < 0.0:
        raise ValueError("dispersion_tau must be a non-negative finite number")
    if min_damped_vs2 is not None:
        min_damped_vs2 = _to_finite_float(min_damped_vs2, "min_damped_vs2")
        if min_damped_vs2 < 0.0:
            raise ValueError("min_damped_vs2 must be a non-negative finite number")
    if max_price_usd is not None:
        max_price_usd = _to_finite_float(max_price_usd, "max_price_usd")
        if max_price_usd < 0.0:
            raise ValueError("max_price_usd must be a non-negative finite number")
    exact_audit_max_pool = _validate_exact_audit_max_pool(exact_audit_max_pool)
    if not isinstance(catalog, (list, tuple)):
        raise ValueError("catalog must be a list of item dicts")

    excl_set = _normalize_allergen_set(exclude_allergens)
    if not excl_set:
        raise ValueError("exclude_allergens must contain at least one allergen token")
    req_tags = _normalize_token_set(required_tags)

    eligible: list[dict[str, Any]] = []
    filtered_out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(catalog):
        if not isinstance(item, dict):
            raise ValueError(f"catalog[{idx}] must be an object")
        if "id" not in item or "name" not in item or "vec" not in item:
            raise ValueError(f"catalog[{idx}] missing required keys 'id', 'name', or 'vec'")
        item_id, _item_name = _validate_item_identity(item, idx)
        if item_id in seen_ids:
            raise ValueError(f"duplicate catalog item id: {item_id!r}")
        seen_ids.add(item_id)
        vec = _validate_vector(item["vec"], expected_dim=len(q), label=f"catalog[{idx}].vec")
        if target_id is not None and item_id == str(target_id):
            filtered_out.append({"id": item_id, "name": str(item["name"]), "reasons": ["TARGET_ITEM_EXCLUDED"]})
            continue
        reasons = _check_item_safety(item, excl_set, strict_allergens, req_tags, max_price_usd)
        if reasons:
            filtered_out.append({"id": item_id, "name": str(item["name"]), "reasons": reasons})
            continue
        eligible.append(
            {
                "_idx": idx,
                "id": item_id,
                "name": str(item["name"]),
                "vec": vec,
                "score": cosine_sim(q, vec),
                "price_usd": item.get("price_usd"),
                "allergens": list(item.get("allergens") or []),
                "may_contain": list(item.get("may_contain") or []),
            }
        )

    filtered_out.sort(key=lambda x: (x["id"], x["name"]))
    selected_entries: list[dict[str, Any]] = []
    remaining = list(eligible)

    while remaining and len(selected_entries) < top_k:
        best = None
        best_obj = -math.inf
        best_key: tuple[float, float, str] | None = None
        for cand in remaining:
            trial = selected_entries + [cand]
            obj_val, _, _ = _substitution_slate_objective(trial, lam, tau_val)
            key = (-obj_val, -cand["score"], cand["id"])
            if best_key is None or key < best_key:
                best_key = key
                best = cand
                best_obj = obj_val
        if best is None:
            raise RuntimeError("INTERNAL_EMPTY_BLEND_CANDIDATE")
        selected_entries.append(best)
        remaining = [c for c in remaining if c["_idx"] != best["_idx"]]

    leak_ids: list[str] = []
    for e in selected_entries:
        direct_norm = _normalize_allergen_set(e["allergens"])
        trace_norm = _normalize_allergen_set(e["may_contain"])
        if (direct_norm | trace_norm) & excl_set:
            leak_ids.append(e["id"])

    substitutes = [
        {
            "id": e["id"],
            "name": e["name"],
            "flavor_fidelity": round(e["score"], 6),
            "price_usd": e["price_usd"],
        }
        for e in selected_entries
    ]

    if selected_entries:
        greedy_obj, mean_fidelity, div_metrics = _substitution_slate_objective(selected_entries, lam, tau_val)
    else:
        greedy_obj = 0.0
        mean_fidelity = 0.0
        div_metrics = centered_vendi_score_order2([], dispersion_tau=tau_val)

    exact_audit: dict[str, Any] = {"computed": False}
    k_actual = len(selected_entries)
    if k_actual > 0 and len(eligible) <= exact_audit_max_pool and k_actual <= 4:
        best_exact_obj = -math.inf
        best_exact_ids: list[str] = []
        for combo in itertools.combinations(eligible, k_actual):
            c_obj, _, _ = _substitution_slate_objective(combo, lam, tau_val)
            c_ids = sorted(c["id"] for c in combo)
            if c_obj > best_exact_obj + 1e-12 or (abs(c_obj - best_exact_obj) <= 1e-12 and (not best_exact_ids or c_ids < best_exact_ids)):
                best_exact_obj = c_obj
                best_exact_ids = c_ids
        ratio = 1.0 if best_exact_obj <= 1e-12 else min(1.0, greedy_obj / best_exact_obj)
        exact_audit = {
            "computed": True,
            "pool_size": len(eligible),
            "slate_size": k_actual,
            "greedy_objective": round(greedy_obj, 6),
            "exact_objective": round(best_exact_obj, 6),
            "greedy_to_exact_ratio": round(ratio, 6),
            "exact_slate_ids": best_exact_ids,
        }

    reason: str | None = None
    if not selected_entries:
        ok = False
        reason = "NO_ELIGIBLE_SUBSTITUTES"
    elif leak_ids:
        ok = False
        reason = "ALLERGEN_LEAK_DETECTED"
    elif min_damped_vs2 is not None and div_metrics["damped_vs2"] < min_damped_vs2:
        ok = False
        reason = "CLONE_MIRAGE_DISPERSION_COLLAPSE"
    else:
        ok = True

    result: dict[str, Any] = {
        "ok": ok,
        "substitutes": substitutes,
        "filtered_out": filtered_out,
        "diversity_metrics": div_metrics,
        "safety_proof": {
            "zero_allergen_leaks": len(leak_ids) == 0,
            "leak_ids": leak_ids,
            "excluded_allergens": sorted(excl_set),
            "strict_allergens": strict_allergens,
            "eu14_recognized": sorted(excl_set & EU14_ALLERGENS),
        },
        "exact_audit": exact_audit,
        "summary": {
            "catalog_count": len(catalog),
            "eligible_count": len(eligible),
            "filtered_count": len(filtered_out),
            "returned_count": len(substitutes),
            "mean_flavor_fidelity": round(mean_fidelity, 6),
            "objective_score": round(greedy_obj, 6),
            "diversity_lambda": round(lam, 6),
            "currency": "USD",
        },
    }
    if reason is not None:
        result["reason"] = reason

    if include_receipt:
        canonical_payload = {
            "schema_version": SCHEMA_VERSION,
            "tool_version": TOOL_VERSION,
            "result": result,
        }
        receipt_sha256 = hashlib.sha256(rfc8785_jcs(canonical_payload).encode("utf-8")).hexdigest()
        result["schema_version"] = SCHEMA_VERSION
        result["receipt_sha256"] = receipt_sha256
    return result


def _to_nonneg_decimal(value: Any, label: str) -> Decimal:
    if isinstance(value, bool) or value is None:
        raise ValueError(f"{label} must be a non-negative finite number")
    if isinstance(value, Decimal):
        d = value
    elif isinstance(value, int):
        d = Decimal(value)
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{label} must be finite")
        d = Decimal(str(value))
    elif isinstance(value, str):
        s = value.strip()
        if not s:
            raise ValueError(f"{label} must not be empty")
        try:
            d = Decimal(s)
        except InvalidOperation as exc:
            raise ValueError(f"{label} must be a valid decimal number") from exc
    else:
        raise ValueError(f"{label} must be a valid decimal number")
    if not d.is_finite() or d < Decimal("0"):
        raise ValueError(f"{label} must be a non-negative finite number")
    if d > MAX_PRICE_USD_DECIMAL:
        raise ValueError(f"{label} exceeds maximum supported USD bound ({MAX_PRICE_USD_DECIMAL})")
    if d != Decimal("0") and d.adjusted() < MIN_DECIMAL_EXPONENT:
        raise ValueError(f"{label} exponent below minimum supported precision ({MIN_DECIMAL_EXPONENT})")
    if not math.isfinite(float(d)):
        raise ValueError(f"{label} overflows finite float")
    return d


def _bundle_objective(
    entries: Sequence[dict[str, Any]],
    lam: float,
    dispersion_tau: float,
) -> tuple[float, float, dict[str, Any]]:
    if not entries:
        return 0.0, 0.0, centered_vendi_score_order2([], dispersion_tau=dispersion_tau)
    total_sim = sum(max(0.0, e["score"]) for e in entries)
    mean_sim = sum(e["score"] for e in entries) / len(entries)
    div = centered_vendi_score_order2([e["vec"] for e in entries], dispersion_tau=dispersion_tau)
    obj = (1.0 - lam) * total_sim + lam * div["damped_vs2"]
    return obj, mean_sim, div


def _run_knapsack_greedy(
    eligible: Sequence[dict[str, Any]],
    max_budget_dec: Decimal,
    min_items: int,
    max_items: int,
    lam: float,
    dispersion_tau: float,
    *,
    density_mode: bool,
) -> tuple[list[dict[str, Any]], float, Decimal]:
    selected: list[dict[str, Any]] = []
    remaining = list(eligible)
    spent = Decimal("0")
    cur_obj = 0.0
    best_valid: list[dict[str, Any]] = []
    best_valid_obj = -math.inf
    best_valid_cost = Decimal("0")
    cost_floor = Decimal("0.01")

    while remaining and len(selected) < max_items:
        feasible = [c for c in remaining if spent + c["price_dec"] <= max_budget_dec]
        if not feasible:
            break
        best_cand = None
        best_key: tuple[float, float, float, Decimal, str] | None = None
        best_next_obj = cur_obj
        for cand in feasible:
            trial = selected + [cand]
            next_obj, _, _ = _bundle_objective(trial, lam, dispersion_tau)
            gain = next_obj - cur_obj
            if len(selected) >= min_items and gain <= 1e-12:
                continue
            if density_mode:
                denom = float(cand["price_dec"] if cand["price_dec"] >= cost_floor else cost_floor)
                primary = gain / denom
            else:
                primary = gain
            key = (-primary, -gain, -cand["score"], cand["price_dec"], cand["id"])
            if best_key is None or key < best_key:
                best_key = key
                best_cand = cand
                best_next_obj = next_obj
        if best_cand is None:
            break
        selected.append(best_cand)
        spent += best_cand["price_dec"]
        cur_obj = best_next_obj
        remaining = [c for c in remaining if c["_idx"] != best_cand["_idx"]]
        if len(selected) >= min_items:
            if (
                not best_valid
                or cur_obj > best_valid_obj + 1e-12
                or (abs(cur_obj - best_valid_obj) <= 1e-12 and spent < best_valid_cost)
            ):
                best_valid = list(selected)
                best_valid_obj = cur_obj
                best_valid_cost = spent

    if not best_valid:
        return [], 0.0, Decimal("0")
    return best_valid, best_valid_obj, best_valid_cost


def optimize_bundle(
    query_vec: Sequence[float],
    catalog: Sequence[dict[str, Any]],
    max_total_budget_usd: float | int | str | Decimal,
    *,
    min_items: int = 1,
    max_items: int = 3,
    diversity_lambda: float = 0.45,
    exclude_allergens: Sequence[str] | None = None,
    strict_allergens: bool = True,
    required_tags: Sequence[str] | None = None,
    max_item_price_usd: float | int | str | Decimal | None = None,
    dispersion_tau: float = DEFAULT_DISPERSION_TAU,
    min_damped_vs2: float | None = None,
    exact_audit_max_pool: int = 16,
    include_receipt: bool = False,
) -> dict[str, Any]:
    """Dual-pass Knapsack-VIG budget-constrained tasting bundle optimizer with exact Decimal USD accounting."""
    q = _validate_vector(query_vec, label="query_vec")
    max_budget_dec = _to_nonneg_decimal(max_total_budget_usd, "max_total_budget_usd")
    if isinstance(min_items, bool) or not isinstance(min_items, int) or min_items < 1:
        raise ValueError("min_items must be a positive integer")
    if isinstance(max_items, bool) or not isinstance(max_items, int) or max_items < min_items:
        raise ValueError("max_items must be an integer >= min_items")
    lam = _to_finite_float(diversity_lambda, "diversity_lambda")
    if not (0.0 <= lam <= 1.0):
        raise ValueError("diversity_lambda must be in [0.0, 1.0]")
    tau_val = _to_finite_float(dispersion_tau, "dispersion_tau")
    if tau_val < 0.0:
        raise ValueError("dispersion_tau must be a non-negative finite number")
    if min_damped_vs2 is not None:
        min_damped_vs2 = _to_finite_float(min_damped_vs2, "min_damped_vs2")
        if min_damped_vs2 < 0.0:
            raise ValueError("min_damped_vs2 must be a non-negative finite number")
    exact_audit_max_pool = _validate_exact_audit_max_pool(exact_audit_max_pool)
    max_item_dec: Decimal | None = None
    if max_item_price_usd is not None:
        max_item_dec = _to_nonneg_decimal(max_item_price_usd, "max_item_price_usd")
    if not isinstance(catalog, (list, tuple)):
        raise ValueError("catalog must be a list of item dicts")

    excl_set = _normalize_allergen_set(exclude_allergens)
    req_tags = _normalize_token_set(required_tags)

    eligible: list[dict[str, Any]] = []
    filtered_out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(catalog):
        if not isinstance(item, dict):
            raise ValueError(f"catalog[{idx}] must be an object")
        if "id" not in item or "name" not in item or "vec" not in item:
            raise ValueError(f"catalog[{idx}] missing required keys 'id', 'name', or 'vec'")
        item_id, _item_name = _validate_item_identity(item, idx)
        if item_id in seen_ids:
            raise ValueError(f"duplicate catalog item id: {item_id!r}")
        seen_ids.add(item_id)
        vec = _validate_vector(item["vec"], expected_dim=len(q), label=f"catalog[{idx}].vec")
        reasons: list[str] = []
        price_dec: Decimal | None = None
        if "price_usd" not in item or item["price_usd"] is None:
            reasons.append("PRICE_MISSING_OR_INVALID")
        else:
            try:
                price_dec = _to_nonneg_decimal(item["price_usd"], f"catalog[{idx}].price_usd")
            except ValueError:
                reasons.append("PRICE_MISSING_OR_INVALID")
        if price_dec is not None:
            if max_item_dec is not None and price_dec > max_item_dec:
                reasons.append("OVER_MAX_ITEM_PRICE_USD")
            if price_dec > max_budget_dec:
                reasons.append("EXCEEDS_TOTAL_BUDGET_USD")
        safety_item = {k: v for k, v in item.items() if k != "price_usd"}
        safety_reasons = _check_item_safety(safety_item, excl_set, strict_allergens, req_tags, None)
        for r in safety_reasons:
            if r not in reasons:
                reasons.append(r)
        if reasons:
            filtered_out.append({"id": item_id, "name": str(item["name"]), "reasons": reasons})
            continue
        if price_dec is None:
            raise RuntimeError("INTERNAL_MISSING_ELIGIBLE_PRICE")
        eligible.append(
            {
                "_idx": idx,
                "id": item_id,
                "name": str(item["name"]),
                "vec": vec,
                "score": cosine_sim(q, vec),
                "price_dec": price_dec,
                "price_usd": float(price_dec),
                "allergens": list(item.get("allergens") or []),
                "may_contain": list(item.get("may_contain") or []),
            }
        )

    filtered_out.sort(key=lambda x: (x["id"], x["name"]))

    cand_density, obj_density, cost_density = _run_knapsack_greedy(
        eligible, max_budget_dec, min_items, max_items, lam, tau_val, density_mode=True
    )
    cand_unit, obj_unit, cost_unit = _run_knapsack_greedy(
        eligible, max_budget_dec, min_items, max_items, lam, tau_val, density_mode=False
    )

    selected_entries: list[dict[str, Any]] = []
    winning_strategy = "none"
    if cand_density and cand_unit:
        d_ids = sorted(e["id"] for e in cand_density)
        u_ids = sorted(e["id"] for e in cand_unit)
        if obj_density > obj_unit + 1e-12 or (
            abs(obj_density - obj_unit) <= 1e-12
            and (cost_density < cost_unit or (cost_density == cost_unit and d_ids <= u_ids))
        ):
            selected_entries = cand_density
            winning_strategy = "cost_density_greedy"
        else:
            selected_entries = cand_unit
            winning_strategy = "unit_gain_greedy"
    elif cand_density:
        selected_entries = cand_density
        winning_strategy = "cost_density_greedy"
    elif cand_unit:
        selected_entries = cand_unit
        winning_strategy = "unit_gain_greedy"

    leak_ids: list[str] = []
    total_cost_dec = Decimal("0")
    for e in selected_entries:
        total_cost_dec += e["price_dec"]
        if excl_set:
            direct_norm = _normalize_allergen_set(e["allergens"])
            trace_norm = _normalize_allergen_set(e["may_contain"])
            if (direct_norm | trace_norm) & excl_set:
                leak_ids.append(e["id"])

    bundle_items = [
        {
            "id": e["id"],
            "name": e["name"],
            "flavor_fidelity": round(e["score"], 6),
            "price_usd": f"{e['price_dec']:.4f}",
        }
        for e in selected_entries
    ]

    greedy_obj, mean_fidelity, div_metrics = _bundle_objective(selected_entries, lam, tau_val)

    exact_audit: dict[str, Any] = {"computed": False}
    if eligible and len(eligible) <= exact_audit_max_pool and max_items <= 4:
        best_exact_obj = -math.inf
        best_exact_ids: list[str] = []
        best_exact_cost = Decimal("0")
        found_exact = False
        upper_k = min(max_items, len(eligible))
        for k_size in range(min_items, upper_k + 1):
            for combo in itertools.combinations(eligible, k_size):
                c_cost = sum((c["price_dec"] for c in combo), Decimal("0"))
                if c_cost > max_budget_dec:
                    continue
                c_obj, _, _ = _bundle_objective(combo, lam, tau_val)
                c_ids = sorted(c["id"] for c in combo)
                if (
                    not found_exact
                    or c_obj > best_exact_obj + 1e-12
                    or (
                        abs(c_obj - best_exact_obj) <= 1e-12
                        and (c_cost < best_exact_cost or (c_cost == best_exact_cost and c_ids < best_exact_ids))
                    )
                ):
                    found_exact = True
                    best_exact_obj = c_obj
                    best_exact_ids = c_ids
                    best_exact_cost = c_cost
        if found_exact:
            ratio = 1.0 if best_exact_obj <= 1e-12 else min(1.0, greedy_obj / best_exact_obj)
            exact_audit = {
                "computed": True,
                "pool_size": len(eligible),
                "min_items": min_items,
                "max_items": max_items,
                "greedy_objective": round(greedy_obj, 6),
                "exact_objective": round(best_exact_obj, 6),
                "greedy_to_exact_ratio": round(ratio, 6),
                "exact_bundle_ids": best_exact_ids,
                "exact_total_cost_usd": f"{best_exact_cost:.4f}",
            }

    budget_respected = total_cost_dec <= max_budget_dec
    min_items_met = len(selected_entries) >= min_items
    max_items_respected = len(selected_entries) <= max_items

    reason: str | None = None
    if not selected_entries or not min_items_met:
        ok = False
        reason = "BUDGET_INFEASIBLE"
    elif not budget_respected:
        ok = False
        reason = "BUDGET_EXCEEDED"
    elif leak_ids:
        ok = False
        reason = "ALLERGEN_LEAK_DETECTED"
    elif min_damped_vs2 is not None and div_metrics["damped_vs2"] < min_damped_vs2:
        ok = False
        reason = "CLONE_MIRAGE_DISPERSION_COLLAPSE"
    else:
        ok = True

    result: dict[str, Any] = {
        "ok": ok,
        "bundle": bundle_items,
        "filtered_out": filtered_out,
        "diversity_metrics": div_metrics,
        "budget_proof": {
            "max_total_budget_usd": f"{max_budget_dec:.4f}",
            "total_cost_usd": f"{total_cost_dec:.4f}",
            "remaining_budget_usd": f"{(max_budget_dec - total_cost_dec):.4f}",
            "budget_respected": budget_respected,
            "min_items_met": min_items_met,
            "max_items_respected": max_items_respected,
            "currency": "USD",
        },
        "safety_proof": {
            "zero_allergen_leaks": len(leak_ids) == 0,
            "leak_ids": leak_ids,
            "excluded_allergens": sorted(excl_set),
            "strict_allergens": strict_allergens,
            "eu14_recognized": sorted(excl_set & EU14_ALLERGENS),
        },
        "exact_audit": exact_audit,
        "summary": {
            "catalog_count": len(catalog),
            "eligible_count": len(eligible),
            "filtered_count": len(filtered_out),
            "returned_count": len(bundle_items),
            "winning_strategy": winning_strategy,
            "mean_flavor_fidelity": round(mean_fidelity, 6),
            "objective_score": round(greedy_obj, 6),
            "diversity_lambda": round(lam, 6),
            "total_cost_usd": f"{total_cost_dec:.4f}",
            "currency": "USD",
        },
    }
    if reason is not None:
        result["reason"] = reason

    if include_receipt:
        canonical_payload = {
            "schema_version": SCHEMA_VERSION,
            "tool_version": TOOL_VERSION,
            "result": result,
        }
        receipt_sha256 = hashlib.sha256(rfc8785_jcs(canonical_payload).encode("utf-8")).hexdigest()
        result["schema_version"] = SCHEMA_VERSION
        result["receipt_sha256"] = receipt_sha256
    return result


def optimize_group_menu(
    guests: Sequence[dict[str, Any]],
    catalog: Sequence[dict[str, Any]],
    max_total_budget_usd: float | int | str | Decimal,
    **kwargs: Any,
) -> dict[str, Any]:
    """Multi-guest (2..12) EU-14 allergen-safe USD group menu optimizer (TT011 Nash+Vendi & Leximin)."""
    from tastetwin_group_nash_menu import optimize_group_menu as _opt_group

    return _opt_group(guests, catalog, max_total_budget_usd, **kwargs)


def audit_catalog(
    catalog: Sequence[dict[str, Any]],
    *,
    min_vs2: float = 3.0,
    dispersion_tau: float = DEFAULT_DISPERSION_TAU,
    strict_allergens: bool = False,
    include_receipt: bool = False,
) -> dict[str, Any]:
    """Audit catalog integrity, zero-vector stubs, TT007 clone-mirage dispersion, safety, and centered VS_2."""
    if not isinstance(catalog, (list, tuple)):
        raise ValueError("catalog must be a list of item dicts")
    min_vs2_val = _to_finite_float(min_vs2, "min_vs2")
    if min_vs2_val < 0.0:
        raise ValueError("min_vs2 must be a non-negative finite number")
    tau_val = _to_finite_float(dispersion_tau, "dispersion_tau")
    if tau_val < 0.0:
        raise ValueError("dispersion_tau must be a non-negative finite number")

    findings: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    dup_ids: set[str] = set()
    invalid_vec_ids: list[str] = []
    zero_stub_ids: list[str] = []
    safety_issues: list[dict[str, Any]] = []
    malformed_allergen_issues: list[dict[str, Any]] = []
    valid_vecs: list[list[float]] = []
    vec_hash_map: dict[str, list[str]] = {}
    expected_dim: int | None = None

    for idx, item in enumerate(catalog):
        if not isinstance(item, dict):
            invalid_vec_ids.append(f"index:{idx}")
            continue
        raw_id_val = item.get("id")
        id_invalid = False
        if not isinstance(raw_id_val, str) or not raw_id_val.strip():
            id_invalid = True
        else:
            if any(0xD800 <= ord(ch) <= 0xDFFF or unicodedata.category(ch) == "Cc" for ch in raw_id_val):
                id_invalid = True
        item_id = raw_id_val if isinstance(raw_id_val, str) and raw_id_val.strip() else f"index:{idx}"
        if item_id in seen_ids:
            dup_ids.add(item_id)
        seen_ids.add(item_id)

        try:
            v = _validate_vector(item.get("vec"), expected_dim=expected_dim, label=f"{item_id}.vec")
            if expected_dim is None:
                expected_dim = len(v)
            valid_vecs.append(v)
            if _norm(v) <= 1e-12:
                zero_stub_ids.append(item_id)
            else:
                vh = hashlib.sha256(rfc8785_jcs(v).encode("utf-8")).hexdigest()[:16]
                vec_hash_map.setdefault(vh, []).append(item_id)
        except ValueError:
            invalid_vec_ids.append(item_id)

        reasons = _check_item_safety(item, set(), strict_allergens, set(), None)
        if id_invalid:
            reasons.append("INVALID_ITEM_ID")
        malformed_reasons = [r for r in reasons if "MALFORMED" in r]
        other_reasons = [r for r in reasons if "MALFORMED" not in r]
        if malformed_reasons:
            malformed_allergen_issues.append({"id": item_id, "reasons": malformed_reasons})
        if other_reasons:
            safety_issues.append({"id": item_id, "reasons": other_reasons})

    if dup_ids:
        findings.append({"rule_id": "TT001", "details": sorted(dup_ids)})
    if invalid_vec_ids:
        findings.append({"rule_id": "TT002", "details": sorted(invalid_vec_ids)})
    if zero_stub_ids:
        findings.append({"rule_id": "TT003", "details": sorted(zero_stub_ids)})

    dup_vec_groups = [
        {"vector_sha256": h, "ids": sorted(ids)}
        for h, ids in sorted(vec_hash_map.items())
        if len(ids) > 1
    ]
    if dup_vec_groups:
        findings.append({"rule_id": "TT004", "details": dup_vec_groups})
    if safety_issues:
        safety_issues.sort(key=lambda x: x["id"])
        findings.append({"rule_id": "TT005", "details": safety_issues})
    if malformed_allergen_issues:
        malformed_allergen_issues.sort(key=lambda x: x["id"])
        findings.append({"rule_id": "TT008", "details": malformed_allergen_issues})

    div_metrics = centered_vendi_score_order2(valid_vecs, dispersion_tau=tau_val)
    if div_metrics["vs2"] < min_vs2_val:
        findings.append(
            {
                "rule_id": "TT006",
                "observed_vs2": div_metrics["vs2"],
                "min_vs2_required": round(min_vs2_val, 6),
            }
        )
    if (
        tau_val > 0.0
        and div_metrics["active_count"] >= 2
        and div_metrics["median_pairwise_unit_distance"] < tau_val
        and div_metrics["damped_vs2"] < min_vs2_val
    ):
        findings.append(
            {
                "rule_id": "TT007",
                "observed_vs2": div_metrics["vs2"],
                "observed_damped_vs2": div_metrics["damped_vs2"],
                "median_pairwise_unit_distance": div_metrics["median_pairwise_unit_distance"],
                "dispersion_tau": div_metrics["dispersion_tau"],
                "min_vs2_required": round(min_vs2_val, 6),
            }
        )

    ok = len(findings) == 0
    result: dict[str, Any] = {
        "ok": ok,
        "diversity_metrics": div_metrics,
        "summary": {
            "catalog_count": len(catalog),
            "valid_vector_count": len(valid_vecs),
            "dimension": expected_dim or 0,
            "finding_count": len(findings),
            "currency": "USD",
        },
        "findings": findings,
    }
    if include_receipt:
        canonical_payload = {
            "schema_version": SCHEMA_VERSION,
            "tool_version": TOOL_VERSION,
            "result": result,
        }
        receipt_sha256 = hashlib.sha256(rfc8785_jcs(canonical_payload).encode("utf-8")).hexdigest()
        result["schema_version"] = SCHEMA_VERSION
        result["receipt_sha256"] = receipt_sha256
    return result


def build_sarif_report(
    audit_result: dict[str, Any],
    *,
    input_uri: str = "catalog.json",
) -> dict[str, Any]:
    """Convert an audit_catalog() or group-menu result into an OASIS SARIF v2.1.0 report."""
    if not isinstance(input_uri, str) or not input_uri.strip():
        raise ValueError("input_uri must be a non-empty string")
    _assert_no_surrogates(input_uri, label="input_uri")
    if any(ord(ch) == _FORBIDDEN_CURRENCY_CP or unicodedata.category(ch) == "Cc" for ch in input_uri):
        raise ValueError("input_uri contains forbidden control characters or currency symbol")
    norm_uri = input_uri.replace("\\", "/")
    if ".." in norm_uri.split("/"):
        raise ValueError("input_uri must not contain parent-directory traversal segments")

    finding_rule_ids = {str(f.get("rule_id", "")) for f in audit_result.get("findings", [])}
    include_tt011 = audit_result.get("rule_id") == "TT011" or "TT011" in finding_rule_ids
    rules = [
        {
            "id": rule_id,
            "name": meta["name"],
            "shortDescription": {"text": meta["short"]},
            "defaultConfiguration": {"level": "error"},
        }
        for rule_id, meta in sorted(AUDIT_RULE_METADATA.items())
        if rule_id != "TT011" or include_tt011
    ]
    results: list[dict[str, Any]] = []
    for finding in audit_result.get("findings", []):
        rule_id = str(finding.get("rule_id", "TT000"))
        meta = AUDIT_RULE_METADATA.get(rule_id, {"name": rule_id, "short": "Audit finding"})
        detail_summary = json.dumps(
            {k: v for k, v in finding.items() if k != "rule_id"},
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        )
        results.append(
            {
                "ruleId": rule_id,
                "level": "error",
                "message": {"text": f"{meta['short']} Details: {detail_summary}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(input_uri)},
                        }
                    }
                ],
            }
        )
    sarif_schema_key = bytes([_FORBIDDEN_CURRENCY_CP]).decode("ascii") + "schema"
    sarif_obj: dict[str, Any] = {
        sarif_schema_key: SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "tastetwin",
                        "version": TOOL_VERSION,
                        "informationUri": SARIF_INFORMATION_URI,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "ok": bool(audit_result.get("ok", False)),
                    "schema_version": SCHEMA_VERSION,
                    "currency": "USD",
                },
            }
        ],
    }
    return sarif_obj


def _load_json_file(
    path: pathlib.Path,
    *,
    anchor: pathlib.Path | None = None,
) -> Any:
    return load_json_file(path, anchor=anchor)


def main(argv: list[str] | None = None) -> int:
    import sys

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0].startswith("-") and raw_argv[0] not in ("-h", "--help"):
        raw_argv = ["recommend", *raw_argv]

    ap = argparse.ArgumentParser(prog="tastetwin")
    sub = ap.add_subparsers(dest="command", required=True)

    p_rec = sub.add_parser("recommend", help="Rank flavor catalog items with optional MMR, PM-VIG pyramid & allergen filters")
    p_rec.add_argument("--input", required=True, type=pathlib.Path, help="Path to JSON input with query_vec and catalog")
    p_rec.add_argument("--top-k", type=int, default=3)
    p_rec.add_argument("--diversity-lambda", type=float, default=0.0)
    p_rec.add_argument("--exclude-allergen", action="append", default=[])
    p_rec.add_argument("--strict-allergens", action="store_true")
    p_rec.add_argument("--require-tag", action="append", default=[])
    p_rec.add_argument("--max-price-usd", type=float, default=None)
    p_rec.add_argument("--volatility-pyramid", action="store_true")
    p_rec.add_argument("--candidate-pool-size", type=int, default=25)
    p_rec.add_argument("--rbf-sigma", type=float, default=1.0)
    p_rec.add_argument("--dispersion-tau", type=float, default=DEFAULT_DISPERSION_TAU)
    p_rec.add_argument("--receipt", action="store_true")
    p_rec.add_argument("--output", type=pathlib.Path, default=None)
    p_rec.add_argument("--anchor", type=pathlib.Path, default=None, help="Optional anchor directory for V6 path containment")

    p_aud = sub.add_parser("audit-catalog", help="Audit catalog integrity, zero-stub mirage, TT007 dispersion, and centered VS_2")
    p_aud.add_argument("--input", required=True, type=pathlib.Path, help="Path to JSON file containing catalog list or {catalog: [...]}")
    p_aud.add_argument("--min-vs2", type=float, default=3.0)
    p_aud.add_argument("--dispersion-tau", type=float, default=DEFAULT_DISPERSION_TAU)
    p_aud.add_argument("--strict-allergens", action="store_true")
    p_aud.add_argument("--receipt", action="store_true")
    p_aud.add_argument("--sarif", type=pathlib.Path, default=None, help="Optional output path for OASIS SARIF v2.1.0 report")
    p_aud.add_argument("--output", type=pathlib.Path, default=None)
    p_aud.add_argument("--anchor", type=pathlib.Path, default=None, help="Optional anchor directory for V6 path containment")

    p_sub = sub.add_parser("substitute-allergen", help="Counterfactual EU-14 allergen-free substitution with TT007 damped VS_2")
    p_sub.add_argument("--input", required=True, type=pathlib.Path, help="Path to JSON input with query_vec and catalog")
    p_sub.add_argument("--exclude-allergen", action="append", required=True)
    p_sub.add_argument("--top-k", type=int, default=3)
    p_sub.add_argument("--diversity-lambda", type=float, default=0.45)
    p_sub.add_argument("--target-id", type=str, default=None)
    p_sub.add_argument("--non-strict-allergens", action="store_true")
    p_sub.add_argument("--require-tag", action="append", default=[])
    p_sub.add_argument("--max-price-usd", type=float, default=None)
    p_sub.add_argument("--dispersion-tau", type=float, default=DEFAULT_DISPERSION_TAU)
    p_sub.add_argument("--min-damped-vs2", type=float, default=None)
    p_sub.add_argument("--receipt", action="store_true")
    p_sub.add_argument("--output", type=pathlib.Path, default=None)
    p_sub.add_argument("--anchor", type=pathlib.Path, default=None, help="Optional anchor directory for V6 path containment")

    p_bnd = sub.add_parser("optimize-bundle", help="Budget-constrained Knapsack-VIG tasting bundle optimizer (exact Decimal USD)")
    p_bnd.add_argument("--input", required=True, type=pathlib.Path, help="Path to JSON input with query_vec and catalog")
    p_bnd.add_argument("--max-budget-usd", required=True, type=str, help="Exact total bundle budget cap in USD")
    p_bnd.add_argument("--min-items", type=int, default=1)
    p_bnd.add_argument("--max-items", type=int, default=3)
    p_bnd.add_argument("--diversity-lambda", type=float, default=0.45)
    p_bnd.add_argument("--exclude-allergen", action="append", default=[])
    p_bnd.add_argument("--non-strict-allergens", action="store_true")
    p_bnd.add_argument("--require-tag", action="append", default=[])
    p_bnd.add_argument("--max-item-price-usd", type=str, default=None)
    p_bnd.add_argument("--dispersion-tau", type=float, default=DEFAULT_DISPERSION_TAU)
    p_bnd.add_argument("--min-damped-vs2", type=float, default=None)
    p_bnd.add_argument("--receipt", action="store_true")
    p_bnd.add_argument("--output", type=pathlib.Path, default=None)
    p_bnd.add_argument("--anchor", type=pathlib.Path, default=None, help="Optional anchor directory for V6 path containment")

    p_blnd = sub.add_parser("blend-optimize", help="Simplex-weighted Order-2 Vendi aroma blend optimizer & TT009 dilution auditor")
    p_blnd.add_argument("--input", required=True, type=pathlib.Path, help="Path to JSON input with catalog and optional initial_weights")
    p_blnd.add_argument("--max-cost-usd", type=str, default=None, help="Optional exact Decimal USD unit-cost cap")
    p_blnd.add_argument("--exclude-allergen", action="append", default=[])
    p_blnd.add_argument("--non-strict-allergens", action="store_true")
    p_blnd.add_argument("--require-tag", action="append", default=[])
    p_blnd.add_argument("--min-vs2", type=float, default=1.0)
    p_blnd.add_argument("--dilution-threshold", type=float, default=0.75)
    p_blnd.add_argument("--max-iter", type=int, default=300)
    p_blnd.add_argument("--receipt", action="store_true")
    p_blnd.add_argument("--sarif", type=pathlib.Path, default=None, help="Optional SARIF v2.1.0 output path")
    p_blnd.add_argument("--output", type=pathlib.Path, default=None)
    p_blnd.add_argument("--anchor", type=pathlib.Path, default=None, help="Optional anchor directory for V6 path containment")

    p_cs = sub.add_parser("cold-start", help="L-optimal cold-start anchor selector & TT010 suboptimality auditor")
    p_cs.add_argument("--input", required=True, type=pathlib.Path, help="Path to JSON input with catalog and optional initial_ids")
    p_cs.add_argument("--k", type=int, default=3)
    p_cs.add_argument("--lam", type=float, default=0.05)
    p_cs.add_argument("--exclude-allergen", action="append", default=[])
    p_cs.add_argument("--non-strict-allergens", action="store_true")
    p_cs.add_argument("--require-tag", action="append", default=[])
    p_cs.add_argument("--initial-id", action="append", default=None)
    p_cs.add_argument("--suboptimality-threshold", type=float, default=1.01)
    p_cs.add_argument("--exact-audit-limit", type=int, default=5000)
    p_cs.add_argument("--receipt", action="store_true")
    p_cs.add_argument("--sarif", type=pathlib.Path, default=None, help="Optional SARIF v2.1.0 output path")
    p_cs.add_argument("--output", type=pathlib.Path, default=None)
    p_cs.add_argument("--anchor", type=pathlib.Path, default=None, help="Optional anchor directory for V6 path containment")

    p_grp = sub.add_parser("group-menu", help="Multi-guest EU-14 allergen-safe Nash+Vendi menu optimizer & Leximin fallback (TT011)")
    p_grp.add_argument("--input", type=pathlib.Path, default=None, help="Path to JSON input with guests and catalog")
    p_grp.add_argument("--demo", action="store_true", help="Run built-in deterministic 3-guest EU-14 USD demo")
    p_grp.add_argument("--max-budget-usd", type=str, default=None, help="Exact total group menu budget cap in USD")
    p_grp.add_argument("--min-items", type=int, default=None)
    p_grp.add_argument("--max-items", type=int, default=None)
    p_grp.add_argument("--diversity-lambda", type=str, default=None)
    p_grp.add_argument("--affinity-mode", choices=["cosine", "dot"], default=None)
    p_grp.add_argument("--exclude-allergen", action="append", default=[])
    p_grp.add_argument("--exclude-tag", action="append", default=[])
    p_grp.add_argument("--require-tag", action="append", default=[])
    p_grp.add_argument("--non-strict-allergens", action="store_true")
    p_grp.add_argument("--max-item-price-usd", type=str, default=None)
    p_grp.add_argument("--dispersion-tau", type=float, default=None)
    p_grp.add_argument("--min-damped-vs2", type=float, default=None)
    p_grp.add_argument("--receipt", action="store_true", help="Emit RFC 8785 JCS SHA-256 receipt (default on unless --no-receipt)")
    p_grp.add_argument("--no-receipt", action="store_true")
    p_grp.add_argument("--sarif", type=pathlib.Path, default=None, help="Optional SARIF v2.1.0 output path")
    p_grp.add_argument("--output", type=pathlib.Path, default=None)
    p_grp.add_argument("--anchor", type=pathlib.Path, default=None, help="Optional anchor directory for V6 path containment")

    args = ap.parse_args(raw_argv)

    try:
        if args.command == "group-menu":
            from tastetwin_group_nash_menu import (
                DEFAULT_EXACT_AUDIT_MAX_POOL,
                build_demo_group_menu_payload,
                load_group_menu_file_strict,
            )

            if (args.input is not None) == bool(args.demo):
                raise ValueError("group-menu requires exactly one of --input or --demo")
            if args.demo:
                data = build_demo_group_menu_payload()
                sarif_uri = "demo_group_menu.json"
            else:
                data = load_group_menu_file_strict(args.input, anchor=args.anchor)
                sarif_uri = args.input.name

            if not isinstance(data, dict) or "guests" not in data or "catalog" not in data:
                raise ValueError("group-menu input JSON must be an object with 'guests' and 'catalog'")
            budget_val = args.max_budget_usd if args.max_budget_usd is not None else data.get("max_total_budget_usd")
            if budget_val is None:
                raise ValueError("group-menu requires --max-budget-usd or 'max_total_budget_usd' in JSON")

            merged_excl_allergens = list(data.get("exclude_allergens") or []) + list(args.exclude_allergen or [])
            merged_excl_tags = list(data.get("exclude_tags") or []) + list(args.exclude_tag or [])
            merged_req_tags = list(data.get("required_tags") or []) + list(args.require_tag or [])

            res = optimize_group_menu(
                data["guests"],
                data["catalog"],
                budget_val,
                min_items=args.min_items if args.min_items is not None else data.get("min_items", 1),
                max_items=args.max_items if args.max_items is not None else data.get("max_items", 3),
                diversity_lambda=(
                    args.diversity_lambda
                    if args.diversity_lambda is not None
                    else data.get("diversity_lambda", "0.35")
                ),
                affinity_mode=(
                    args.affinity_mode
                    if args.affinity_mode is not None
                    else data.get("affinity_mode", "cosine")
                ),
                exclude_allergens=merged_excl_allergens if merged_excl_allergens else None,
                exclude_tags=merged_excl_tags if merged_excl_tags else None,
                required_tags=merged_req_tags if merged_req_tags else None,
                strict_allergens=not args.non_strict_allergens and bool(data.get("strict_allergens", True)),
                max_item_price_usd=(
                    args.max_item_price_usd
                    if args.max_item_price_usd is not None
                    else data.get("max_item_price_usd")
                ),
                dispersion_tau=(
                    args.dispersion_tau
                    if args.dispersion_tau is not None
                    else data.get("dispersion_tau", DEFAULT_DISPERSION_TAU)
                ),
                min_damped_vs2=(
                    args.min_damped_vs2
                    if args.min_damped_vs2 is not None
                    else data.get("min_damped_vs2")
                ),
                exact_audit_max_pool=data.get("exact_audit_max_pool", DEFAULT_EXACT_AUDIT_MAX_POOL),
                include_receipt=not args.no_receipt,
                schema_version=SCHEMA_VERSION,
                tool_version=TOOL_VERSION,
            )
            if args.sarif is not None:
                sarif_doc = build_sarif_report(res, input_uri=sarif_uri)
                write_json_file(args.sarif, sarif_doc, anchor=args.anchor)
        else:
            data = load_json_file(args.input, anchor=args.anchor)
            if args.command == "recommend":
                if not isinstance(data, dict) or "query_vec" not in data or "catalog" not in data:
                    raise ValueError("recommend input JSON must be an object with 'query_vec' and 'catalog'")
                res = recommend_with_report(
                    data["query_vec"],
                    data["catalog"],
                    top_k=args.top_k,
                    diversity_lambda=args.diversity_lambda,
                    exclude_allergens=args.exclude_allergen,
                    strict_allergens=args.strict_allergens,
                    required_tags=args.require_tag,
                    max_price_usd=args.max_price_usd,
                    volatility_pyramid=args.volatility_pyramid,
                    candidate_pool_size=args.candidate_pool_size,
                    rbf_sigma=args.rbf_sigma,
                    dispersion_tau=args.dispersion_tau,
                    include_receipt=args.receipt,
                )
            elif args.command == "substitute-allergen":
                if not isinstance(data, dict) or "query_vec" not in data or "catalog" not in data:
                    raise ValueError("substitute-allergen input JSON must be an object with 'query_vec' and 'catalog'")
                res = substitute_allergen(
                    data["query_vec"],
                    data["catalog"],
                    args.exclude_allergen,
                    top_k=args.top_k,
                    diversity_lambda=args.diversity_lambda,
                    target_id=args.target_id,
                    strict_allergens=not args.non_strict_allergens,
                    required_tags=args.require_tag,
                    max_price_usd=args.max_price_usd,
                    dispersion_tau=args.dispersion_tau,
                    min_damped_vs2=args.min_damped_vs2,
                    include_receipt=args.receipt,
                )
            elif args.command == "optimize-bundle":
                if not isinstance(data, dict) or "query_vec" not in data or "catalog" not in data:
                    raise ValueError("optimize-bundle input JSON must be an object with 'query_vec' and 'catalog'")
                res = optimize_bundle(
                    data["query_vec"],
                    data["catalog"],
                    args.max_budget_usd,
                    min_items=args.min_items,
                    max_items=args.max_items,
                    diversity_lambda=args.diversity_lambda,
                    exclude_allergens=args.exclude_allergen,
                    strict_allergens=not args.non_strict_allergens,
                    required_tags=args.require_tag,
                    max_item_price_usd=args.max_item_price_usd,
                    dispersion_tau=args.dispersion_tau,
                    min_damped_vs2=args.min_damped_vs2,
                    include_receipt=args.receipt,
                )
            elif args.command == "blend-optimize":
                from tastetwin_simplex_blend import optimize_simplex_blend
                catalog = data["catalog"] if isinstance(data, dict) and "catalog" in data else data
                init_w = data.get("initial_weights") if isinstance(data, dict) else None
                res = optimize_simplex_blend(
                    catalog,
                    max_cost_per_unit_usd=args.max_cost_usd,
                    exclude_allergens=args.exclude_allergen,
                    strict_allergens=not args.non_strict_allergens,
                    required_tags=args.require_tag,
                    initial_weights=init_w,
                    dilution_ratio_threshold=args.dilution_threshold,
                    min_vs2=args.min_vs2,
                    max_iter=args.max_iter,
                    include_receipt=args.receipt,
                    tool_version=TOOL_VERSION,
                    schema_version=SCHEMA_VERSION,
                )
                if args.sarif is not None:
                    sarif_doc = build_sarif_report(res, input_uri=args.input.name)
                    write_json_file(args.sarif, sarif_doc, anchor=args.anchor)
            elif args.command == "cold-start":
                from tastetwin_lopt_coldstart import select_l_optimal_cold_start
                catalog = data["catalog"] if isinstance(data, dict) and "catalog" in data else data
                init_ids = args.initial_id if args.initial_id is not None else (data.get("initial_ids") if isinstance(data, dict) else None)
                res = select_l_optimal_cold_start(
                    catalog,
                    k=args.k,
                    lam=args.lam,
                    exclude_allergens=args.exclude_allergen,
                    strict_allergens=not args.non_strict_allergens,
                    required_tags=args.require_tag,
                    initial_ids=init_ids,
                    suboptimality_ratio_threshold=args.suboptimality_threshold,
                    exact_audit_limit=args.exact_audit_limit,
                    include_receipt=args.receipt,
                    tool_version=TOOL_VERSION,
                    schema_version=SCHEMA_VERSION,
                )
                if args.sarif is not None:
                    sarif_doc = build_sarif_report(res, input_uri=args.input.name)
                    write_json_file(args.sarif, sarif_doc, anchor=args.anchor)
            else:
                catalog = data["catalog"] if isinstance(data, dict) and "catalog" in data else data
                res = audit_catalog(
                    catalog,
                    min_vs2=args.min_vs2,
                    dispersion_tau=args.dispersion_tau,
                    strict_allergens=args.strict_allergens,
                    include_receipt=args.receipt,
                )
                if args.sarif is not None:
                    sarif_doc = build_sarif_report(res, input_uri=args.input.name)
                    write_json_file(args.sarif, sarif_doc, anchor=args.anchor)
        if args.output is not None:
            write_json_file(args.output, res, anchor=args.anchor)
    except (FileNotFoundError, ValueError, json.JSONDecodeError, OSError) as exc:
        clean_err = "".join(
            "<CP36>" if ord(ch) == _FORBIDDEN_CURRENCY_CP else ch for ch in str(exc)
        )
        print(json.dumps({"ok": False, "error": clean_err}, ensure_ascii=False, allow_nan=False))
        return 1

    print(json.dumps(res, ensure_ascii=False, allow_nan=False))
    return 0 if res["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())

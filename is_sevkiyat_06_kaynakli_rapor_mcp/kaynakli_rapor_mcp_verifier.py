"""Kaynakli Rapor MCP v4.3.0 - Deterministic Citation & Numeric Claim Verifier.

Standard library only. Zero ASCII-36 characters. Integer micro_usd PPE accounting.
Implements MCP JSON-RPC 2.0 dispatch (initialize, ping, tools/list, tools/call),
signed numeric claim extraction with ISO-8601 date/timestamp guard, Unicode minus
(U+2212) and European comma-decimal normalization, prefix and suffix ISO currency
parsing (USD/EUR/TRY/GBP), trailing-punctuation URL sanitization, strict
unit/currency grounding (OLCUM / HESAP / KAYNAKSIZ / CELISKILI), topological
multi-step derived formulas (sum, diff, sub, mul, div, pct_of) with
unit-compatibility, cycle and div-by-zero protection, inline report annotation
(annotate_report), SSRF-safe live URL evidence fetching and verification
(fetch_and_verify_report_claims), RFC 6962 Merkle transparency receipts and
inclusion proofs (bridged with Muhur RFC 6962), Apify Store ToS compliance check,
and SHA-256 verification receipts.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, DivisionByZero, InvalidOperation, ROUND_HALF_UP
import hashlib
import hmac
import json
import pathlib
import re
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

VERSION: str = "4.3.0"
MCP_PROTOCOL_VERSION: str = "2025-03-26"
MICRO_USD_PER_USD: int = 1_000_000
MAX_AUTO_FETCH_URLS: int = 10
DEFAULT_ACTOR_JSON_PATH: pathlib.Path = pathlib.Path(
    "is_sevkiyat_06_kaynakli_rapor_mcp/.actor/actor.json"
)

CURRENCY_UNITS = frozenset({"USD", "EUR", "TRY", "GBP"})
_URL_TRAILING_PUNCT = ".,;:!?"
_HEX64_RE = re.compile(r"[0-9a-fA-F]{64}")

_ISO_DATE_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:19|20)\d{2}-\d{2}-\d{2}"
    r"(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+\-\u2212]\d{2}:?\d{2})?)?"
    r"(?![A-Za-z0-9_])"
)

_NUMERIC_CLAIM_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-\u2212])"
    r"(?:(?P<prefix_unit>USD|EUR|TRY|GBP)\s+)?"
    r"(?P<num>"
    r"[-\u2212]?(?:"
    r"\d{1,3}(?:\.\d{3})+,\d+"
    r"|\d{1,3}(?:,\d{3})+(?:\.\d+)?"
    r"|\d+,\d+"
    r"|\d+(?:\.\d+)?"
    r")"
    r")"
    r"(?:\s*(?P<suffix_unit>%|USD|EUR|TRY|GBP|ms|s|MB|GB|km|kg))?"
    r"(?![A-Za-z0-9_])"
)

_EU_THOUSANDS_DECIMAL_RE = re.compile(r"-?\d{1,3}(?:\.\d{3})+,\d+")
_EU_COMMA_DECIMAL_RE = re.compile(r"-?\d+,\d+")
_US_THOUSANDS_INT_RE = re.compile(r"-?\d{1,3}(?:,\d{3})+")

_URL_RE = re.compile(r"https?://[^\s)\]>\"']+")

_FORBIDDEN_OFF_PLATFORM_PATTERNS = (
    re.compile(
        r"\b(buy|subscribe|checkout|pricing)\s+(on|at)\s+https?://(?!apify\.com|docs\.apify\.com)",
        re.IGNORECASE,
    ),
    re.compile(
        r"https?://(?!apify\.com|docs\.apify\.com|github\.com/alpalbayrak91-boop|doi\.org|orcid\.org)"
        r"[a-z0-9.-]+/(pricing|checkout|subscribe|buy)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(stripe\.com/pay|gumroad\.com|lemonsqueezy\.com|paddle\.com)\b",
        re.IGNORECASE,
    ),
)


@dataclass(frozen=True)
class SourceDocument:
    url: str
    title: str
    content: str


@dataclass(frozen=True)
class ExtractedClaim:
    claim_id: str
    raw_number: str
    normalized_value: str
    unit: str
    sentence: str
    inline_urls: Tuple[str, ...]


def _clean_url(raw_url: str) -> str:
    """Strip trailing sentence punctuation from an extracted URL."""
    return raw_url.strip().rstrip(_URL_TRAILING_PUNCT)


def _extract_clean_urls(text: str) -> Tuple[str, ...]:
    cleaned: List[str] = []
    for raw in _URL_RE.findall(text):
        u = _clean_url(raw)
        if u:
            cleaned.append(u)
    return tuple(cleaned)


def _extract_unit_from_match(m: re.Match[str]) -> str:
    prefix = (m.group("prefix_unit") or "").strip()
    suffix = (m.group("suffix_unit") or "").strip()
    if suffix:
        return suffix
    return prefix


def _rfc6962_leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    if len(left) != 32 or len(right) != 32:
        raise ValueError("RFC 6962 internal node children must be exactly 32-byte digests")
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_pow2_lt(n: int) -> int:
    if isinstance(n, bool) or not isinstance(n, int) or n < 2:
        raise ValueError("n must be an integer >= 2")
    return 1 << ((n - 1).bit_length() - 1)


def _merkle_tree_hash(leaves: Sequence[bytes]) -> bytes:
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = _largest_pow2_lt(n)
    return _rfc6962_node_hash(_merkle_tree_hash(leaves[:k]), _merkle_tree_hash(leaves[k:]))


def _canonical_verdict_bytes(verdict: Dict[str, Any]) -> bytes:
    return json.dumps(verdict, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def compute_claims_merkle_root(verdicts: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute RFC 6962 domain-separated SHA-256 Merkle root over claim verdicts."""
    leaves = [_rfc6962_leaf_hash(_canonical_verdict_bytes(v)) for v in verdicts]
    root = _merkle_tree_hash(leaves)
    return {
        "standard": "RFC6962-SHA256",
        "tree_size": len(leaves),
        "root_sha256": root.hex(),
        "leaf_hashes": [h.hex() for h in leaves],
    }


def _inclusion_audit_path(leaves: Sequence[bytes], index: int) -> List[bytes]:
    n = len(leaves)
    if n <= 1:
        return []
    k = _largest_pow2_lt(n)
    if index < k:
        return _inclusion_audit_path(leaves[:k], index) + [_merkle_tree_hash(leaves[k:])]
    return _inclusion_audit_path(leaves[k:], index - k) + [_merkle_tree_hash(leaves[:k])]


def generate_claim_inclusion_proof(
    verdicts: Sequence[Dict[str, Any]], leaf_index: int
) -> Dict[str, Any]:
    """Generate an RFC 6962 Section 2.1.1 Merkle inclusion proof for a claim verdict."""
    if isinstance(leaf_index, bool) or not isinstance(leaf_index, int):
        raise TypeError("leaf_index must be an integer")
    n = len(verdicts)
    if leaf_index < 0 or leaf_index >= n:
        raise ValueError(f"leaf_index {leaf_index} out of range for tree_size {n}")
    leaves = [_rfc6962_leaf_hash(_canonical_verdict_bytes(v)) for v in verdicts]
    path = _inclusion_audit_path(leaves, leaf_index)
    root = _merkle_tree_hash(leaves)
    return {
        "standard": "RFC6962-SHA256",
        "claim_id": verdicts[leaf_index].get("claim_id", ""),
        "leaf_index": leaf_index,
        "tree_size": n,
        "leaf_hash": leaves[leaf_index].hex(),
        "audit_path": [p.hex() for p in path],
        "root_sha256": root.hex(),
    }


def verify_claim_inclusion_proof(
    verdict: Dict[str, Any],
    leaf_index: int,
    tree_size: int,
    audit_path: Sequence[str],
    expected_root_hex: str,
) -> bool:
    """Fail-closed RFC 6962 Section 2.1.1 Merkle inclusion proof verifier."""
    if not isinstance(verdict, dict):
        return False
    if isinstance(leaf_index, bool) or not isinstance(leaf_index, int):
        return False
    if isinstance(tree_size, bool) or not isinstance(tree_size, int):
        return False
    if tree_size <= 0 or leaf_index < 0 or leaf_index >= tree_size:
        return False
    if not isinstance(expected_root_hex, str) or not _HEX64_RE.fullmatch(expected_root_hex):
        return False
    if not isinstance(audit_path, (list, tuple)):
        return False

    decoded_path: List[bytes] = []
    for h in audit_path:
        if not isinstance(h, str) or not _HEX64_RE.fullmatch(h):
            return False
        decoded_path.append(bytes.fromhex(h))

    fn = leaf_index
    sn = tree_size - 1
    r = _rfc6962_leaf_hash(_canonical_verdict_bytes(verdict))
    for p in decoded_path:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = _rfc6962_node_hash(p, r)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = _rfc6962_node_hash(r, p)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        return False
    return hmac.compare_digest(r.hex(), expected_root_hex.lower())


def format_micro_usd(micro_usd: int) -> str:
    sign = "-" if micro_usd < 0 else ""
    val = abs(micro_usd)
    whole = val // MICRO_USD_PER_USD
    frac = val % MICRO_USD_PER_USD
    return f"{sign}{whole}.{frac:06d} USD"


def normalize_decimal_str(raw_number: str) -> str:
    cleaned = raw_number.replace("\u2212", "-").strip()
    if _EU_THOUSANDS_DECIMAL_RE.fullmatch(cleaned):
        cleaned = cleaned.replace(".", "").replace(",", ".")
    elif _EU_COMMA_DECIMAL_RE.fullmatch(cleaned) and not _US_THOUSANDS_INT_RE.fullmatch(
        cleaned
    ):
        cleaned = cleaned.replace(",", ".")
    else:
        cleaned = cleaned.replace(",", "")
    try:
        dec = Decimal(cleaned).normalize()
        if dec == 0:
            return "0"
        text = format(dec, "f")
        if "." in text:
            text = text.rstrip("0").rstrip(".")
        return text or "0"
    except InvalidOperation:
        return cleaned


def load_actor_config(actor_json_path: pathlib.Path = DEFAULT_ACTOR_JSON_PATH) -> Dict[str, Any]:
    raw = actor_json_path.read_text(encoding="utf-8")
    return json.loads(raw)


def check_apify_tos_text(text: str) -> Dict[str, Any]:
    violations: List[str] = []
    for pat in _FORBIDDEN_OFF_PLATFORM_PATTERNS:
        m = pat.search(text)
        if m:
            violations.append(m.group(0))
    if chr(36) in text:
        violations.append("FORBIDDEN_CHR36_DOLLAR_SYMBOL")
    return {
        "tos_compliant": len(violations) == 0,
        "violation_count": len(violations),
        "violations": violations,
    }


def split_sentences(text: str) -> List[str]:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    sentences: List[str] = []
    for ln in lines:
        parts = re.split(r"(?<=[.!?])\s+(?=[A-Z0-9\[])", ln)
        for part in parts:
            p = part.strip()
            if p:
                sentences.append(p)
    return sentences


def _scrub_non_claims(text: str) -> str:
    scrubbed = _URL_RE.sub(" ", text)
    scrubbed = _ISO_DATE_RE.sub(" ", scrubbed)
    return scrubbed


def extract_numeric_claims(report_text: str) -> List[ExtractedClaim]:
    claims: List[ExtractedClaim] = []
    idx = 0
    for sentence in split_sentences(report_text):
        urls = _extract_clean_urls(sentence)
        scrubbed = _scrub_non_claims(sentence)
        for m in _NUMERIC_CLAIM_RE.finditer(scrubbed):
            raw_num = m.group("num")
            unit = _extract_unit_from_match(m)
            if not unit and re.fullmatch(r"(19|20)\d{2}", raw_num):
                continue
            idx += 1
            claims.append(
                ExtractedClaim(
                    claim_id=f"CLM-{idx:04d}",
                    raw_number=raw_num,
                    normalized_value=normalize_decimal_str(raw_num),
                    unit=unit,
                    sentence=sentence,
                    inline_urls=urls,
                )
            )
    return claims


def _source_numbers_with_units(content: str) -> List[Tuple[str, str]]:
    found: List[Tuple[str, str]] = []
    scrubbed = _scrub_non_claims(content)
    for m in _NUMERIC_CLAIM_RE.finditer(scrubbed):
        raw_num = m.group("num")
        unit = _extract_unit_from_match(m)
        if not unit and re.fullmatch(r"(19|20)\d{2}", raw_num):
            continue
        found.append((normalize_decimal_str(raw_num), unit))
    return found


def _parse_formula_spec(spec: Any) -> Optional[Tuple[str, List[str]]]:
    if isinstance(spec, (list, tuple)) and len(spec) == 2:
        op, operands = spec[0], spec[1]
    elif isinstance(spec, dict):
        op = spec.get("op")
        operands = spec.get("inputs") if "inputs" in spec else spec.get("operands")
    else:
        return None
    if not isinstance(op, str) or not isinstance(operands, (list, tuple)):
        return None
    op_norm = op.strip().lower()
    if op_norm not in {"sum", "diff", "sub", "mul", "div", "pct_of"}:
        return None
    if not operands or not all(isinstance(x, str) and x.strip() for x in operands):
        return None
    return op_norm, [x.strip() for x in operands]


def _compute_formula(op: str, vals: Sequence[Decimal]) -> Optional[Decimal]:
    try:
        if op == "sum":
            return sum(vals, Decimal("0"))
        if op in ("diff", "sub") and len(vals) == 2:
            return vals[0] - vals[1]
        if op == "mul" and len(vals) >= 2:
            acc = Decimal("1")
            for v in vals:
                acc *= v
            return acc
        if op == "div" and len(vals) == 2:
            if vals[1] == 0:
                return None
            return vals[0] / vals[1]
        if op == "pct_of" and len(vals) == 2:
            if vals[1] == 0:
                return None
            return (vals[0] / vals[1]) * Decimal("100")
    except (InvalidOperation, DivisionByZero, ZeroDivisionError):
        return None
    return None


def _decimals_match(computed: Decimal, claimed_str: str) -> bool:
    try:
        claimed = Decimal(claimed_str)
    except InvalidOperation:
        return False
    if computed == claimed:
        return True
    exp = claimed.as_tuple().exponent
    places = max(0, -exp) if isinstance(exp, int) else 2
    quant = Decimal(10) ** (-places)
    try:
        return computed.quantize(quant, rounding=ROUND_HALF_UP) == claimed
    except InvalidOperation:
        return False


def verify_report_claims(
    report_text: str,
    sources: Sequence[SourceDocument],
    derived_formulas: Optional[Dict[str, Any]] = None,
    actor_config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    if not isinstance(report_text, str):
        raise TypeError("report_text must be a string")
    if derived_formulas is not None and not isinstance(derived_formulas, dict):
        raise TypeError("derived_formulas must be a dict or None")

    cfg = actor_config or {
        "version": VERSION,
        "isolationMode": "SINGLE_TENANT_PER_RUN",
        "pricingInfo": {
            "apifyActorStartMicroUsd": 50,
            "claimVerifiedEventMicroUsd": 4000,
            "creatorRevenueSharePct": 80,
        },
    }
    pricing = cfg.get("pricingInfo", {})
    start_micro = int(pricing.get("apifyActorStartMicroUsd", 50))
    claim_micro = int(pricing.get("claimVerifiedEventMicroUsd", 4000))
    share_pct = int(pricing.get("creatorRevenueSharePct", 80))

    has_chr36 = chr(36) in report_text
    source_by_url: Dict[str, SourceDocument] = {}
    source_nums_cache: Dict[str, List[Tuple[str, str]]] = {}
    for s in sources:
        clean_u = _clean_url(s.url)
        nums = _source_numbers_with_units(s.content)
        source_by_url[s.url] = s
        source_nums_cache[s.url] = nums
        if clean_u and clean_u not in source_by_url:
            source_by_url[clean_u] = s
            source_nums_cache[clean_u] = nums

    extracted = extract_numeric_claims(report_text)
    claim_map: Dict[str, ExtractedClaim] = {c.claim_id: c for c in extracted}
    verdicts: List[Dict[str, Any]] = []
    verified_values: Dict[str, Decimal] = {}

    for c in extracted:
        status = "KAYNAKSIZ"
        matched_url: Optional[str] = None
        reason = "No matching primary source URL or numeric evidence found."

        candidate_urls = [u for u in c.inline_urls if u in source_by_url]
        if not candidate_urls and c.inline_urls:
            reason = "Inline URL not present in supplied primary source corpus."
        elif not c.inline_urls:
            reason = "No inline source URL attached to sentence."

        try:
            c_dec = Decimal(c.normalized_value)
        except InvalidOperation:
            c_dec = None

        for u in candidate_urls:
            nums = source_nums_cache[u]
            if c.unit:
                exact_match = any(
                    val == c.normalized_value and unit == c.unit for val, unit in nums
                )
            else:
                exact_match = any(
                    val == c.normalized_value and unit == "" for val, unit in nums
                )

            if exact_match:
                status = "OLCUM"
                matched_url = u
                reason = "Verbatim signed numeric and unit match verified in primary source."
                if c_dec is not None:
                    verified_values[c.claim_id] = c_dec
                break

            if c_dec is not None and c_dec != 0:
                neg_str = normalize_decimal_str(format(-c_dec, "f"))
                sign_inverted = any(
                    val == neg_str and unit == c.unit for val, unit in nums
                )
                if sign_inverted:
                    status = "CELISKILI"
                    matched_url = u
                    reason = (
                        f"Sign inversion conflict: report states {c.normalized_value} {c.unit}".strip()
                        + f", primary source states {neg_str} {c.unit}".strip()
                        + "."
                    )
                    break

            if c.unit in CURRENCY_UNITS:
                swapped_currencies = [
                    unit
                    for val, unit in nums
                    if val == c.normalized_value
                    and unit in CURRENCY_UNITS
                    and unit != c.unit
                ]
                if swapped_currencies:
                    status = "CELISKILI"
                    matched_url = u
                    reason = (
                        f"Currency mismatch: report states {c.normalized_value} {c.unit}, "
                        f"primary source states {c.normalized_value} {swapped_currencies[0]}."
                    )
                    break

            same_unit_other = [
                val
                for val, unit in nums
                if c.unit and unit == c.unit and val != c.normalized_value
            ]
            if same_unit_other:
                status = "CELISKILI"
                matched_url = u
                reason = f"Primary source has conflicting {c.unit} figure(s): {', '.join(same_unit_other[:3])}."
                break

        verdicts.append(
            {
                "claim_id": c.claim_id,
                "raw_number": c.raw_number,
                "normalized_value": c.normalized_value,
                "unit": c.unit,
                "status": status,
                "matched_url": matched_url,
                "reason": reason,
                "sentence": c.sentence,
            }
        )

    if derived_formulas:
        verdict_by_id = {v["claim_id"]: v for v in verdicts}
        parsed_formulas: Dict[str, Tuple[str, List[str]]] = {}
        for cid, raw_spec in derived_formulas.items():
            if not isinstance(cid, str) or cid not in verdict_by_id:
                continue
            if verdict_by_id[cid]["status"] == "OLCUM":
                continue
            parsed = _parse_formula_spec(raw_spec)
            if parsed is None:
                verdict_by_id[cid]["status"] = "CELISKILI"
                verdict_by_id[cid]["reason"] = "Invalid derived_formulas specification."
            else:
                parsed_formulas[cid] = parsed

        resolved: set[str] = set()
        max_passes = len(parsed_formulas) + 1
        for _ in range(max_passes):
            progressed = False
            for cid, (op, operand_ids) in parsed_formulas.items():
                if cid in resolved:
                    continue
                if cid in operand_ids:
                    verdict_by_id[cid]["status"] = "CELISKILI"
                    verdict_by_id[cid]["reason"] = f"Cyclic formula reference on {cid}."
                    resolved.add(cid)
                    progressed = True
                    continue
                if not all(oid in verified_values for oid in operand_ids):
                    continue
                if op in ("sum", "diff", "sub"):
                    target_unit = claim_map[cid].unit
                    operand_units = [claim_map[oid].unit for oid in operand_ids]
                    if len(set(operand_units) | {target_unit}) > 1:
                        verdict_by_id[cid]["status"] = "CELISKILI"
                        verdict_by_id[cid]["reason"] = (
                            f"Unit mismatch in {op}({', '.join(operand_ids)}): "
                            f"operands {operand_units} vs target '{target_unit}'."
                        )
                        resolved.add(cid)
                        progressed = True
                        continue
                vals = [verified_values[oid] for oid in operand_ids]
                computed = _compute_formula(op, vals)
                if computed is None:
                    verdict_by_id[cid]["status"] = "CELISKILI"
                    verdict_by_id[cid]["reason"] = (
                        f"Arithmetic error (e.g., division by zero) in {op}({', '.join(operand_ids)})."
                    )
                    resolved.add(cid)
                    progressed = True
                    continue
                if _decimals_match(computed, claim_map[cid].normalized_value):
                    verdict_by_id[cid]["status"] = "HESAP"
                    verdict_by_id[cid]["reason"] = f"Deterministic {op} verified from {', '.join(operand_ids)}."
                    verified_values[cid] = Decimal(claim_map[cid].normalized_value)
                else:
                    norm_comp = normalize_decimal_str(format(computed, "f"))
                    verdict_by_id[cid]["status"] = "CELISKILI"
                    verdict_by_id[cid]["reason"] = (
                        f"Arithmetic mismatch for {op}({', '.join(operand_ids)}): "
                        f"expected {norm_comp}, found {claim_map[cid].normalized_value}."
                    )
                resolved.add(cid)
                progressed = True
            if not progressed:
                break

        for cid, (op, operand_ids) in parsed_formulas.items():
            if cid not in resolved:
                if any(oid in parsed_formulas and oid not in resolved for oid in operand_ids):
                    verdict_by_id[cid]["status"] = "CELISKILI"
                    verdict_by_id[cid]["reason"] = (
                        f"Unresolvable cyclic dependency in {op}({', '.join(operand_ids)})."
                    )

    counts = {
        "OLCUM": sum(1 for v in verdicts if v["status"] == "OLCUM"),
        "HESAP": sum(1 for v in verdicts if v["status"] == "HESAP"),
        "KAYNAKSIZ": sum(1 for v in verdicts if v["status"] == "KAYNAKSIZ"),
        "CELISKILI": sum(1 for v in verdicts if v["status"] == "CELISKILI"),
    }
    billable_events = len(verdicts)
    gross_micro = start_micro + billable_events * claim_micro
    creator_net_micro = (gross_micro * share_pct) // 100
    apify_fee_micro = gross_micro - creator_net_micro
    merkle_info = compute_claims_merkle_root(verdicts)

    report_out: Dict[str, Any] = {
        "schema": "kaynakli_rapor_mcp_verification_v4_3",
        "version": cfg.get("version", VERSION),
        "isolation_mode": cfg.get("isolationMode", "SINGLE_TENANT_PER_RUN"),
        "chr36_clean": not has_chr36,
        "total_claims": len(verdicts),
        "status_counts": counts,
        "all_claims_grounded": (
            counts["KAYNAKSIZ"] == 0 and counts["CELISKILI"] == 0 and not has_chr36
        ),
        "ppe_billing": {
            "actor_start_micro_usd": start_micro,
            "claim_event_micro_usd": claim_micro,
            "billable_claim_events": billable_events,
            "gross_micro_usd": gross_micro,
            "gross_usd": format_micro_usd(gross_micro),
            "creator_net_micro_usd": creator_net_micro,
            "creator_net_usd": format_micro_usd(creator_net_micro),
            "apify_fee_micro_usd": apify_fee_micro,
            "apify_fee_usd": format_micro_usd(apify_fee_micro),
        },
        "merkle_transparency": merkle_info,
        "claims": verdicts,
    }
    canonical = json.dumps(report_out, sort_keys=True, separators=(",", ":")).encode("utf-8")
    report_out["receipt_sha256"] = hashlib.sha256(canonical).hexdigest()
    return report_out


def annotate_report_text(
    report_text: str,
    sources: Sequence[SourceDocument],
    derived_formulas: Optional[Dict[str, Any]] = None,
    actor_config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    verification = verify_report_claims(
        report_text=report_text,
        sources=sources,
        derived_formulas=derived_formulas,
        actor_config=actor_config,
    )
    verdicts_iter = iter(verification["claims"])
    annotated_lines: List[str] = []
    for line in report_text.splitlines():
        if not line.strip():
            annotated_lines.append(line)
            continue
        protected_spans: List[Tuple[int, int]] = []
        for pat in (_URL_RE, _ISO_DATE_RE):
            for pm in pat.finditer(line):
                protected_spans.append((pm.start(), pm.end()))

        def _in_protected(pos: int) -> bool:
            return any(s <= pos < e for s, e in protected_spans)

        out_parts: List[str] = []
        last_end = 0
        for m in _NUMERIC_CLAIM_RE.finditer(line):
            if _in_protected(m.start()):
                continue
            raw_num = m.group("num")
            unit = _extract_unit_from_match(m)
            if not unit and re.fullmatch(r"(19|20)\d{2}", raw_num):
                continue
            verdict = next(verdicts_iter, None)
            if verdict is None:
                continue
            out_parts.append(line[last_end : m.end()])
            out_parts.append(f" [{verdict['status']}]")
            last_end = m.end()
        out_parts.append(line[last_end:])
        annotated_lines.append("".join(out_parts))

    annotated_md = "\n".join(annotated_lines)
    payload: Dict[str, Any] = {
        "schema": "kaynakli_rapor_mcp_annotation_v4_3",
        "version": verification["version"],
        "annotated_markdown": annotated_md,
        "total_claims": verification["total_claims"],
        "status_counts": verification["status_counts"],
        "all_claims_grounded": verification["all_claims_grounded"],
        "chr36_clean": verification["chr36_clean"],
        "ppe_billing": verification["ppe_billing"],
        "merkle_transparency": verification["merkle_transparency"],
        "claims": verification["claims"],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["receipt_sha256"] = hashlib.sha256(canonical).hexdigest()
    return payload


def fetch_and_verify_report_claims(
    report_text: str,
    sources: Optional[Sequence[SourceDocument]] = None,
    urls: Optional[Sequence[str]] = None,
    derived_formulas: Optional[Dict[str, Any]] = None,
    annotate: bool = False,
    max_urls: int = MAX_AUTO_FETCH_URLS,
    timeout_seconds: float = 8.0,
    actor_config: Optional[Dict[str, Any]] = None,
    fetcher: Optional[Callable[..., Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """SSRF-safely fetch inline/explicit source URLs and deterministically verify claims."""
    if not isinstance(report_text, str):
        raise TypeError("report_text must be a string")
    if not isinstance(annotate, bool):
        raise TypeError("annotate must be a boolean")
    if (
        not isinstance(max_urls, int)
        or isinstance(max_urls, bool)
        or max_urls < 1
        or max_urls > MAX_AUTO_FETCH_URLS
    ):
        raise ValueError(f"max_urls must be an integer between 1 and {MAX_AUTO_FETCH_URLS}")
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or timeout_seconds <= 0
        or timeout_seconds > 8.0
    ):
        raise ValueError("timeout_seconds must be in (0, 8.0]")

    try:
        from is_sevkiyat_06_kaynakli_rapor_mcp.safe_url_fetcher import (
            SafeFetchError,
            SsrfBlockedError,
            fetch_safe_url,
        )
    except ImportError:
        from safe_url_fetcher import (  # type: ignore[no-redef]
            SafeFetchError,
            SsrfBlockedError,
            fetch_safe_url,
        )

    fetch_fn = fetcher if fetcher is not None else fetch_safe_url
    supplied_docs: List[SourceDocument] = list(sources) if sources is not None else []
    supplied_urls = {_clean_url(d.url) for d in supplied_docs} | {d.url for d in supplied_docs}

    candidate_urls: List[str] = []
    seen_urls: set[str] = set()
    if urls is not None:
        if not isinstance(urls, (list, tuple)):
            raise TypeError("urls must be a list of URL strings")
        for raw_u in urls:
            if not isinstance(raw_u, str) or not raw_u.strip():
                raise TypeError("each entry in urls must be a non-empty string")
            u_clean = _clean_url(raw_u)
            if u_clean and u_clean not in seen_urls:
                seen_urls.add(u_clean)
                candidate_urls.append(u_clean)

    for inline_u in _extract_clean_urls(report_text):
        if inline_u not in seen_urls:
            seen_urls.add(inline_u)
            candidate_urls.append(inline_u)

    urls_to_fetch = [u for u in candidate_urls if u not in supplied_urls]
    if len(urls_to_fetch) > max_urls:
        raise ValueError(
            f"Number of URLs to fetch ({len(urls_to_fetch)}) exceeds max_urls={max_urls}"
        )

    combined_docs: List[SourceDocument] = list(supplied_docs)
    fetched_snapshots: List[Dict[str, Any]] = []
    fetch_errors: List[Dict[str, Any]] = []
    ssrf_blocked_count = 0

    for target_url in urls_to_fetch:
        try:
            snap = fetch_fn(target_url, timeout_seconds=float(timeout_seconds))
            content = str(snap.get("content", ""))
            title = str(snap.get("title", ""))
            final_url = str(snap.get("url", target_url))
            status_code = int(snap.get("status_code", 200))
            snapshot_sha = str(snap.get("snapshot_sha256", ""))
            combined_docs.append(
                SourceDocument(url=target_url, title=title, content=content)
            )
            if final_url != target_url:
                combined_docs.append(
                    SourceDocument(url=final_url, title=title, content=content)
                )
            fetched_snapshots.append(
                {
                    "url": target_url,
                    "final_url": final_url,
                    "title": title,
                    "status_code": status_code,
                    "snapshot_sha256": snapshot_sha,
                    "content_length": len(content),
                }
            )
        except SsrfBlockedError as exc:
            ssrf_blocked_count += 1
            fetch_errors.append(
                {
                    "url": target_url,
                    "error_type": "SsrfBlockedError",
                    "error": str(exc),
                    "ssrf_blocked": True,
                }
            )
        except (SafeFetchError, ValueError) as exc:
            fetch_errors.append(
                {
                    "url": target_url,
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                    "ssrf_blocked": False,
                }
            )

    if annotate:
        base_out = annotate_report_text(
            report_text=report_text,
            sources=combined_docs,
            derived_formulas=derived_formulas,
            actor_config=actor_config,
        )
    else:
        base_out = verify_report_claims(
            report_text=report_text,
            sources=combined_docs,
            derived_formulas=derived_formulas,
            actor_config=actor_config,
        )

    result_out = dict(base_out)
    result_out.pop("receipt_sha256", None)
    result_out["schema"] = "kaynakli_rapor_mcp_live_verification_v4_3"
    result_out["fetch_summary"] = {
        "requested_urls": candidate_urls,
        "cached_supplied_count": len([u for u in candidate_urls if u in supplied_urls]),
        "fetched_count": len(fetched_snapshots),
        "error_count": len(fetch_errors),
        "ssrf_blocked_count": ssrf_blocked_count,
        "fetched_snapshots": fetched_snapshots,
        "fetch_errors": fetch_errors,
    }
    canonical = json.dumps(result_out, sort_keys=True, separators=(",", ":")).encode("utf-8")
    result_out["receipt_sha256"] = hashlib.sha256(canonical).hexdigest()
    return result_out


def _parse_sources_arg(raw_sources: Any) -> List[SourceDocument]:
    if not isinstance(raw_sources, list):
        raise TypeError("sources must be a list of source objects")
    docs: List[SourceDocument] = []
    for item in raw_sources:
        if not isinstance(item, dict):
            raise TypeError("each source entry must be an object")
        url = item.get("url")
        content = item.get("content")
        if not isinstance(url, str) or not isinstance(content, str):
            raise TypeError("each source object requires string 'url' and 'content'")
        docs.append(
            SourceDocument(
                url=url,
                title=str(item.get("title", "")),
                content=content,
            )
        )
    return docs


def handle_mcp_request(
    request_payload: Dict[str, Any],
    actor_config: Optional[Dict[str, Any]] = None,
    fetcher: Optional[Callable[..., Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    req_id = request_payload.get("id")
    method = request_payload.get("method", "")
    params = request_payload.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32602, "message": "Invalid params: params must be an object"},
        }

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "serverInfo": {
                    "name": "kaynakli-rapor-mcp-verifier",
                    "version": VERSION,
                },
                "capabilities": {"tools": {}},
            },
        }

    if method == "ping":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {},
        }

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [
                    {
                        "name": "verify_report_claims",
                        "description": (
                            "Extract and deterministically verify signed numeric claims against "
                            "primary source documents (OLCUM/HESAP/KAYNAKSIZ/CELISKILI) with "
                            "strict unit/currency checks, RFC 6962 Merkle transparency root, "
                            "SHA-256 receipt, and integer micro_usd PPE billing."
                        ),
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "report_text": {"type": "string"},
                                "sources": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "url": {"type": "string"},
                                            "title": {"type": "string"},
                                            "content": {"type": "string"},
                                        },
                                        "required": ["url", "content"],
                                    },
                                },
                                "derived_formulas": {"type": "object"},
                            },
                            "required": ["report_text", "sources"],
                        },
                    },
                    {
                        "name": "annotate_report",
                        "description": (
                            "Verify report claims and return inline-annotated Markdown with "
                            "[OLCUM], [HESAP], [KAYNAKSIZ], and [CELISKILI] tags plus RFC 6962 "
                            "Merkle root and SHA-256 receipt."
                        ),
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "report_text": {"type": "string"},
                                "sources": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "url": {"type": "string"},
                                            "title": {"type": "string"},
                                            "content": {"type": "string"},
                                        },
                                        "required": ["url", "content"],
                                    },
                                },
                                "derived_formulas": {"type": "object"},
                            },
                            "required": ["report_text", "sources"],
                        },
                    },
                    {
                        "name": "fetch_and_verify_report_claims",
                        "description": (
                            "SSRF-safely fetch inline or explicit primary source URLs (IP-pinned, "
                            "max 3 redirects, 512 KiB cap) and deterministically verify or annotate "
                            "signed numeric claims with per-URL snapshot_sha256, RFC 6962 Merkle "
                            "root, and PPE billing."
                        ),
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "report_text": {"type": "string"},
                                "sources": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "url": {"type": "string"},
                                            "title": {"type": "string"},
                                            "content": {"type": "string"},
                                        },
                                        "required": ["url", "content"],
                                    },
                                },
                                "urls": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                },
                                "derived_formulas": {"type": "object"},
                                "annotate": {"type": "boolean"},
                                "max_urls": {"type": "integer", "minimum": 1, "maximum": 10},
                                "timeout_seconds": {"type": "number", "maximum": 8.0},
                            },
                            "required": ["report_text"],
                        },
                    },
                    {
                        "name": "verify_claim_inclusion_proof",
                        "description": (
                            "Fail-closed RFC 6962 Section 2.1.1 Merkle inclusion proof verifier "
                            "for an individual claim verdict against a receipt merkle_transparency root."
                        ),
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "verdict": {"type": "object"},
                                "leaf_index": {"type": "integer", "minimum": 0},
                                "tree_size": {"type": "integer", "minimum": 1},
                                "audit_path": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                },
                                "expected_root_hex": {"type": "string"},
                            },
                            "required": [
                                "verdict",
                                "leaf_index",
                                "tree_size",
                                "audit_path",
                                "expected_root_hex",
                            ],
                        },
                    },
                    {
                        "name": "audit_apify_tos_and_ppe",
                        "description": (
                            "Audit Actor README text for Apify Store ToS off-platform promotion "
                            "compliance and zero ASCII-36 discipline."
                        ),
                        "inputSchema": {
                            "type": "object",
                            "properties": {"readme_text": {"type": "string"}},
                            "required": ["readme_text"],
                        },
                    },
                ]
            },
        }

    if method == "tools/call":
        tool_name = params.get("name")
        args = params.get("arguments")
        if args is None:
            args = {}
        if not isinstance(args, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: arguments must be an object"},
            }
        try:
            if tool_name in ("verify_report_claims", "annotate_report"):
                report_text = args.get("report_text")
                if not isinstance(report_text, str):
                    raise TypeError("report_text must be a string")
                docs = _parse_sources_arg(args.get("sources"))
                derived = args.get("derived_formulas")
                if derived is not None and not isinstance(derived, dict):
                    raise TypeError("derived_formulas must be an object")
                if tool_name == "verify_report_claims":
                    res = verify_report_claims(
                        report_text=report_text,
                        sources=docs,
                        derived_formulas=derived,
                        actor_config=actor_config,
                    )
                else:
                    res = annotate_report_text(
                        report_text=report_text,
                        sources=docs,
                        derived_formulas=derived,
                        actor_config=actor_config,
                    )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}],
                        "structuredContent": res,
                        "isError": False,
                    },
                }
            if tool_name == "fetch_and_verify_report_claims":
                report_text = args.get("report_text")
                if not isinstance(report_text, str):
                    raise TypeError("report_text must be a string")
                raw_sources = args.get("sources")
                docs = _parse_sources_arg(raw_sources) if raw_sources is not None else None
                raw_urls = args.get("urls")
                derived = args.get("derived_formulas")
                if derived is not None and not isinstance(derived, dict):
                    raise TypeError("derived_formulas must be an object")
                annotate_flag = args.get("annotate", False)
                max_urls_arg = args.get("max_urls", MAX_AUTO_FETCH_URLS)
                timeout_arg = args.get("timeout_seconds", 8.0)
                res = fetch_and_verify_report_claims(
                    report_text=report_text,
                    sources=docs,
                    urls=raw_urls,
                    derived_formulas=derived,
                    annotate=annotate_flag,
                    max_urls=max_urls_arg,
                    timeout_seconds=timeout_arg,
                    actor_config=actor_config,
                    fetcher=fetcher,
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}],
                        "structuredContent": res,
                        "isError": False,
                    },
                }
            if tool_name == "verify_claim_inclusion_proof":
                verdict_arg = args.get("verdict")
                leaf_idx_arg = args.get("leaf_index")
                tree_sz_arg = args.get("tree_size")
                audit_path_arg = args.get("audit_path")
                expected_root_arg = args.get("expected_root_hex")
                valid = verify_claim_inclusion_proof(
                    verdict=verdict_arg,
                    leaf_index=leaf_idx_arg,
                    tree_size=tree_sz_arg,
                    audit_path=audit_path_arg,
                    expected_root_hex=expected_root_arg,
                )
                res = {
                    "standard": "RFC6962-SHA256",
                    "valid": valid,
                    "leaf_index": leaf_idx_arg,
                    "tree_size": tree_sz_arg,
                }
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}],
                        "structuredContent": res,
                        "isError": False,
                    },
                }
            if tool_name == "audit_apify_tos_and_ppe":
                readme_text = args.get("readme_text")
                if not isinstance(readme_text, str):
                    raise TypeError("readme_text must be a string")
                res = check_apify_tos_text(readme_text)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}],
                        "structuredContent": res,
                        "isError": False,
                    },
                }
        except (TypeError, ValueError) as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Invalid params: {exc}"},
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32602, "message": f"Unknown tool: {tool_name}"},
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


if __name__ == "__main__":
    cfg = load_actor_config() if DEFAULT_ACTOR_JSON_PATH.exists() else None
    demo_sources = [
        SourceDocument(
            url="https://www.renaissancephilanthropy.org/ai-for-math-fund",
            title="AI for Math Fund Seed Grants",
            content="Awards up to USD 100,000 per project for up to 12 months with indirect costs capped at 10%.",
        ),
        SourceDocument(
            url="https://nlnet.nl/propose/",
            title="NLnet Apply for a Grant",
            content="First grants range between EUR 5,000 and EUR 50,000 per project.",
        ),
    ]
    demo_report = (
        "AI for Math Seed Grant offers up to 100,000 USD for 12 months with a 10% indirect cap. "
        "See https://www.renaissancephilanthropy.org/ai-for-math-fund.\n"
        "NLnet grants offer up to 50,000 EUR per project; see https://nlnet.nl/propose/."
    )
    out = annotate_report_text(demo_report, demo_sources, actor_config=cfg)
    serialized = json.dumps(out, indent=2, ensure_ascii=False)
    if not (chr(36) not in serialized):
        raise RuntimeError(str("ASCII-36 forbidden"))
    print(serialized)

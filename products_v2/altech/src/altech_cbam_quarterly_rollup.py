"""AlTech EU CBAM 2026 Annual Cumulative Rollup & 50% Quarterly Certificate Holding Engine (v1.2.0).

Extends altech_cbam_xml_exporter.py for multi-quarter (Q1..Q4) importer compliance under:
- Regulation (EU) 2023/956 Art. 22(2) & Omnibus Simplification Regulation (EU) 2025/2083:
  * Annual 50-tonne (50,000 kg) cumulative mass de minimis threshold across Q1..Q4
    for mass-threshold sectors (cement, fertilisers, iron_and_steel, aluminium).
  * 50% quarterly CBAM certificate holding requirement on cumulative chargeable emissions
    once the annual de minimis threshold is breached (or immediately for electricity/hydrogen).
- Fail-closed upfront header and item validation (EORI, reporting_year >= 2026, bool/NaN/Inf
  rejection, CSCF <= 1, strict boolean military exemption, anti-circumvention mass parity).
- Exact Decimal arithmetic, zero chr(36), deterministic SHA-256 audit ledger.
"""

from __future__ import annotations

from decimal import Decimal, ROUND_CEILING, ROUND_HALF_UP
import hashlib
import json
from typing import Any, Dict, List, Mapping, Optional, Sequence

from altech_cbam_xml_exporter import (  # type: ignore
    ANNEX_III_EXEMPT_ORIGINS,
    CbamExportValidationError,
    EORI_RE,
    MASS_QUANTITY_TOLERANCE_RATIO,
    MASS_THRESHOLD_KG,
    QUANT_2,
    QUANT_4,
    _require_decimal,
    _require_int_not_bool,
    _require_nonempty_str,
    _validate_origin_country,
    build_cbam_declaration,
    classify_cn_code,
    get_cbam_free_allocation_factor,
)

ROLLUP_SCHEMA_VERSION = "ALTECH-CBAM26-QUARTERLY-ROLLUP-V1"
QUARTERLY_HOLDING_RATIO = Decimal("0.50")
VALID_QUARTERS = ("Q1", "Q2", "Q3", "Q4")
QUARTER_END_DATES = {
    "Q1": "03-31",
    "Q2": "06-30",
    "Q3": "09-30",
    "Q4": "12-31",
}


def _q4(val: Decimal) -> Decimal:
    return val.quantize(QUANT_4, rounding=ROUND_HALF_UP)


def _q2(val: Decimal) -> Decimal:
    return val.quantize(QUANT_2, rounding=ROUND_HALF_UP)


def _ceil_certs(val: Decimal) -> int:
    if val <= Decimal("0"):
        return 0
    return int(val.to_integral_value(rounding=ROUND_CEILING))


def compute_annual_quarterly_rollup(
    *,
    importer_eori: str,
    declarant_name: str,
    reporting_year: int,
    cbam_certificate_price_eur: Decimal | str | int | float,
    eur_to_usd_rate: Decimal | str | int | float,
    quarterly_batches: Mapping[str, Sequence[Mapping[str, Any]]],
    cross_sectoral_correction_factor: Decimal | str | int | float = Decimal("1.0000"),
) -> Dict[str, Any]:
    """Aggregate Q1..Q4 consignments, detect exact 50-tonne crossing, and compute 50% holdings."""
    # Upfront fail-closed header validation (even when all quarter batches are empty).
    eori = _require_nonempty_str(importer_eori, "importer_eori").upper()
    if not EORI_RE.fullmatch(eori):
        raise CbamExportValidationError(f"INVALID_IMPORTER_EORI_FORMAT:{eori}")
    declarant = _require_nonempty_str(declarant_name, "declarant_name")
    yr = _require_int_not_bool(reporting_year, "reporting_year")
    get_cbam_free_allocation_factor(yr)

    cert_price_eur = _require_decimal(
        cbam_certificate_price_eur, "cbam_certificate_price_eur", allow_zero=False
    )
    fx_eur_usd = _require_decimal(eur_to_usd_rate, "eur_to_usd_rate", allow_zero=False)
    cscf = _require_decimal(
        cross_sectoral_correction_factor, "cross_sectoral_correction_factor", allow_zero=False
    )
    if cscf > Decimal("1"):
        raise CbamExportValidationError("CSCF_EXCEEDS_UNITY")

    if not isinstance(quarterly_batches, Mapping) or not quarterly_batches:
        raise CbamExportValidationError("QUARTERLY_BATCHES_MUST_BE_NONEMPTY_MAPPING")
    for q_key in quarterly_batches:
        if q_key not in VALID_QUARTERS:
            raise CbamExportValidationError(f"INVALID_QUARTER_KEY:{q_key}")

    ordered_quarters = [q for q in VALID_QUARTERS if q in quarterly_batches]
    cumulative_consignments: List[Mapping[str, Any]] = []
    cumulative_mass_kg = Decimal("0")
    threshold_crossed_quarter: Optional[str] = None
    threshold_crossed_consignment_id: Optional[str] = None
    threshold_crossed_cumulative_kg: Optional[str] = None
    seen_ids: set[str] = set()

    quarter_summaries: List[Dict[str, Any]] = []
    prev_holding_certs_int = 0

    for q in ordered_quarters:
        batch = quarterly_batches[q]
        if not isinstance(batch, Sequence) or isinstance(batch, (str, bytes)):
            raise CbamExportValidationError(f"BATCH_{q}_NOT_SEQUENCE")
        for idx, item in enumerate(batch):
            if not isinstance(item, Mapping):
                raise CbamExportValidationError(f"CONSIGNMENT_IN_{q}_NOT_MAPPING")
            cid = _require_nonempty_str(item.get("consignment_id"), f"consignment_id_{q}_{idx}")
            if cid in seen_ids:
                raise CbamExportValidationError(f"DUPLICATE_CONSIGNMENT_ID_ACROSS_QUARTERS:{cid}")
            seen_ids.add(cid)

            spec = classify_cn_code(item.get("cn_code"))
            origin = _validate_origin_country(item.get("origin_country"), f"origin_country_{q}_{idx}")
            military_raw = item.get("military_ucc_exempt", False)
            if not isinstance(military_raw, bool):
                raise CbamExportValidationError(f"INVALID_BOOL_MILITARY_EXEMPT_{q}_{idx}")

            qty = _require_decimal(item.get("quantity_units"), f"quantity_units_{q}_{idx}", allow_zero=False)
            if spec.sector == "electricity":
                if "net_mass_kg" in item and item["net_mass_kg"] is not None:
                    provided_mass = _require_decimal(
                        item["net_mass_kg"], f"net_mass_kg_{q}_{idx}", allow_zero=True
                    )
                    if provided_mass != Decimal("0"):
                        raise CbamExportValidationError(
                            f"ELECTRICITY_NONZERO_MASS_NOT_ALLOWED:{cid}:{provided_mass}"
                        )
                mass_kg = Decimal("0")
            elif "net_mass_kg" in item and item["net_mass_kg"] is not None:
                mass_kg = _require_decimal(item["net_mass_kg"], f"net_mass_kg_{q}_{idx}", allow_zero=False)
                expected_mass_kg = qty * Decimal("1000")
                max_delta = expected_mass_kg * MASS_QUANTITY_TOLERANCE_RATIO
                if abs(mass_kg - expected_mass_kg) > max_delta:
                    raise CbamExportValidationError(
                        f"MASS_QUANTITY_MISMATCH_CIRCUMVENTION:{cid}:mass={mass_kg}:expected={expected_mass_kg}"
                    )
            else:
                mass_kg = qty * Decimal("1000")

            if not military_raw and origin not in ANNEX_III_EXEMPT_ORIGINS and spec.mass_threshold_eligible:
                prev_mass = cumulative_mass_kg
                cumulative_mass_kg += mass_kg
                if prev_mass <= MASS_THRESHOLD_KG < cumulative_mass_kg and threshold_crossed_quarter is None:
                    threshold_crossed_quarter = q
                    threshold_crossed_consignment_id = cid
                    threshold_crossed_cumulative_kg = str(_q4(cumulative_mass_kg))

            cumulative_consignments.append(item)

        if not cumulative_consignments:
            quarter_summaries.append(
                {
                    "quarter": q,
                    "batch_consignment_count": 0,
                    "cumulative_consignment_count": 0,
                    "cumulative_mass_threshold_kg": "0.0000",
                    "mass_de_minimis_exempt": True,
                    "cumulative_certificates_to_surrender": "0.0000",
                    "required_50pct_holding_certificates_exact": "0.0000",
                    "required_50pct_holding_certificates_ceil": 0,
                    "incremental_certificates_to_buy_this_quarter": 0,
                    "required_50pct_holding_cost_usd": "0.00 USD",
                    "cumulative_art9_origin_credit_usd": "0.00 USD",
                    "cumulative_total_liability_usd": "0.00 USD",
                    "declaration_receipt_sha256": None,
                }
            )
            continue

        rep_date = f"{yr}-{QUARTER_END_DATES[q]}"
        decl = build_cbam_declaration(
            declaration_id=f"{eori}-{yr}-{q}-CUMULATIVE",
            importer_eori=eori,
            declarant_name=declarant,
            reporting_year=yr,
            reporting_date=rep_date,
            cbam_certificate_price_eur=cert_price_eur,
            eur_to_usd_rate=fx_eur_usd,
            consignments=cumulative_consignments,
            cross_sectoral_correction_factor=cscf,
        )
        cum_certs = Decimal(decl["totals"]["certificates_to_surrender"])
        req_hold_exact = _q4(cum_certs * QUARTERLY_HOLDING_RATIO)
        req_hold_int = _ceil_certs(req_hold_exact)
        incremental_buy = max(0, req_hold_int - prev_holding_certs_int)
        prev_holding_certs_int = max(prev_holding_certs_int, req_hold_int)
        hold_cost_usd = _q2(Decimal(req_hold_int) * cert_price_eur * fx_eur_usd)

        quarter_summaries.append(
            {
                "quarter": q,
                "batch_consignment_count": len(batch),
                "cumulative_consignment_count": len(cumulative_consignments),
                "cumulative_mass_threshold_kg": decl["header"]["cumulative_mass_threshold_kg"],
                "mass_de_minimis_exempt": decl["header"]["mass_de_minimis_exempt"],
                "cumulative_certificates_to_surrender": str(_q4(cum_certs)),
                "required_50pct_holding_certificates_exact": str(req_hold_exact),
                "required_50pct_holding_certificates_ceil": req_hold_int,
                "incremental_certificates_to_buy_this_quarter": incremental_buy,
                "required_50pct_holding_cost_usd": f"{str(hold_cost_usd)} USD",
                "cumulative_art9_origin_credit_usd": decl["totals"]["art9_origin_credit_usd"],
                "cumulative_total_liability_usd": decl["totals"]["total_liability_usd"],
                "declaration_receipt_sha256": decl["receipt_sha256"],
            }
        )

    final_q = quarter_summaries[-1]
    annual_total_certs = Decimal(final_q["cumulative_certificates_to_surrender"])
    annual_true_up_certs = max(0, _ceil_certs(annual_total_certs) - prev_holding_certs_int)

    result: Dict[str, Any] = {
        "schema": ROLLUP_SCHEMA_VERSION,
        "importer_eori": eori,
        "declarant_name": declarant,
        "reporting_year": yr,
        "currency_policy": "USD_ONLY_WITH_EXACT_EUR_FX_ZERO_CHR36",
        "quarterly_holding_ratio": str(QUARTERLY_HOLDING_RATIO),
        "mass_de_minimis_threshold_kg": str(_q4(MASS_THRESHOLD_KG)),
        "threshold_crossed": threshold_crossed_quarter is not None,
        "threshold_crossed_quarter": threshold_crossed_quarter,
        "threshold_crossed_consignment_id": threshold_crossed_consignment_id,
        "threshold_crossed_cumulative_kg": threshold_crossed_cumulative_kg,
        "quarters": quarter_summaries,
        "year_end_reconciliation": {
            "annual_certificates_to_surrender_exact": final_q["cumulative_certificates_to_surrender"],
            "annual_certificates_to_surrender_ceil": _ceil_certs(annual_total_certs),
            "certificates_held_by_q4": prev_holding_certs_int,
            "annual_surrender_true_up_certificates": annual_true_up_certs,
            "annual_total_liability_usd": final_q["cumulative_total_liability_usd"],
            "annual_art9_origin_credit_usd": final_q["cumulative_art9_origin_credit_usd"],
        },
    }
    canonical = json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    if chr(36) in canonical.decode("utf-8"):
        raise CbamExportValidationError("FORBIDDEN_CHR36_IN_ROLLUP_OUTPUT")
    sha = hashlib.sha256(canonical).hexdigest()
    result["rollup_receipt_id"] = f"ALTECHQ-{sha[:12].upper()}"
    result["rollup_sha256"] = sha
    return result

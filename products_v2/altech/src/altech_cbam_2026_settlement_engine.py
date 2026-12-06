"""AlTech EU CBAM 2026 Quarterly-Average Pricing, Art. 23 Repurchase, Art. 24 Cancellation & Art. 26 Penalty Engine (v1.3.2).

Implements Regulation (EU) 2023/956 as amended by Omnibus Simplification Regulation (EU) 2025/2083
(OJ L, 2025/2083, 17.10.2025, effective 20.10.2025):
- Art. 21(1a): For 2026 embedded emissions, CBAM certificate price is the quarterly average of
  EU ETS auction closing prices for the quarter of importation (Q1..Q4). Sales open 1 Feb 2027.
  v1.3.1 fixes retroactive 50-tonne de minimis crossing attribution: when an importer remains
  <= 50t in earlier quarters (e.g. Q1..Q2) and crosses 50t in a later quarter (e.g. Q3), earlier
  quarters' retroactive certificates are priced at their own quarter-of-importation Art. 21(1a)
  ETS average price rather than the crossing quarter's price.
  v1.3.2 fixes Art. 9 + Art. 21(1a) parity for Art. 22(2)/Art. 23(2) repurchase caps and
  naive crossing-quarter attribution: when origin carbon price credits (Art. 9) are present
  under varying quarterly ETS prices, both the 50% quarterly holding obligation (Art. 22(2),
  governing the Art. 23(2) repurchase cap) and the naive crossing-quarter baseline are computed
  from the Art. 21(1a) per-quarter certificate schedule instead of the flat mean-price rollup.
- Art. 6(1) & Art. 22(1): Annual declaration and surrender deadline is 30 September of year+1
  (first surrender for 2026 imports due 30 September 2027).
- Art. 23(1)-(2): Repurchase request deadline is 31 October; repurchase is capped at the Art. 22(2)
  purchase obligation (50% quarterly holding), EXCEPT if an authorised declarant purchased advance
  certificates anticipating exceeding the 50-tonne de minimis threshold and remained <= 50,000 kg,
  in which case 100% of advance certificates are eligible for repurchase.
- Art. 24(2)-(3): On 1 November 2027, unused certificates purchased for 2026 embedded emissions
  are cancelled without compensation (unless suspended for a contested dispute amount).
- Art. 26: Excess-emissions non-surrender penalty harmonised with EU ETS (100 EUR/tCO2e indexed by
  HICP since 2012), without releasing the declarant from the obligation to surrender missing certificates.

Exact Decimal arithmetic, USD-only output policy (zero chr(36)), deterministic SHA-256 receipt.
"""

from __future__ import annotations

from decimal import Decimal, ROUND_CEILING, ROUND_HALF_UP
import hashlib
import json
from typing import Any, Dict, List, Mapping, Optional, Sequence

from altech_cbam_quarterly_rollup import (  # type: ignore
    QUARTER_END_DATES,
    QUARTERLY_HOLDING_RATIO,
    VALID_QUARTERS,
    compute_annual_quarterly_rollup,
)
from altech_cbam_xml_exporter import (  # type: ignore
    CbamExportValidationError,
    EORI_RE,
    QUANT_2,
    QUANT_4,
    _require_decimal,
    _require_int_not_bool,
    _require_nonempty_str,
    build_cbam_declaration,
    get_cbam_free_allocation_factor,
)

SETTLEMENT_SCHEMA_VERSION = "ALTECH-CBAM26-SETTLEMENT-V1.3.1"
ART26_BASE_PENALTY_EUR = Decimal("100.00")


def _q4(val: Decimal) -> Decimal:
    return val.quantize(QUANT_4, rounding=ROUND_HALF_UP)


def _q2(val: Decimal) -> Decimal:
    return val.quantize(QUANT_2, rounding=ROUND_HALF_UP)


def _ceil_certs(val: Decimal) -> int:
    if val <= Decimal("0"):
        return 0
    return int(val.to_integral_value(rounding=ROUND_CEILING))


def _require_nonneg_int_not_bool(val: Any, field: str) -> int:
    iv = _require_int_not_bool(val, field)
    if iv < 0:
        raise CbamExportValidationError(f"NEGATIVE_INT_NOT_ALLOWED:{field}:{iv}")
    return iv


def compute_2026_cbam_settlement(
    *,
    importer_eori: str,
    declarant_name: str,
    reporting_year: int,
    quarterly_certificate_prices_eur: Mapping[str, Decimal | str | int | float],
    eur_to_usd_rate: Decimal | str | int | float,
    quarterly_batches: Mapping[str, Sequence[Mapping[str, Any]]],
    purchased_certificates_total: int,
    surrendered_certificates_by_sep30: Optional[int] = None,
    contested_dispute_certificates: int = 0,
    hicp_penalty_index_factor: Decimal | str | int | float = Decimal("1.2800"),
    cross_sectoral_correction_factor: Decimal | str | int | float = Decimal("1.0000"),
) -> Dict[str, Any]:
    """Compute Art. 21(1a) quarterly-weighted cost, Art. 23 repurchase, Art. 24 forfeiture & Art. 26 penalty."""
    eori = _require_nonempty_str(importer_eori, "importer_eori").upper()
    if not EORI_RE.fullmatch(eori):
        raise CbamExportValidationError(f"INVALID_IMPORTER_EORI_FORMAT:{eori}")
    declarant = _require_nonempty_str(declarant_name, "declarant_name")
    yr = _require_int_not_bool(reporting_year, "reporting_year")
    get_cbam_free_allocation_factor(yr)

    fx_eur_usd = _require_decimal(eur_to_usd_rate, "eur_to_usd_rate", allow_zero=False)
    cscf = _require_decimal(
        cross_sectoral_correction_factor, "cross_sectoral_correction_factor", allow_zero=False
    )
    if cscf > Decimal("1"):
        raise CbamExportValidationError("CSCF_EXCEEDS_UNITY")

    hicp_factor = _require_decimal(
        hicp_penalty_index_factor, "hicp_penalty_index_factor", allow_zero=False
    )
    if hicp_factor < Decimal("1"):
        raise CbamExportValidationError("HICP_PENALTY_INDEX_BELOW_UNITY")

    purchased_total = _require_nonneg_int_not_bool(
        purchased_certificates_total, "purchased_certificates_total"
    )
    disputed_certs = _require_nonneg_int_not_bool(
        contested_dispute_certificates, "contested_dispute_certificates"
    )

    if not isinstance(quarterly_certificate_prices_eur, Mapping) or not quarterly_certificate_prices_eur:
        raise CbamExportValidationError("QUARTERLY_PRICES_MUST_BE_NONEMPTY_MAPPING")
    if not isinstance(quarterly_batches, Mapping) or not quarterly_batches:
        raise CbamExportValidationError("QUARTERLY_BATCHES_MUST_BE_NONEMPTY_MAPPING")

    for price_q, price_val in quarterly_certificate_prices_eur.items():
        if price_q not in VALID_QUARTERS:
            raise CbamExportValidationError(f"INVALID_QUARTER_PRICE_KEY:{price_q}")
        _require_decimal(
            price_val,
            f"quarterly_certificate_prices_eur_{price_q}",
            allow_zero=False,
        )

    parsed_prices_eur: Dict[str, Decimal] = {}
    for q_key in quarterly_batches:
        if q_key not in VALID_QUARTERS:
            raise CbamExportValidationError(f"INVALID_QUARTER_KEY:{q_key}")
        if q_key not in quarterly_certificate_prices_eur:
            raise CbamExportValidationError(f"MISSING_QUARTERLY_ETS_PRICE:{q_key}")
        parsed_prices_eur[q_key] = _require_decimal(
            quarterly_certificate_prices_eur[q_key],
            f"quarterly_certificate_prices_eur_{q_key}",
            allow_zero=False,
        )

    mean_price_eur = sum(parsed_prices_eur.values(), Decimal("0")) / Decimal(len(parsed_prices_eur))
    rollup = compute_annual_quarterly_rollup(
        importer_eori=eori,
        declarant_name=declarant,
        reporting_year=yr,
        cbam_certificate_price_eur=mean_price_eur,
        eur_to_usd_rate=fx_eur_usd,
        quarterly_batches=quarterly_batches,
        cross_sectoral_correction_factor=cscf,
    )

    # Art. 21(1a) quarter-of-importation attribution: map each consignment in the full-year
    # declaration back to its import quarter so retroactive 50t threshold crossings price
    # Q1..Q(k-1) imports at their own quarter-of-importation ETS average prices.
    ordered_quarters = [q for q in VALID_QUARTERS if q in quarterly_batches]
    all_consignments: List[Mapping[str, Any]] = []
    cid_to_quarter: Dict[str, str] = {}
    cid_to_item: Dict[str, Mapping[str, Any]] = {}
    for q in ordered_quarters:
        for item in quarterly_batches[q]:
            cid = _require_nonempty_str(item.get("consignment_id"), f"consignment_id_{q}")
            cid_to_quarter[cid] = q
            cid_to_item[cid] = item
            all_consignments.append(item)

    quarter_certs_by_import: Dict[str, Decimal] = {q: Decimal("0.0000") for q in ordered_quarters}
    has_art9_origin_credit = False
    if all_consignments:
        annual_decl = build_cbam_declaration(
            declaration_id=f"{eori}-{yr}-ANNUAL-ART21",
            importer_eori=eori,
            declarant_name=declarant,
            reporting_year=yr,
            reporting_date=f"{yr}-{QUARTER_END_DATES[ordered_quarters[-1]]}",
            cbam_certificate_price_eur=mean_price_eur,
            eur_to_usd_rate=fx_eur_usd,
            consignments=all_consignments,
            cross_sectoral_correction_factor=cscf,
        )
        for line in annual_decl["consignments"]:
            cid = line["consignment_id"]
            q_imp = cid_to_quarter[cid]
            if line["exemption_status"] != "TAXABLE":
                certs_due_q = Decimal("0.0000")
            else:
                item = cid_to_item[cid]
                paid_usd = _require_decimal(
                    item.get("origin_carbon_price_paid_usd_per_tco2e", Decimal("0")),
                    f"origin_carbon_price_paid_usd_per_tco2e_{q_imp}",
                    allow_zero=True,
                )
                rebate_usd = _require_decimal(
                    item.get("origin_carbon_rebate_usd_per_tco2e", Decimal("0")),
                    f"origin_carbon_rebate_usd_per_tco2e_{q_imp}",
                    allow_zero=True,
                )
                paid_eur = _require_decimal(
                    item.get("origin_carbon_price_paid_eur_per_tco2e", Decimal("0")),
                    f"origin_carbon_price_paid_eur_per_tco2e_{q_imp}",
                    allow_zero=True,
                )
                rebate_eur = _require_decimal(
                    item.get("origin_carbon_rebate_eur_per_tco2e", Decimal("0")),
                    f"origin_carbon_rebate_eur_per_tco2e_{q_imp}",
                    allow_zero=True,
                )
                net_origin_eur = (paid_eur - rebate_eur) + ((paid_usd - rebate_usd) / fx_eur_usd)
                if net_origin_eur > Decimal("0"):
                    has_art9_origin_credit = True
                gross_total_q = Decimal(line["gross_total_tco2e"])
                net_before_art9_q = Decimal(line["net_chargeable_before_art9_tco2e"])
                q_price_eur_imp = parsed_prices_eur[q_imp]
                art9_reduction_q = min(
                    net_before_art9_q,
                    _q4((gross_total_q * net_origin_eur) / q_price_eur_imp),
                )
                certs_due_q = max(Decimal("0.0000"), net_before_art9_q - art9_reduction_q)
            quarter_certs_by_import[q_imp] += certs_due_q

    threshold_crossed_quarter: Optional[str] = rollup.get("threshold_crossed_quarter")
    q_summary_by_name = {row["quarter"]: row for row in rollup["quarters"]}
    prev_cum_certs = Decimal("0")
    cum_art21_certs = Decimal("0")
    art22_held_by_q4_art21 = 0
    weighted_cost_eur = Decimal("0")
    weighted_liability_usd_sum = Decimal("0.00")
    naive_crossing_cost_eur = Decimal("0")
    retroactive_reallocation_applied = False
    quarter_pricing_rows: List[Dict[str, Any]] = []

    for q in ordered_quarters:
        q_row = q_summary_by_name[q]
        q_certs = _q4(quarter_certs_by_import[q])
        cum_art21_certs += q_certs

        if has_art9_origin_credit:
            # Under Art. 9 + Art. 21(1a), derive both the Art. 22(2) 50% quarterly holding
            # obligation and the naive crossing-quarter baseline from quarter-of-importation
            # ETS prices rather than the flat mean-price rollup.
            if q_row["mass_de_minimis_exempt"]:
                naive_cum = Decimal("0")
            else:
                naive_cum = cum_art21_certs
                req_hold_q = _ceil_certs(_q4(cum_art21_certs * QUARTERLY_HOLDING_RATIO))
                art22_held_by_q4_art21 = max(art22_held_by_q4_art21, req_hold_q)
            naive_delta = max(Decimal("0"), naive_cum - prev_cum_certs)
            prev_cum_certs = naive_cum
        else:
            cum_certs = Decimal(q_row["cumulative_certificates_to_surrender"])
            naive_delta = max(Decimal("0"), cum_certs - prev_cum_certs)
            prev_cum_certs = cum_certs

        was_exempt_at_quarter_close = bool(q_row["mass_de_minimis_exempt"]) and q_certs > Decimal("0")
        if was_exempt_at_quarter_close:
            retroactive_reallocation_applied = True

        q_price_eur = parsed_prices_eur[q]
        q_price_usd = _q4(q_price_eur * fx_eur_usd)
        q_cost_eur = q_certs * q_price_eur
        q_cost_usd = _q2(q_cost_eur * fx_eur_usd)
        weighted_cost_eur += q_cost_eur
        weighted_liability_usd_sum += q_cost_usd
        naive_crossing_cost_eur += naive_delta * q_price_eur
        quarter_pricing_rows.append(
            {
                "quarter": q,
                "pricing_basis": "ART21_1A_QUARTERLY_AVG_2026" if yr == 2026 else "ART21_1_WEEKLY_PROXY",
                "ets_price_eur": str(_q4(q_price_eur)),
                "ets_price_usd": f"{str(_q2(q_price_usd))} USD",
                "incremental_certificates_exact": str(q_certs),
                "retroactive_from_earlier_exempt_quarter": was_exempt_at_quarter_close,
                "quarterly_weighted_liability_usd": f"{str(q_cost_usd)} USD",
            }
        )

    summed_quarter_certs = _q4(sum(quarter_certs_by_import.values(), Decimal("0")))
    if has_art9_origin_credit:
        annual_required_exact = summed_quarter_certs
        annual_required_ceil = _ceil_certs(annual_required_exact)
    else:
        annual_required_exact = Decimal(rollup["year_end_reconciliation"]["annual_certificates_to_surrender_exact"])
        annual_required_ceil = int(rollup["year_end_reconciliation"]["annual_certificates_to_surrender_ceil"])
        if summed_quarter_certs != _q4(annual_required_exact):
            raise CbamExportValidationError("QUARTERLY_CERT_CONSERVATION_MISMATCH")

    final_q_row = rollup["quarters"][-1]
    de_minimis_exempt_full_year = bool(final_q_row["mass_de_minimis_exempt"]) and annual_required_ceil == 0

    if surrendered_certificates_by_sep30 is None:
        surrendered_int = min(purchased_total, annual_required_ceil)
    else:
        surrendered_int = _require_nonneg_int_not_bool(
            surrendered_certificates_by_sep30, "surrendered_certificates_by_sep30"
        )
        if surrendered_int > purchased_total:
            raise CbamExportValidationError(
                f"SURRENDERED_EXCEEDS_PURCHASED:{surrendered_int}>{purchased_total}"
            )
        if surrendered_int > annual_required_ceil:
            raise CbamExportValidationError(
                f"SURRENDERED_EXCEEDS_ANNUAL_REQUIRED:{surrendered_int}>{annual_required_ceil}"
            )

    if annual_required_exact > Decimal("0"):
        eff_price_eur = weighted_cost_eur / annual_required_exact
    else:
        eff_price_eur = mean_price_eur
    eff_price_usd = eff_price_eur * fx_eur_usd

    # Art. 23 Repurchase Cap (31 October deadline)
    excess_after_surrender = max(0, purchased_total - surrendered_int)
    if has_art9_origin_credit:
        art22_obligation_certs = art22_held_by_q4_art21
    else:
        art22_obligation_certs = int(rollup["year_end_reconciliation"]["certificates_held_by_q4"])
    if de_minimis_exempt_full_year:
        repurchase_cap_certs = purchased_total
        repurchase_rule = "ART23_DE_MINIMIS_100PCT_REFUND"
    else:
        repurchase_cap_certs = art22_obligation_certs
        repurchase_rule = "ART23_ART22_2_50PCT_OBLIGATION_CAP"

    repurchasable_certs = min(excess_after_surrender, repurchase_cap_certs)
    remaining_after_repurchase = max(0, excess_after_surrender - repurchasable_certs)

    # Art. 24(2)-(3) 1 November Cancellation without compensation (minus contested dispute suspension)
    suspended_by_dispute = min(remaining_after_repurchase, disputed_certs)
    cancelled_nov1_certs = max(0, remaining_after_repurchase - suspended_by_dispute)
    forfeiture_loss_usd = _q2(Decimal(cancelled_nov1_certs) * eff_price_usd)
    repurchase_recovery_usd = _q2(Decimal(repurchasable_certs) * eff_price_usd)

    # Art. 26 Non-surrender penalty + catch-up surrender obligation
    shortfall_certs = max(0, annual_required_ceil - surrendered_int)
    unit_penalty_eur = ART26_BASE_PENALTY_EUR * hicp_factor
    unit_penalty_usd = unit_penalty_eur * fx_eur_usd
    art26_penalty_usd = _q2(Decimal(shortfall_certs) * unit_penalty_usd)
    catchup_surrender_cost_usd = _q2(Decimal(shortfall_certs) * eff_price_usd)
    total_shortfall_exposure_usd = _q2(art26_penalty_usd + catchup_surrender_cost_usd)

    weighted_liability_usd = _q2(weighted_liability_usd_sum)
    flat_mean_liability_usd = _q2(annual_required_exact * mean_price_eur * fx_eur_usd)
    pricing_drift_usd = _q2(weighted_liability_usd - flat_mean_liability_usd)
    naive_crossing_liability_usd = _q2(naive_crossing_cost_eur * fx_eur_usd)
    retroactive_reallocation_delta_usd = _q2(weighted_liability_usd - naive_crossing_liability_usd)

    calendar = {
        "certificate_sales_open_date": f"{yr + 1}-02-01" if yr == 2026 else f"{yr}-01-01",
        "annual_declaration_and_surrender_deadline": f"{yr + 1}-09-30",
        "repurchase_request_deadline": f"{yr + 1}-10-31",
        "zero_compensation_cancellation_date": f"{yr + 1}-11-01" if yr == 2026 else f"{yr + 2}-11-01",
    }

    result: Dict[str, Any] = {
        "schema": SETTLEMENT_SCHEMA_VERSION,
        "legal_basis": "Regulation (EU) 2023/956 as amended by Regulation (EU) 2025/2083 (OJ L 17.10.2025)",
        "importer_eori": eori,
        "declarant_name": declarant,
        "reporting_year": yr,
        "currency_policy": "USD_ONLY_ZERO_CHR36",
        "compliance_calendar": calendar,
        "de_minimis_exempt_full_year": de_minimis_exempt_full_year,
        "threshold_crossed_quarter": threshold_crossed_quarter,
        "retroactive_threshold_reallocation_applied": retroactive_reallocation_applied,
        "quarterly_pricing_breakdown": quarter_pricing_rows,
        "pricing_reconciliation": {
            "pricing_attribution_mode": "QUARTER_OF_IMPORTATION_ART21_1A",
            "annual_required_certificates_exact": str(_q4(annual_required_exact)),
            "annual_required_certificates_ceil": annual_required_ceil,
            "weighted_average_ets_price_eur": str(_q4(eff_price_eur)),
            "weighted_average_ets_price_usd": f"{str(_q2(eff_price_usd))} USD",
            "art21_quarterly_weighted_liability_usd": f"{str(weighted_liability_usd)} USD",
            "flat_mean_price_liability_usd": f"{str(flat_mean_liability_usd)} USD",
            "quarterly_vs_flat_pricing_drift_usd": f"{str(pricing_drift_usd)} USD",
            "naive_crossing_quarter_liability_usd": f"{str(naive_crossing_liability_usd)} USD",
            "retroactive_reallocation_delta_usd": f"{str(retroactive_reallocation_delta_usd)} USD",
        },
        "art23_repurchase_and_art24_cancellation": {
            "purchased_certificates_total": purchased_total,
            "surrendered_certificates_by_sep30": surrendered_int,
            "excess_certificates_after_surrender": excess_after_surrender,
            "repurchase_rule": repurchase_rule,
            "repurchase_cap_certificates": repurchase_cap_certs,
            "repurchasable_certificates_by_oct31": repurchasable_certs,
            "repurchase_recovery_usd": f"{str(repurchase_recovery_usd)} USD",
            "contested_dispute_suspended_certificates": suspended_by_dispute,
            "cancelled_without_compensation_nov1_certificates": cancelled_nov1_certs,
            "forfeiture_loss_usd": f"{str(forfeiture_loss_usd)} USD",
        },
        "art26_non_surrender_risk": {
            "shortfall_certificates": shortfall_certs,
            "hicp_penalty_index_factor": str(_q4(hicp_factor)),
            "unit_penalty_usd": f"{str(_q2(unit_penalty_usd))} USD",
            "art26_penalty_usd": f"{str(art26_penalty_usd)} USD",
            "mandatory_catchup_surrender_usd": f"{str(catchup_surrender_cost_usd)} USD",
            "total_shortfall_exposure_usd": f"{str(total_shortfall_exposure_usd)} USD",
            "compliant_on_surrender": shortfall_certs == 0,
        },
        "rollup_receipt_sha256": rollup["rollup_sha256"],
    }

    canonical = json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    if chr(36) in canonical.decode("utf-8"):
        raise CbamExportValidationError("FORBIDDEN_CHR36_IN_SETTLEMENT_OUTPUT")
    sha = hashlib.sha256(canonical).hexdigest()
    result["settlement_receipt_id"] = f"ALTECHS-{sha[:12].upper()}"
    result["settlement_sha256"] = sha
    return result

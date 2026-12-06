#!/usr/bin/env python3
"""Tahta Lab EUDR Regulation (EU) 2025/2650 & Implementing Regulation (EU) 2025/1093 Engine (v1.1.2).

Regulatory Grounding:
  - Regulation (EU) 2023/1115 (EUDR Art. 1(2), Art. 3, Art. 13, Art. 25, Art. 37)
  - Commission Implementing Regulation (EU) 2025/1093 of 22 May 2025 (country risk
    benchmarking: low 1 pct, standard 3 pct, high 9 pct operator & volume checks;
    Turkiye TR classified as low risk)
  - Regulation (EU) 2025/2650 of 19 December 2025 (Art. 2(15a) micro/small primary
    operator, Art. 4a & Annex III one-off simplified declaration, Art. 4a(3) material
    change update trigger, Art. 4(5) & Art. 5 downstream operator/trader 5-year
    retention and substantiated concerns escalation, Art. 38(3) 2024-12-31 cutoff)
  - Directive 2013/34/EU as amended by Commission Delegated Directive (EU) 2023/2775
    (micro/small/medium undertaking 2-of-3 thresholds, expressed in exact USD)

Design Guarantees (v1.1.2 Security Hardening — TL2650-SEC-01..08 + TL-RT-05..06):
  - Pure Python 3.11+ standard library (zero external dependencies).
  - Exact finite Decimal arithmetic (fail-closed on NaN/Infinity/exponent DoS).
  - Strict Python bool & int type guards (rejects bool-as-int & string truthiness).
  - Strict ASCII ISO-2 country, HS-code, and EORI regex validation.
  - XXE/DTD/PI/control-char/surrogate/smuggled-child-hardened XML export & verification,
    requiring all 4 mandatory Annex III child nodes, core sub-elements, and ISO-8601 asOf.
  - Fail-closed blank entity_name and invalid declared_plot_area_ha guards.
  - Chronological harvest <= placement/receipt and Art. 4a(3) previous_declared_quantity guards.
  - Zero ASCII-36 characters in source, inputs, and serialized outputs (enforced under python -O).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import date
from decimal import Decimal
import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Sequence
import xml.etree.ElementTree as ET

from tahtalab_eudr_dds_exporter import (
    EUDR_ANNEX1_WOOD_HS4,
    EUDR_ENTRY_INTO_FORCE,
    EUDR_EUTR_TRANSITIONAL_END,
    EUDR_MAIN_APPLICATION_DATE,
    EUDR_MICRO_SMALL_NON_EUTR_DATE,
    MAX_XML_BYTES,
    _EORI_RE,
    _HEX64_RE,
    _HS_CODE_RE,
    _ISO2_RE,
    _XML_FORBIDDEN_RE,
    _XML_INVALID_CTRL_RE,
    _assert_xml_safe_text,
    _canonical_json_bytes,
    _has_lone_surrogate,
    _is_finite_decimal,
    _q4,
    validate_rfc7946_traces_geometry,
)

PACKAGE_VERSION = "1.1.2"
SCHEMA_VERSION_SD = "TAHTALAB-EUDR-SD-V1"
SCHEMA_VERSION_CHAIN = "TAHTALAB-EUDR-CHAIN-V1"
EUDR_ESTABLISHMENT_CUTOFF_2025_2650 = date(2024, 12, 31)
DEFAULT_EUR_TO_USD_RATE = Decimal("1.0800")
EUDR_ART25_MIN_MAX_FINE_RATIO = Decimal("0.04")
_SD_ID_RE = re.compile(r"TL-EUDR-SD-V1-[0-9A-F]{12}")
_XML_PI_RE = re.compile(r"<\?(?!xml\b)[^?]*\?>", re.IGNORECASE)
_ALLOWED_SD_CHILDREN = frozenset({"PrimaryOperator", "Product", "ProductionLocation", "AnnexIIIConfirmation"})
_REQUIRED_SD_SUBFIELDS = (
    ("PrimaryOperator", "Name"),
    ("PrimaryOperator", "Address"),
    ("Product", "HSCode"),
    ("Product", "TradeName"),
    ("Product", "AnnualQuantity"),
    ("ProductionLocation", "CountryOfProduction"),
    ("ProductionLocation", "LocationMode"),
)

# Commission Implementing Regulation (EU) 2025/1093 (OJ L, 23.05.2025)
HIGH_RISK_COUNTRIES_2025_1093 = frozenset({"BY", "KP", "MM", "RU"})

EU27_MEMBER_STATES = frozenset({
    "AT", "BE", "BG", "CY", "CZ", "DE", "DK", "EE", "ES", "FI", "FR",
    "GR", "HR", "HU", "IE", "IT", "LT", "LU", "LV", "MT", "NL", "PL",
    "PT", "RO", "SE", "SI", "SK",
})

# Verified low-risk third countries listed in Annex of Implementing Regulation (EU) 2025/1093
LOW_RISK_NON_EU_2025_1093 = frozenset({
    "AE", "AL", "AM", "AU", "BA", "CA", "CH", "CN", "CR", "GB", "GE",
    "IS", "JP", "KR", "LI", "MD", "ME", "MK", "NO", "NZ", "RS", "SG",
    "TR", "UA", "US", "UY", "VN",
})

LOW_RISK_COUNTRIES_2025_1093 = EU27_MEMBER_STATES | LOW_RISK_NON_EU_2025_1093

# Directive 2013/34/EU as amended by Delegated Directive (EU) 2023/2775 statutory base limits
_MICRO_BASE_BS = Decimal("450000")
_MICRO_BASE_TURNOVER = Decimal("900000")
_MICRO_MAX_EMPLOYEES = 10

_SMALL_BASE_BS = Decimal("5000000")
_SMALL_BASE_TURNOVER = Decimal("10000000")
_SMALL_MAX_EMPLOYEES = 50

_MEDIUM_BASE_BS = Decimal("25000000")
_MEDIUM_BASE_TURNOVER = Decimal("50000000")
_MEDIUM_MAX_EMPLOYEES = 250


class Eudr20252650Error(ValueError):
    """Raised on fail-closed Regulation (EU) 2025/2650 validation or XML export errors."""


def _add_years_safe(base_date: date, years: int) -> date:
    target_year = base_date.year + years
    try:
        return base_date.replace(year=target_year)
    except ValueError:
        return date(target_year, 2, 28)


def _is_strict_non_neg_int(val: object) -> bool:
    return type(val) is int and val >= 0


def _is_strict_bool(val: object) -> bool:
    return type(val) is bool


def _validate_iso2_strict(country_code: object) -> str:
    if not isinstance(country_code, str):
        raise Eudr20252650Error("INVALID_ISO_COUNTRY_CODE")
    cc = country_code.strip().upper()
    if not _ISO2_RE.fullmatch(cc):
        raise Eudr20252650Error("INVALID_ISO_COUNTRY_CODE")
    return cc


def _extract_hs4_strict(hs_code: object) -> Optional[str]:
    if not isinstance(hs_code, str):
        return None
    raw = hs_code.strip()
    if not _HS_CODE_RE.fullmatch(raw):
        return None
    return "".join(ch for ch in raw if "0" <= ch <= "9")[:4]


def _assert_no_chr36(*values: Optional[str]) -> None:
    for v in values:
        if isinstance(v, str) and chr(36) in v:
            raise Eudr20252650Error("FORBIDDEN_ASCII36_IN_INPUT")


def _assert_xml_safe_sd(val: str) -> str:
    try:
        return _assert_xml_safe_text(val)
    except ValueError as exc:
        raise Eudr20252650Error(str(exc)) from exc


def classify_country_risk_2025_1093(country_code: str) -> Dict[str, Any]:
    """Classify strict ASCII ISO-3166-1 alpha-2 country under Implementing Regulation (EU) 2025/1093."""
    cc = _validate_iso2_strict(country_code)
    if cc in HIGH_RISK_COUNTRIES_2025_1093:
        return {
            "country_code": cc,
            "risk_tier": "high",
            "min_operator_check_pct": "9.0000",
            "min_volume_check_pct": "9.0000",
            "art13_simplified_dd_eligible": False,
            "regulation_ref": "Implementing Regulation (EU) 2025/1093 Annex (High Risk)",
        }
    if cc in LOW_RISK_COUNTRIES_2025_1093:
        return {
            "country_code": cc,
            "risk_tier": "low",
            "min_operator_check_pct": "1.0000",
            "min_volume_check_pct": None,
            "art13_simplified_dd_eligible": True,
            "regulation_ref": "Implementing Regulation (EU) 2025/1093 Annex (Low Risk)",
        }
    return {
        "country_code": cc,
        "risk_tier": "standard",
        "min_operator_check_pct": "3.0000",
        "min_volume_check_pct": None,
        "art13_simplified_dd_eligible": False,
        "regulation_ref": "Implementing Regulation (EU) 2025/1093 Art. 1(2) (Standard Risk Default)",
    }


@dataclass(frozen=True)
class UndertakingProfile:
    operator_name: str
    country_of_establishment: str
    established_on: date
    is_primary_producer: bool
    balance_sheet_usd: Decimal
    net_turnover_usd: Decimal
    avg_employees: int
    eur_to_usd_rate: Decimal = DEFAULT_EUR_TO_USD_RATE


def classify_undertaking_size(profile: UndertakingProfile) -> Dict[str, Any]:
    """Classify micro/small/medium/large using 2-of-3 criteria (Dir. 2013/34/EU + 2023/2775)."""
    _validate_iso2_strict(profile.country_of_establishment)
    _assert_no_chr36(profile.operator_name)
    if not _is_strict_bool(profile.is_primary_producer):
        raise Eudr20252650Error("INVALID_UNDERTAKING_BOOLEAN_FLAG")
    if (
        not _is_finite_decimal(profile.balance_sheet_usd)
        or not _is_finite_decimal(profile.net_turnover_usd)
        or not _is_finite_decimal(profile.eur_to_usd_rate)
        or not _is_strict_non_neg_int(profile.avg_employees)
        or profile.balance_sheet_usd < Decimal("0")
        or profile.net_turnover_usd < Decimal("0")
        or profile.eur_to_usd_rate <= Decimal("0")
    ):
        raise Eudr20252650Error("INVALID_UNDERTAKING_FINANCIAL_OR_STAFF_INPUT")

    fx = profile.eur_to_usd_rate
    micro_bs_usd = _q4(_MICRO_BASE_BS * fx)
    micro_to_usd = _q4(_MICRO_BASE_TURNOVER * fx)
    small_bs_usd = _q4(_SMALL_BASE_BS * fx)
    small_to_usd = _q4(_SMALL_BASE_TURNOVER * fx)
    med_bs_usd = _q4(_MEDIUM_BASE_BS * fx)
    med_to_usd = _q4(_MEDIUM_BASE_TURNOVER * fx)

    micro_hits = (
        int(profile.balance_sheet_usd <= micro_bs_usd)
        + int(profile.net_turnover_usd <= micro_to_usd)
        + int(profile.avg_employees <= _MICRO_MAX_EMPLOYEES)
    )
    small_hits = (
        int(profile.balance_sheet_usd <= small_bs_usd)
        + int(profile.net_turnover_usd <= small_to_usd)
        + int(profile.avg_employees <= _SMALL_MAX_EMPLOYEES)
    )
    med_hits = (
        int(profile.balance_sheet_usd <= med_bs_usd)
        + int(profile.net_turnover_usd <= med_to_usd)
        + int(profile.avg_employees <= _MEDIUM_MAX_EMPLOYEES)
    )

    if micro_hits >= 2:
        size_tier = "micro"
    elif small_hits >= 2:
        size_tier = "small"
    elif med_hits >= 2:
        size_tier = "medium"
    else:
        size_tier = "large"

    qualifies_micro_small_deferral_cutoff = (
        size_tier in {"micro", "small"}
        and profile.established_on <= EUDR_ESTABLISHMENT_CUTOFF_2025_2650
    )

    return {
        "size_tier": size_tier,
        "is_micro_or_small": size_tier in {"micro", "small"},
        "established_on": profile.established_on.isoformat(),
        "established_by_2024_12_31": profile.established_on <= EUDR_ESTABLISHMENT_CUTOFF_2025_2650,
        "qualifies_art38_3_non_eutr_deferral": qualifies_micro_small_deferral_cutoff,
        "thresholds_usd": {
            "eur_to_usd_rate": str(_q4(fx)),
            "micro_balance_sheet_max_usd": f"{micro_bs_usd} USD",
            "micro_net_turnover_max_usd": f"{micro_to_usd} USD",
            "small_balance_sheet_max_usd": f"{small_bs_usd} USD",
            "small_net_turnover_max_usd": f"{small_to_usd} USD",
            "medium_balance_sheet_max_usd": f"{med_bs_usd} USD",
            "medium_net_turnover_max_usd": f"{med_to_usd} USD",
        },
    }


@dataclass(frozen=True)
class SimplifiedDeclarationInput:
    operator_address: str
    crosses_eu_border: bool
    hs_code: str
    product_description: str
    trade_name: str
    country_of_production: str
    annual_quantity: Decimal
    quantity_unit: str  # "kg" | "m3" | "units"
    quantity_deviation_pct: Decimal  # e.g. Decimal("15.0000")
    annex3_due_diligence_confirmed: bool
    operator_eori: Optional[str] = None
    geolocation_geojson: Optional[Dict[str, Any]] = None
    declared_plot_area_ha: Optional[Decimal] = None
    postal_address_of_plots: Optional[str] = None
    previous_declared_quantity: Optional[Decimal] = None
    material_plot_change: bool = False


def evaluate_art4a_simplified_declaration(
    profile: UndertakingProfile,
    decl: SimplifiedDeclarationInput,
    as_of: date = date(2026, 12, 4),
) -> Dict[str, Any]:
    """Evaluate Regulation (EU) 2025/2650 Art. 4a & Annex III One-Off Simplified Declaration."""
    _assert_no_chr36(
        profile.operator_name,
        decl.operator_address,
        decl.operator_eori,
        decl.product_description,
        decl.trade_name,
        decl.postal_address_of_plots,
    )
    size_info = classify_undertaking_size(profile)
    risk_info = classify_country_risk_2025_1093(decl.country_of_production)

    if not _is_finite_decimal(decl.annual_quantity) or not _is_finite_decimal(decl.quantity_deviation_pct):
        raise Eudr20252650Error("NON_FINITE_DECLARATION_DECIMAL_INPUT")
    if decl.previous_declared_quantity is not None and not _is_finite_decimal(decl.previous_declared_quantity):
        raise Eudr20252650Error("NON_FINITE_PREVIOUS_QUANTITY_INPUT")
    if decl.declared_plot_area_ha is not None and not _is_finite_decimal(decl.declared_plot_area_ha):
        raise Eudr20252650Error("NON_FINITE_DECLARED_PLOT_AREA_HA")

    violations: List[str] = []

    if decl.declared_plot_area_ha is not None and decl.declared_plot_area_ha <= Decimal("0"):
        violations.append("ANNEX3_INVALID_DECLARED_PLOT_AREA_HA")

    if (
        not _is_strict_bool(decl.crosses_eu_border)
        or not _is_strict_bool(decl.annex3_due_diligence_confirmed)
        or not _is_strict_bool(decl.material_plot_change)
    ):
        violations.append("ANNEX3_INVALID_BOOLEAN_FLAG")

    hs4 = _extract_hs4_strict(decl.hs_code) or ""

    # 3 statutory Art. 4a eligibility gates
    if profile.is_primary_producer is not True:
        violations.append("ART4A_NOT_PRIMARY_PRODUCER")
    if not size_info["is_micro_or_small"]:
        violations.append("ART4A_NOT_MICRO_OR_SMALL")
    if risk_info["risk_tier"] != "low":
        violations.append("ART4A_COUNTRY_NOT_LOW_RISK")

    # Annex III mandatory 4-field completeness
    if (
        not isinstance(profile.operator_name, str)
        or len(profile.operator_name.strip()) < 2
        or _XML_INVALID_CTRL_RE.search(profile.operator_name)
        or _has_lone_surrogate(profile.operator_name)
        or not isinstance(decl.operator_address, str)
        or len(decl.operator_address.strip()) < 6
        or _XML_INVALID_CTRL_RE.search(decl.operator_address)
        or _has_lone_surrogate(decl.operator_address)
    ):
        violations.append("ANNEX3_MISSING_OPERATOR_IDENTITY")
    if decl.crosses_eu_border is True:
        if (
            not isinstance(decl.operator_eori, str)
            or len(decl.operator_eori.strip()) < 8
            or not _EORI_RE.fullmatch(decl.operator_eori.strip())
        ):
            violations.append("ANNEX3_EORI_REQUIRED_FOR_BORDER_CROSSING")
    elif decl.operator_eori is not None:
        if not isinstance(decl.operator_eori, str) or not _EORI_RE.fullmatch(decl.operator_eori.strip()):
            violations.append("ANNEX3_INVALID_OPERATOR_EORI")

    if not hs4 or hs4 not in EUDR_ANNEX1_WOOD_HS4:
        violations.append("ANNEX3_HS_CODE_NOT_IN_EUDR_WOOD_SCOPE")
    if (
        not isinstance(decl.product_description, str)
        or len(decl.product_description.strip()) < 3
        or not isinstance(decl.trade_name, str)
        or len(decl.trade_name.strip()) < 2
    ):
        violations.append("ANNEX3_MISSING_PRODUCT_OR_TRADE_NAME")

    if decl.annual_quantity <= Decimal("0"):
        violations.append("ANNEX3_NON_POSITIVE_ANNUAL_QUANTITY")
    if decl.quantity_unit not in {"kg", "m3", "units"}:
        violations.append("ANNEX3_INVALID_QUANTITY_UNIT")
    if decl.quantity_deviation_pct < Decimal("0") or decl.quantity_deviation_pct > Decimal("100"):
        violations.append("ANNEX3_INVALID_DEVIATION_PCT")
    if decl.annex3_due_diligence_confirmed is not True:
        violations.append("ANNEX3_CONFIRMATION_MISSING")

    geo_report: Optional[Dict[str, Any]] = None
    location_mode = "NONE"
    if decl.geolocation_geojson is not None:
        area_ha = decl.declared_plot_area_ha if decl.declared_plot_area_ha is not None else Decimal("1.0000")
        geo_report = validate_rfc7946_traces_geometry(decl.geolocation_geojson, area_ha)
        location_mode = "GEOJSON"
        if not geo_report["valid"]:
            violations.extend(geo_report["violations"])
    elif (
        isinstance(decl.postal_address_of_plots, str)
        and len(decl.postal_address_of_plots.strip()) >= 8
        and not _XML_INVALID_CTRL_RE.search(decl.postal_address_of_plots)
        and not _has_lone_surrogate(decl.postal_address_of_plots)
    ):
        location_mode = "POSTAL_ADDRESS_FALLBACK"
    else:
        violations.append("ANNEX3_MISSING_GEOLOCATION_OR_POSTAL_ADDRESS")

    # Art. 38(3) deadline determination (including 2024-12-31 establishment cutoff)
    is_eutr_legacy = EUDR_ANNEX1_WOOD_HS4[hs4][1] if hs4 in EUDR_ANNEX1_WOOD_HS4 else True
    if size_info["qualifies_art38_3_non_eutr_deferral"] and not is_eutr_legacy:
        applicable_deadline = EUDR_MICRO_SMALL_NON_EUTR_DATE
        deadline_rule = "ART38_3_MICRO_SMALL_EST_BY_2024_NON_EUTR_2027_06_30"
    elif size_info["is_micro_or_small"] and not size_info["established_by_2024_12_31"] and not is_eutr_legacy:
        applicable_deadline = EUDR_MAIN_APPLICATION_DATE
        deadline_rule = "ART38_3_POST_2024_ESTABLISHMENT_NO_DEFERRAL_2026_12_30"
    else:
        applicable_deadline = EUDR_MAIN_APPLICATION_DATE
        deadline_rule = (
            "REG2025_2650_EUTR_TIMBER_NO_SME_DELAY_2026_12_30"
            if is_eutr_legacy
            else "REG2025_2650_MAIN_APPLICATION_2026_12_30"
        )

    # Art. 4a(3) material-change update trigger (fail-closed on non-positive previous quantity)
    update_required = False
    update_reasons: List[str] = []
    if decl.material_plot_change is True:
        update_required = True
        update_reasons.append("ART4A_3_MATERIAL_PLOT_CHANGE")
    if decl.previous_declared_quantity is not None:
        if decl.previous_declared_quantity <= Decimal("0"):
            violations.append("ANNEX3_INVALID_PREVIOUS_QUANTITY")
        elif decl.annual_quantity > Decimal("0"):
            rel_change_pct = (
                abs(decl.annual_quantity - decl.previous_declared_quantity)
                / decl.previous_declared_quantity
                * Decimal("100")
            )
            if rel_change_pct > decl.quantity_deviation_pct:
                update_required = True
                update_reasons.append("ART4A_3_ANNUAL_QUANTITY_EXCEEDS_DECLARED_DEVIATION")

    uniq_violations = sorted(set(violations))
    eligible = len(uniq_violations) == 0

    payload: Dict[str, Any] = {
        "schema": SCHEMA_VERSION_SD,
        "package_version": PACKAGE_VERSION,
        "as_of": as_of.isoformat(),
        "eligible_for_art4a_simplified_declaration": eligible,
        "decision": "PASS_SIMPLIFIED_DECLARATION_ISSUED" if eligible else "LOCKOUT_ART4A_INELIGIBLE",
        "operator_name": profile.operator_name,
        "operator_address": decl.operator_address,
        "operator_eori": decl.operator_eori,
        "crosses_eu_border": decl.crosses_eu_border,
        "hs_code": decl.hs_code,
        "hs4": hs4,
        "is_eutr_legacy_timber": is_eutr_legacy,
        "product_description": decl.product_description,
        "trade_name": decl.trade_name,
        "country_of_production": risk_info["country_code"],
        "country_risk_benchmark": risk_info,
        "undertaking_size": size_info,
        "annual_quantity": str(_q4(decl.annual_quantity)),
        "quantity_unit": decl.quantity_unit,
        "quantity_deviation_pct": str(_q4(decl.quantity_deviation_pct)),
        "location_mode": location_mode,
        "postal_address_of_plots": decl.postal_address_of_plots,
        "geojson_validation": geo_report,
        "applicable_deadline": applicable_deadline.isoformat(),
        "deadline_rule": deadline_rule,
        "art4a_3_update_required": update_required,
        "art4a_3_update_reasons": update_reasons,
        "violations": uniq_violations,
    }
    digest = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
    payload["canonical_sha256"] = digest
    payload["declaration_identifier"] = (
        f"TL-EUDR-SD-V1-{digest[:12].upper()}" if eligible else None
    )
    return payload


def export_simplified_declaration_xml(result: Dict[str, Any]) -> str:
    """Export an eligible Annex III Simplified Declaration as deterministic XML."""
    if result.get("schema") != SCHEMA_VERSION_SD:
        raise Eudr20252650Error("INVALID_SIMPLIFIED_DECLARATION_SCHEMA")
    if result.get("eligible_for_art4a_simplified_declaration") is not True:
        raise Eudr20252650Error("CANNOT_EXPORT_INELIGIBLE_SIMPLIFIED_DECLARATION")

    root = ET.Element(
        "SimplifiedDeclaration",
        {
            "schemaVersion": SCHEMA_VERSION_SD,
            "asOf": _assert_xml_safe_sd(str(result["as_of"])),
            "declarationIdentifier": _assert_xml_safe_sd(str(result["declaration_identifier"])),
            "sha256": _assert_xml_safe_sd(str(result["canonical_sha256"])),
        },
    )
    op = ET.SubElement(root, "PrimaryOperator")
    ET.SubElement(op, "Name").text = _assert_xml_safe_sd(str(result["operator_name"]))
    ET.SubElement(op, "Address").text = _assert_xml_safe_sd(str(result["operator_address"]))
    if result.get("operator_eori"):
        ET.SubElement(op, "EORI").text = _assert_xml_safe_sd(str(result["operator_eori"]))

    prod = ET.SubElement(root, "Product")
    ET.SubElement(prod, "HSCode").text = _assert_xml_safe_sd(str(result["hs_code"]))
    ET.SubElement(prod, "TradeName").text = _assert_xml_safe_sd(str(result["trade_name"]))
    ET.SubElement(prod, "Description").text = _assert_xml_safe_sd(str(result["product_description"]))
    ET.SubElement(prod, "AnnualQuantity", {"unit": _assert_xml_safe_sd(str(result["quantity_unit"]))}).text = (
        _assert_xml_safe_sd(str(result["annual_quantity"]))
    )
    ET.SubElement(prod, "DeviationPercent").text = _assert_xml_safe_sd(str(result["quantity_deviation_pct"]))

    loc = ET.SubElement(root, "ProductionLocation")
    ET.SubElement(loc, "CountryOfProduction").text = _assert_xml_safe_sd(str(result["country_of_production"]))
    ET.SubElement(loc, "RiskTier").text = _assert_xml_safe_sd(str(result["country_risk_benchmark"]["risk_tier"]))
    ET.SubElement(loc, "LocationMode").text = _assert_xml_safe_sd(str(result["location_mode"]))
    if result.get("postal_address_of_plots"):
        ET.SubElement(loc, "PostalAddress").text = _assert_xml_safe_sd(str(result["postal_address_of_plots"]))

    ET.SubElement(root, "AnnexIIIConfirmation").text = (
        "Primary operator confirms exercise of due diligence and placement only of "
        "negligible-risk compliant timber products under Regulation (EU) 2025/2650 Art. 4a."
    )

    xml_str = ET.tostring(root, encoding="unicode", xml_declaration=True)
    if chr(36) in xml_str:
        raise Eudr20252650Error("FORBIDDEN_ASCII36_IN_XML")
    return xml_str


def verify_simplified_declaration_xml(xml_text: str) -> Dict[str, Any]:
    """XXE/DTD/PI/control-char/hex/smuggled-child-hardened verifier for Annex III XML."""
    reasons: List[str] = []
    if not isinstance(xml_text, str):
        return {"valid": False, "reasons": ["XML_INVALID_TYPE"]}
    if _has_lone_surrogate(xml_text):
        return {"valid": False, "reasons": ["INVALID_UTF16_SURROGATE"]}
    if len(xml_text.encode("utf-8")) > MAX_XML_BYTES:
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

    if root.tag != "SimplifiedDeclaration":
        reasons.append("UNEXPECTED_ROOT_TAG")
    if root.attrib.get("schemaVersion") != SCHEMA_VERSION_SD:
        reasons.append("UNEXPECTED_SCHEMA_VERSION")
    as_of_raw = root.attrib.get("asOf", "")
    try:
        date.fromisoformat(as_of_raw)
    except ValueError:
        reasons.append("INVALID_OR_MISSING_AS_OF_DATE")
    decl_id = root.attrib.get("declarationIdentifier", "")
    sha = root.attrib.get("sha256", "")
    if not _SD_ID_RE.fullmatch(decl_id) or not _HEX64_RE.fullmatch(sha):
        reasons.append("INVALID_DECLARATION_ID_OR_SHA256")
    elif not sha.startswith(decl_id.replace("TL-EUDR-SD-V1-", "").lower()):
        reasons.append("DECLARATION_ID_SHA256_MISMATCH")

    child_counts: Dict[str, int] = {}
    for child in list(root):
        if child.tag not in _ALLOWED_SD_CHILDREN:
            reasons.append(f"XML_SMUGGLED_CHILD:SimplifiedDeclaration:{child.tag}")
        else:
            child_counts[child.tag] = child_counts.get(child.tag, 0) + 1

    for req_tag in sorted(_ALLOWED_SD_CHILDREN):
        cnt = child_counts.get(req_tag, 0)
        if cnt == 0:
            if req_tag == "AnnexIIIConfirmation":
                reasons.append("MISSING_ANNEX3_CONFIRMATION_NODE")
            else:
                reasons.append(f"MISSING_REQUIRED_NODE:{req_tag}")
        elif cnt > 1:
            reasons.append(f"DUPLICATE_REQUIRED_NODE:{req_tag}")

    for parent_tag, sub_tag in _REQUIRED_SD_SUBFIELDS:
        pnode = root.find(parent_tag)
        if pnode is not None:
            snode = pnode.find(sub_tag)
            if snode is None or not (snode.text and snode.text.strip()):
                reasons.append(f"MISSING_OR_EMPTY_SUBFIELD:{parent_tag}/{sub_tag}")

    confirm_node = root.find("AnnexIIIConfirmation")
    if confirm_node is not None and not (confirm_node.text and confirm_node.text.strip()):
        reasons.append("XML_EMPTY_ANNEX3_CONFIRMATION")

    return {
        "valid": len(reasons) == 0,
        "declaration_identifier": decl_id,
        "sha256": sha,
        "reasons": sorted(set(reasons)),
    }


@dataclass(frozen=True)
class DownstreamChainAuditInput:
    entity_name: str
    role: str  # first_downstream_operator | first_downstream_trader | subsequent_downstream_operator | subsequent_downstream_trader
    size_tier: str  # micro | small | medium | large
    traces_nt_registered: bool
    hs_code: str
    harvest_date: date
    market_placement_date: date
    receipt_date: date
    physical_segregation_verified: bool
    mixed_unknown_origin_m3: Decimal
    eu_annual_turnover_usd: Decimal
    upstream_ref_id: Optional[str] = None
    upstream_ref_type: Optional[str] = None  # DDS_REF | SIMPLIFIED_DECL_ID
    substantiated_concern_raised: bool = False
    competent_authority_notified: bool = False
    downstream_buyers_notified: bool = False


def audit_downstream_and_transitional_compliance(
    inp: DownstreamChainAuditInput,
    as_of: date = date(2026, 12, 4),
) -> Dict[str, Any]:
    """Audit Regulation (EU) 2025/2650 Art. 4(5)/5 downstream chain, Art. 1(2)/37, and Art. 25."""
    _assert_no_chr36(inp.entity_name, inp.upstream_ref_id)
    valid_roles = {
        "first_downstream_operator",
        "first_downstream_trader",
        "subsequent_downstream_operator",
        "subsequent_downstream_trader",
    }
    if inp.role not in valid_roles:
        raise Eudr20252650Error("INVALID_DOWNSTREAM_ROLE")
    if inp.size_tier not in {"micro", "small", "medium", "large"}:
        raise Eudr20252650Error("INVALID_SIZE_TIER")
    if (
        not _is_strict_bool(inp.traces_nt_registered)
        or not _is_strict_bool(inp.physical_segregation_verified)
        or not _is_strict_bool(inp.substantiated_concern_raised)
        or not _is_strict_bool(inp.competent_authority_notified)
        or not _is_strict_bool(inp.downstream_buyers_notified)
    ):
        raise Eudr20252650Error("INVALID_DOWNSTREAM_BOOLEAN_FLAG")
    if (
        not _is_finite_decimal(inp.eu_annual_turnover_usd)
        or not _is_finite_decimal(inp.mixed_unknown_origin_m3)
        or inp.eu_annual_turnover_usd < Decimal("0")
        or inp.mixed_unknown_origin_m3 < Decimal("0")
    ):
        raise Eudr20252650Error("INVALID_NEGATIVE_OR_NON_FINITE_NUMERIC_INPUT")

    hs4 = _extract_hs4_strict(inp.hs_code) or ""
    violations: List[str] = []
    notes: List[str] = []
    is_eutr_legacy = EUDR_ANNEX1_WOOD_HS4[hs4][1] if hs4 in EUDR_ANNEX1_WOOD_HS4 else False

    if (
        not isinstance(inp.entity_name, str)
        or len(inp.entity_name.strip()) < 2
        or _XML_INVALID_CTRL_RE.search(inp.entity_name)
        or _has_lone_surrogate(inp.entity_name)
    ):
        violations.append("DOWNSTREAM_MISSING_ENTITY_NAME")

    if not hs4:
        violations.append("INVALID_HS_CODE_FORMAT")
    if inp.harvest_date > inp.market_placement_date:
        violations.append("EUDR_CHRONOLOGY_INVERSION")
        violations.append("HARVEST_AFTER_MARKET_PLACEMENT_DATE")
    if inp.harvest_date > inp.receipt_date:
        violations.append("EUDR_CHRONOLOGY_INVERSION")
        violations.append("HARVEST_AFTER_RECEIPT_DATE")

    # Art. 1(2) & Art. 37 pre-2023-06-29 harvest matrix
    if hs4 not in EUDR_ANNEX1_WOOD_HS4:
        transitional_regime = "OUT_OF_EUDR_ANNEX1_WOOD_SCOPE"
    elif inp.harvest_date < EUDR_ENTRY_INTO_FORCE and not is_eutr_legacy:
        transitional_regime = "ART1_2_PERMANENTLY_OUT_OF_SCOPE_PRE_2023_NON_EUTR"
    elif inp.harvest_date < EUDR_ENTRY_INTO_FORCE and is_eutr_legacy:
        if inp.market_placement_date < EUDR_EUTR_TRANSITIONAL_END:
            transitional_regime = "ART37_EUTR_TRANSITIONAL_UNTIL_2029_12_31"
        else:
            transitional_regime = "ART37_FULL_EUDR_FROM_2029_12_31"
    elif inp.market_placement_date < EUDR_MAIN_APPLICATION_DATE:
        transitional_regime = "PRE_APPLICATION_STOCK_ALREADY_ON_EU_MARKET"
    else:
        transitional_regime = "FULL_EUDR_IN_SCOPE"

    # Physical segregation (mixing with unknown-origin wood is prohibited under EUDR)
    if inp.physical_segregation_verified is not True or inp.mixed_unknown_origin_m3 > Decimal("0"):
        violations.append("EUDR_PHYSICAL_SEGREGATION_VIOLATED")

    # First downstream operator/trader must collect & retain upstream DDS ref or Simplified Decl ID
    is_first_downstream = inp.role in {"first_downstream_operator", "first_downstream_trader"}
    if is_first_downstream:
        if not isinstance(inp.upstream_ref_id, str) or len(inp.upstream_ref_id.strip()) < 6:
            violations.append("ART5_FIRST_DOWNSTREAM_MISSING_UPSTREAM_REF")
        if inp.upstream_ref_type not in {"DDS_REF", "SIMPLIFIED_DECL_ID"}:
            violations.append("ART5_INVALID_UPSTREAM_REF_TYPE")
    else:
        notes.append("Subsequent downstream actor: no own DDS filing under Reg. (EU) 2025/2650.")

    # Non-SME downstream operators and traders must register in EUDR Information System (TRACES NT)
    is_non_sme = inp.size_tier in {"medium", "large"}
    if is_non_sme and inp.traces_nt_registered is not True:
        violations.append("ART5_NON_SME_TRACES_NT_REGISTRATION_REQUIRED")

    # Art. 4(5) & Art. 5 substantiated concerns escalation
    if inp.substantiated_concern_raised is True:
        violations.append("ART4_5_SUBSTANTIATED_CONCERN_HOLD")
        if inp.competent_authority_notified is not True:
            violations.append("ART4_5_COMPETENT_AUTHORITY_NOTIFICATION_MISSING")
        if inp.downstream_buyers_notified is not True:
            violations.append("ART4_5_DOWNSTREAM_BUYER_NOTIFICATION_MISSING")

    retention_until = _add_years_safe(inp.receipt_date, 5)
    min_stat_max_fine_usd = _q4(inp.eu_annual_turnover_usd * EUDR_ART25_MIN_MAX_FINE_RATIO)

    uniq_violations = sorted(set(violations))
    passed = len(uniq_violations) == 0

    out: Dict[str, Any] = {
        "schema": SCHEMA_VERSION_CHAIN,
        "package_version": PACKAGE_VERSION,
        "as_of": as_of.isoformat(),
        "entity_name": inp.entity_name,
        "role": inp.role,
        "size_tier": inp.size_tier,
        "own_dds_filing_required": False,
        "transitional_regime": transitional_regime,
        "upstream_ref_id": inp.upstream_ref_id,
        "upstream_ref_type": inp.upstream_ref_type,
        "five_year_retention_until": retention_until.isoformat(),
        "art25_min_statutory_max_fine_usd": f"{min_stat_max_fine_usd} USD",
        "decision": "PASS_DOWNSTREAM_COMPLIANT" if passed else "LOCKOUT_DOWNSTREAM_NON_COMPLIANT",
        "passed": passed,
        "violations": uniq_violations,
        "notes": notes,
    }
    digest = hashlib.sha256(_canonical_json_bytes(out)).hexdigest()
    out["canonical_sha256"] = digest
    out["audit_receipt"] = f"TL-EUDR-CHAIN-V1-{digest[:12].upper()}"
    return out


def run_self_test() -> Dict[str, Any]:
    profile = UndertakingProfile(
        operator_name="Tahta Lab Kastamonu Forest Craft",
        country_of_establishment="TR",
        established_on=date(2022, 5, 10),
        is_primary_producer=True,
        balance_sheet_usd=Decimal("320000.0000"),
        net_turnover_usd=Decimal("680000.0000"),
        avg_employees=8,
    )
    decl = SimplifiedDeclarationInput(
        operator_address="Organize Sanayi Bolgesi 14, Kastamonu, TR",
        crosses_eu_border=True,
        operator_eori="DE123456789012345",
        hs_code="4419.11",
        product_description="Solid beech wood kitchen cutting boards",
        trade_name="Tahta Lab Beech Board",
        country_of_production="TR",
        annual_quantity=Decimal("4500.0000"),
        quantity_unit="kg",
        quantity_deviation_pct=Decimal("15.0000"),
        annex3_due_diligence_confirmed=True,
        postal_address_of_plots="Daday Orman Parseli 42, 37800 Kastamonu, TR",
    )
    sd_res = evaluate_art4a_simplified_declaration(profile, decl)
    if sd_res["eligible_for_art4a_simplified_declaration"] is not True:
        raise Eudr20252650Error("SELF_TEST_SD_FAILED")
    if sd_res["country_risk_benchmark"]["risk_tier"] != "low":
        raise Eudr20252650Error("SELF_TEST_RISK_FAILED")
    if sd_res["applicable_deadline"] != "2027-06-30":
        raise Eudr20252650Error("SELF_TEST_DEADLINE_FAILED")
    xml_out = export_simplified_declaration_xml(sd_res)
    xml_v = verify_simplified_declaration_xml(xml_out)
    if xml_v["valid"] is not True:
        raise Eudr20252650Error("SELF_TEST_XML_FAILED")

    chain_res = audit_downstream_and_transitional_compliance(
        DownstreamChainAuditInput(
            entity_name="Munich Craft Imports GmbH",
            role="first_downstream_operator",
            size_tier="small",
            traces_nt_registered=False,
            hs_code="4419.11",
            harvest_date=date(2026, 3, 15),
            market_placement_date=date(2027, 7, 10),
            receipt_date=date(2027, 7, 10),
            physical_segregation_verified=True,
            mixed_unknown_origin_m3=Decimal("0.0000"),
            eu_annual_turnover_usd=Decimal("2500000.0000"),
            upstream_ref_id=sd_res["declaration_identifier"],
            upstream_ref_type="SIMPLIFIED_DECL_ID",
        )
    )
    if chain_res["passed"] is not True:
        raise Eudr20252650Error("SELF_TEST_CHAIN_FAILED")
    if chain_res["five_year_retention_until"] != "2032-07-10":
        raise Eudr20252650Error("SELF_TEST_RETENTION_FAILED")
    if chain_res["art25_min_statutory_max_fine_usd"] != "100000.0000 USD":
        raise Eudr20252650Error("SELF_TEST_FINE_FAILED")

    return {
        "self_test_passed": True,
        "package_version": PACKAGE_VERSION,
        "schema_sd": SCHEMA_VERSION_SD,
        "schema_chain": SCHEMA_VERSION_CHAIN,
        "tr_risk_tier_2025_1093": sd_res["country_risk_benchmark"]["risk_tier"],
        "declaration_identifier": sd_res["declaration_identifier"],
        "chain_audit_receipt": chain_res["audit_receipt"],
        "art25_min_statutory_max_fine_usd": chain_res["art25_min_statutory_max_fine_usd"],
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Tahta Lab EUDR Reg. (EU) 2025/2650 & 2025/1093 Engine CLI"
    )
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--country-risk", type=str, default=None)
    args = parser.parse_args(argv)

    if args.country_risk:
        out = classify_country_risk_2025_1093(args.country_risk)
    else:
        out = run_self_test()
    rendered = json.dumps(out, indent=2, ensure_ascii=True, allow_nan=False)
    if chr(36) in rendered:
        raise Eudr20252650Error("FORBIDDEN_ASCII36_IN_OUTPUT")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

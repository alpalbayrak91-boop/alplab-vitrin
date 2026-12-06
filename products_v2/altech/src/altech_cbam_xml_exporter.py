"""AlTech EU CBAM 2026 Definitive Period XML/JSON Declaration Exporter & Validator (v1.3.1 — ALTECH-SEC-01..08 hardened).

Standalone, zero-external-dependency (Python stdlib only) generator, XSW/XXE-hardened
validator, and SARIF 2.1.0 CLI for EU CBAM Definitive Period (2026+) declarations aligned with:
- Regulation (EU) 2023/956 (CBAM Regulation)
- Commission Implementing Regulation (EU) 2023/1773 (Reporting obligations & data schema)
- Omnibus Simplification Regulation (EU) 2025/2083 (50-tonne annual mass de minimis)
- Directive 2003/87/EC Art. 10a(1a) (EU ETS free allocation phase-out schedule)

Design guarantees:
- Exact line-quantized Decimal accounting (eliminates multi-consignment rounding-drift
  mismatches between declared lines and XML/JSON totals)
- Fail-closed validation (negative emissions, invalid CN codes, impossible calendar dates,
  invalid EORI, mass-quantity circumvention > 0.1%, electricity nonzero mass, bools, NaN/Inf)
- Full 6-sector Annex I CN classification (iron_and_steel, aluminium, cement, fertilisers,
  hydrogen, electricity)
- Direct and indirect embedded emissions accounting
- Origin carbon price deduction with explicit USD <-> EUR FX conversion
- XSW/XXE-hardened XML verification (DOCTYPE/ENTITY ban, strict namespace and default-namespace
  reset rejection, duplicate and missing-required-element rejection, duplicate consignment ID
  rejection, full totals reconciliation, canonical SHA-256 reconstruction check)
- Strict JSON verifier rejecting duplicate keys and non-finite constants (NaN/Infinity)
- Anchor-jailed, atomic O_NOFOLLOW symlink-blocking CLI with SARIF 2.1.0 reporting
  (self-test | export | verify-xml | verify-json | quarterly-rollup | settle-2026 | allocate-2026 | verif-roi)
- Strict ISO currency labels (EUR/USD only, zero chr(36) policy)
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
from datetime import date
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, Mapping, Sequence
import xml.etree.ElementTree as ET
from xml.parsers import expat

try:
    import defusedxml.ElementTree as _DEFUSED_ET  # type: ignore[import-not-found]
    from defusedxml.common import (  # type: ignore[import-not-found]
        DTDForbidden as _DefusedDTDForbidden,
        EntitiesForbidden as _DefusedEntitiesForbidden,
        ExternalReferenceForbidden as _DefusedExternalReferenceForbidden,
    )
    HAS_DEFUSEDXML = True
except ImportError:
    _DEFUSED_ET = None
    _DefusedDTDForbidden = ValueError  # type: ignore[assignment]
    _DefusedEntitiesForbidden = ValueError  # type: ignore[assignment]
    _DefusedExternalReferenceForbidden = ValueError  # type: ignore[assignment]
    HAS_DEFUSEDXML = False

TOOL_VERSION = "1.3.1"
SCHEMA_VERSION = "ALTECH-CBAM26-XML-V1"
XML_NAMESPACE = "urn:altech:eu:cbam:definitive:2026:v1"
MASS_THRESHOLD_TONNES = Decimal("50")
MASS_THRESHOLD_KG = Decimal("50000")
NEAR_THRESHOLD_REVIEW_RATIO = Decimal("0.90")
MASS_QUANTITY_TOLERANCE_RATIO = Decimal("0.001")
QUANT_4 = Decimal("0.0001")
QUANT_2 = Decimal("0.01")
ISO_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
EORI_RE = re.compile(r"[A-Z]{2}[A-Z0-9]{1,15}")
ORIGIN_COUNTRY_ISO2_RE = re.compile(r"[A-Z]{2}")
DOCTYPE_OR_ENTITY_RE = re.compile(
    r"<!\s*(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)\b", re.IGNORECASE
)
NS_XSI = "http://www.w3.org/2001/XMLSchema-instance"
ALLOWED_XML_ENCODINGS: frozenset[str] = frozenset({"UTF-8", "UTF8", "US-ASCII", "ASCII"})
MAX_XML_DEPTH = 32
MAX_XML_ELEMENTS = 50_000
MAX_ATTRS_PER_ELEM = 32
MAX_TEXT_NODE_CHARS = 65_536
MAX_BILLION_LAUGHS_AMP = 10.0
BLAP_ACTIVATION_THRESHOLD = 8192
XML_DECL_LEADING_RE = re.compile(r"^\ufeff?\s*<\?xml(?:\s+[^?]*)?\?>", re.IGNORECASE)
XML_COMMENT_RE = re.compile(r"<!--")
XML_CDATA_RE = re.compile(r"<!\[CDATA\[")
ZERO_WIDTH_OR_INVISIBLE_RE = re.compile(r"[​‌‍⁠﻿­]")
CONTAINER_XML_TAGS: frozenset[str] = frozenset(
    {
        "CBAMDefinitiveDeclaration",
        "LegalBasis",
        "Header",
        "AntiCircumventionFlags",
        "Consignments",
        "Consignment",
        "Totals",
        "Receipt",
    }
)
XML_10_ILLEGAL_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")
MAX_IO_BYTES = 16 * 1024 * 1024

# Directive 2003/87/EC Art. 10a(1a): share of EU ETS free allocation retained.
CBAM_FREE_ALLOCATION_FACTOR_BY_YEAR: dict[int, Decimal] = {
    2026: Decimal("0.975"),
    2027: Decimal("0.950"),
    2028: Decimal("0.900"),
    2029: Decimal("0.775"),
    2030: Decimal("0.515"),
    2031: Decimal("0.390"),
    2032: Decimal("0.265"),
    2033: Decimal("0.140"),
}

# Regulation (EU) 2023/956 Annex III exempted countries and territories.
ANNEX_III_EXEMPT_ORIGINS: frozenset[str] = frozenset(
    {
        "IS",
        "LI",
        "NO",
        "CH",
        "BUSINGEN",
        "CEUTA",
        "HELIGOLAND",
        "LIVIGNO",
        "MELILLA",
    }
)

MASS_THRESHOLD_SECTORS: frozenset[str] = frozenset(
    {"cement", "fertilisers", "iron_and_steel", "aluminium"}
)
NON_THRESHOLD_SECTORS: frozenset[str] = frozenset({"electricity", "hydrogen"})
ALL_CBAM_SECTORS: frozenset[str] = MASS_THRESHOLD_SECTORS | NON_THRESHOLD_SECTORS

ROOT_SINGLETON_SECTIONS: frozenset[str] = frozenset(
    {"LegalBasis", "Header", "Consignments", "Totals", "Receipt"}
)
HEADER_SINGLETON_TAGS: frozenset[str] = frozenset(
    {
        "DeclarationId",
        "ImporterEORI",
        "DeclarantName",
        "ReportingYear",
        "ReportingDate",
        "CBAMFreeAllocationFactor",
        "CrossSectoralCorrectionFactor",
        "CBAMCertificatePriceEUR",
        "EurToUsdRate",
        "CumulativeMassThresholdKg",
        "MassDeMinimisThresholdKg",
        "MassDeMinimisExempt",
        "NonThresholdTaxableGoodsPresent",
        "CurrencyPolicy",
        "AntiCircumventionFlags",
    }
)
CONSIGNMENT_SINGLETON_TAGS: frozenset[str] = frozenset(
    {
        "CNCode",
        "Sector",
        "Description",
        "OriginCountry",
        "Unit",
        "QuantityUnits",
        "NetMassKg",
        "DirectEmbeddedTCO2ePerUnit",
        "IndirectEmbeddedTCO2ePerUnit",
        "TotalEmbeddedTCO2ePerUnit",
        "GrossDirectTCO2e",
        "GrossIndirectTCO2e",
        "GrossTotalTCO2e",
        "EUETSBenchmarkTCO2ePerUnit",
        "FreeAllocationDeductionTCO2e",
        "NetChargeableBeforeArt9TCO2e",
        "OriginCarbonPriceNetUSDPerTCO2e",
        "OriginCarbonPriceNetEURPerTCO2e",
        "Art9OriginCreditTCO2e",
        "Art9OriginCreditUSD",
        "CertificatesToSurrender",
        "LiabilityEUR",
        "LiabilityUSD",
        "ExemptionStatus",
    }
)
TOTALS_SINGLETON_TAGS: frozenset[str] = frozenset(
    {
        "ConsignmentCount",
        "GrossDirectTCO2e",
        "GrossIndirectTCO2e",
        "GrossTotalTCO2e",
        "FreeAllocationDeductionTCO2e",
        "NetChargeableBeforeArt9TCO2e",
        "Art9OriginCreditTCO2e",
        "Art9OriginCreditUSD",
        "CertificatesToSurrender",
        "TotalLiabilityEUR",
        "TotalLiabilityUSD",
    }
)


@dataclass(frozen=True)
class AnnexIGoodSpec:
    cn_code: str
    sector: str
    description: str
    unit: str
    default_benchmark_tco2e_per_unit: Decimal
    mass_threshold_eligible: bool
    free_allocation_eligible: bool


# Representative Annex I CN catalog covering all 6 EU CBAM sectors.
ANNEX_I_CN_CATALOG: dict[str, AnnexIGoodSpec] = {
    # Cement
    "25232900": AnnexIGoodSpec(
        cn_code="25232900",
        sector="cement",
        description="Portland cement (other than white)",
        unit="tonne",
        default_benchmark_tco2e_per_unit=Decimal("0.6930"),
        mass_threshold_eligible=True,
        free_allocation_eligible=True,
    ),
    "25231000": AnnexIGoodSpec(
        cn_code="25231000",
        sector="cement",
        description="Cement clinkers",
        unit="tonne",
        default_benchmark_tco2e_per_unit=Decimal("0.7660"),
        mass_threshold_eligible=True,
        free_allocation_eligible=True,
    ),
    # Iron and steel
    "72081000": AnnexIGoodSpec(
        cn_code="72081000",
        sector="iron_and_steel",
        description="Flat-rolled iron or non-alloy steel, hot-rolled, in coils",
        unit="tonne",
        default_benchmark_tco2e_per_unit=Decimal("1.3700"),
        mass_threshold_eligible=True,
        free_allocation_eligible=True,
    ),
    "72139110": AnnexIGoodSpec(
        cn_code="72139110",
        sector="iron_and_steel",
        description="Bars and rods, hot-rolled, circular cross-section < 14 mm",
        unit="tonne",
        default_benchmark_tco2e_per_unit=Decimal("1.3640"),
        mass_threshold_eligible=True,
        free_allocation_eligible=True,
    ),
    "72142000": AnnexIGoodSpec(
        cn_code="72142000",
        sector="iron_and_steel",
        description="Rebar: bars and rods of iron or non-alloy steel with ribs",
        unit="tonne",
        default_benchmark_tco2e_per_unit=Decimal("1.3640"),
        mass_threshold_eligible=True,
        free_allocation_eligible=True,
    ),
    "73063012": AnnexIGoodSpec(
        cn_code="73063012",
        sector="iron_and_steel",
        description="Welded tubes and pipes of circular cross-section of iron or steel",
        unit="tonne",
        default_benchmark_tco2e_per_unit=Decimal("1.3700"),
        mass_threshold_eligible=True,
        free_allocation_eligible=True,
    ),
    # Aluminium
    "76011000": AnnexIGoodSpec(
        cn_code="76011000",
        sector="aluminium",
        description="Unwrought aluminium, not alloyed",
        unit="tonne",
        default_benchmark_tco2e_per_unit=Decimal("1.4640"),
        mass_threshold_eligible=True,
        free_allocation_eligible=True,
    ),
    "76012080": AnnexIGoodSpec(
        cn_code="76012080",
        sector="aluminium",
        description="Unwrought aluminium alloys",
        unit="tonne",
        default_benchmark_tco2e_per_unit=Decimal("1.4640"),
        mass_threshold_eligible=True,
        free_allocation_eligible=True,
    ),
    "76042100": AnnexIGoodSpec(
        cn_code="76042100",
        sector="aluminium",
        description="Hollow profiles of aluminium alloys",
        unit="tonne",
        default_benchmark_tco2e_per_unit=Decimal("1.4640"),
        mass_threshold_eligible=True,
        free_allocation_eligible=True,
    ),
    # Fertilisers
    "31021010": AnnexIGoodSpec(
        cn_code="31021010",
        sector="fertilisers",
        description="Urea, containing > 45% nitrogen by weight",
        unit="tonne",
        default_benchmark_tco2e_per_unit=Decimal("1.5700"),
        mass_threshold_eligible=True,
        free_allocation_eligible=True,
    ),
    "31023090": AnnexIGoodSpec(
        cn_code="31023090",
        sector="fertilisers",
        description="Ammonium nitrate (other than aqueous solution)",
        unit="tonne",
        default_benchmark_tco2e_per_unit=Decimal("1.5700"),
        mass_threshold_eligible=True,
        free_allocation_eligible=True,
    ),
    # Hydrogen (excluded from 50-tonne de minimis exemption)
    "28041000": AnnexIGoodSpec(
        cn_code="28041000",
        sector="hydrogen",
        description="Hydrogen",
        unit="tonne",
        default_benchmark_tco2e_per_unit=Decimal("6.8400"),
        mass_threshold_eligible=False,
        free_allocation_eligible=True,
    ),
    # Electricity (excluded from 50-tonne de minimis exemption; 0% free allocation)
    "27160000": AnnexIGoodSpec(
        cn_code="27160000",
        sector="electricity",
        description="Electrical energy",
        unit="MWh",
        default_benchmark_tco2e_per_unit=Decimal("0.0000"),
        mass_threshold_eligible=False,
        free_allocation_eligible=False,
    ),
}


class CbamExportValidationError(ValueError):
    """Fail-closed validation error for CBAM declaration generation or XML parsing."""


class DefusedXmlSecurityError(CbamExportValidationError):
    """Parser-level XXE, DTD, external entity, XInclude, encoding, or XML DoS violation."""

    def __init__(self, reason_code: str, detail: str = "") -> None:
        msg = f"{reason_code}:{detail}" if detail else reason_code
        super().__init__(msg)
        self.reason_code = reason_code
        self.detail = detail


def _is_xinclude_uri(uri: str | None) -> bool:
    if not uri:
        return False
    norm = uri.strip().lower().rstrip("/")
    return "xinclude" in norm


def _parse_xml_defused_core(
    xml_input: str | bytes, *, max_bytes: int = MAX_IO_BYTES
) -> tuple[ET.Element, bytes, str]:
    """Parse XML strictly with C-level pyexpat entity/DTD/XInclude/DoS blocks (+ defusedxml when present)."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1 or max_bytes > MAX_IO_BYTES:
        raise DefusedXmlSecurityError("INVALID_MAX_BYTES", str(max_bytes))
    if xml_input is None:
        raise DefusedXmlSecurityError("EMPTY_XML_INPUT")
    if isinstance(xml_input, (bytes, bytearray)):
        raw_bytes = bytes(xml_input)
        if not raw_bytes:
            raise DefusedXmlSecurityError("EMPTY_XML_INPUT")
        if len(raw_bytes) > max_bytes:
            raise DefusedXmlSecurityError("XML_PAYLOAD_TOO_LARGE")
        if raw_bytes.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff", b"\xff\xfe", b"\xfe\xff")):
            raise DefusedXmlSecurityError("FORBIDDEN_XML_ENCODING_OR_BOM")
        if b"\x00" in raw_bytes:
            raise DefusedXmlSecurityError("FORBIDDEN_XML_NUL_BYTE")
        try:
            xml_text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise DefusedXmlSecurityError("INVALID_XML_UTF8", str(exc)) from exc
        if not xml_text.strip():
            raise DefusedXmlSecurityError("EMPTY_XML_INPUT")
    elif isinstance(xml_input, str):
        if "\x00" in xml_input:
            raise DefusedXmlSecurityError("FORBIDDEN_XML_NUL_BYTE")
        if not xml_input.strip():
            raise DefusedXmlSecurityError("EMPTY_XML_INPUT")
        raw_bytes = xml_input.encode("utf-8")
        if len(raw_bytes) > max_bytes:
            raise DefusedXmlSecurityError("XML_PAYLOAD_TOO_LARGE")
        xml_text = xml_input
    else:
        raise DefusedXmlSecurityError("INVALID_XML_INPUT_TYPE")

    if DOCTYPE_OR_ENTITY_RE.search(xml_text):
        raise DefusedXmlSecurityError("FORBIDDEN_XML_DOCTYPE_OR_ENTITY")
    rest_after_decl = XML_DECL_LEADING_RE.sub("", xml_text, count=1)
    if "<?" in rest_after_decl:
        raise DefusedXmlSecurityError("FORBIDDEN_XML_PROCESSING_INSTRUCTION")
    if XML_COMMENT_RE.search(xml_text):
        raise DefusedXmlSecurityError("FORBIDDEN_XML_COMMENT")
    if XML_CDATA_RE.search(xml_text):
        raise DefusedXmlSecurityError("FORBIDDEN_XML_CDATA")

    expat_payload = raw_bytes[3:] if raw_bytes.startswith(b"\xef\xbb\xbf") else raw_bytes
    ns_sep = "\x01"
    parser = expat.ParserCreate(encoding="UTF-8", namespace_separator=ns_sep)
    parser.buffer_text = True
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    if hasattr(parser, "SetBillionLaughsAttackProtectionMaximumAmplification"):
        parser.SetBillionLaughsAttackProtectionMaximumAmplification(MAX_BILLION_LAUGHS_AMP)
    if hasattr(parser, "SetBillionLaughsAttackProtectionActivationThreshold"):
        parser.SetBillionLaughsAttackProtectionActivationThreshold(BLAP_ACTIVATION_THRESHOLD)

    stack: list[ET.Element] = []
    root_holder: list[ET.Element] = []
    elem_count = 0
    sec_abort: list[DefusedXmlSecurityError] = []

    def _abort(code: str, detail: str = "") -> None:
        if not sec_abort:
            sec_abort.append(DefusedXmlSecurityError(code, detail))
        raise sec_abort[0]

    def _on_xml_decl(version: str, encoding: str | None, standalone: int) -> None:
        if version and version != "1.0":
            _abort("FORBIDDEN_XML_UNSUPPORTED_VERSION", version)
        if encoding is not None and encoding.strip().upper() not in ALLOWED_XML_ENCODINGS:
            _abort("FORBIDDEN_XML_ENCODING_OR_BOM", encoding)
        if standalone == 0:
            _abort("FORBIDDEN_XML_DOCTYPE_OR_ENTITY", "standalone=no")

    def _on_start_ns(prefix: str | None, uri: str | None) -> None:
        _ = prefix
        if _is_xinclude_uri(uri):
            _abort("FORBIDDEN_XML_XINCLUDE", str(uri))

    def _qname(raw_name: str) -> str:
        if ns_sep in raw_name:
            uri, local = raw_name.split(ns_sep, 1)
            return f"{{{uri}}}{local}"
        return raw_name

    def _on_start_elem(name: str, attrs: dict[str, str]) -> None:
        nonlocal elem_count
        elem_count += 1
        if elem_count > MAX_XML_ELEMENTS:
            _abort("FORBIDDEN_XML_MAX_ELEMENTS_EXCEEDED", str(elem_count))
        depth = len(stack) + 1
        if depth > MAX_XML_DEPTH:
            _abort("FORBIDDEN_XML_MAX_DEPTH_EXCEEDED", str(depth))
        if len(attrs) > MAX_ATTRS_PER_ELEM:
            _abort("FORBIDDEN_XML_MAX_ATTRS_EXCEEDED", str(len(attrs)))
        qtag = _qname(name)
        if ns_sep in name:
            uri_part, local_part = name.split(ns_sep, 1)
            if _is_xinclude_uri(uri_part):
                _abort("FORBIDDEN_XML_XINCLUDE", qtag)
            if local_part.lower() == "include" and any(
                (ak.split(ns_sep, 1)[1] if ns_sep in ak else ak).lower() == "href"
                for ak in attrs
            ):
                _abort("FORBIDDEN_XML_XINCLUDE", qtag)
        elif name.lower().endswith(":include") or (
            name.lower() == "include" and any(ak.lower() == "href" for ak in attrs)
        ):
            _abort("FORBIDDEN_XML_XINCLUDE", qtag)

        clean_attrs: dict[str, str] = {}
        for ak, av in attrs.items():
            aq = _qname(ak)
            if aq in (f"{{{NS_XSI}}}schemaLocation", f"{{{NS_XSI}}}noNamespaceSchemaLocation"):
                _abort("FORBIDDEN_XML_EXTERNAL_SCHEMA_LOCATION", aq)
            if len(av) > MAX_TEXT_NODE_CHARS:
                _abort("FORBIDDEN_XML_TEXT_TOO_LONG", aq)
            clean_attrs[aq] = av
        elem = ET.Element(qtag, clean_attrs)
        if stack:
            stack[-1].append(elem)
        else:
            root_holder.append(elem)
        stack.append(elem)

    def _on_char_data(data: str) -> None:
        if not stack:
            if data.strip():
                _abort("XML_PARSE_ERROR:UNEXPECTED_OUTSIDE_ROOT_TEXT")
            return
        cur = stack[-1]
        if len(cur) == 0:
            new_txt = (cur.text or "") + data
            if len(new_txt) > MAX_TEXT_NODE_CHARS:
                _abort("FORBIDDEN_XML_TEXT_TOO_LONG")
            cur.text = new_txt
        else:
            last_child = cur[-1]
            new_tail = (last_child.tail or "") + data
            if len(new_tail) > MAX_TEXT_NODE_CHARS:
                _abort("FORBIDDEN_XML_TEXT_TOO_LONG")
            last_child.tail = new_tail

    parser.XmlDeclHandler = _on_xml_decl
    parser.StartNamespaceDeclHandler = _on_start_ns
    parser.StartDoctypeDeclHandler = lambda *a: _abort("FORBIDDEN_XML_DOCTYPE_OR_ENTITY", str(a[:1]))
    parser.EntityDeclHandler = lambda *a: _abort("FORBIDDEN_XML_DOCTYPE_OR_ENTITY", str(a[:1]))
    parser.UnparsedEntityDeclHandler = lambda *a: _abort("FORBIDDEN_XML_DOCTYPE_OR_ENTITY", str(a[:1]))
    parser.ExternalEntityRefHandler = lambda *a: (_abort("FORBIDDEN_XML_DOCTYPE_OR_ENTITY", "ext_entity"), 0)[1]
    parser.NotationDeclHandler = lambda *a: _abort("FORBIDDEN_XML_DOCTYPE_OR_ENTITY", str(a[:1]))
    parser.SkippedEntityHandler = lambda *a: _abort("FORBIDDEN_XML_DOCTYPE_OR_ENTITY", str(a[:1]))
    parser.ProcessingInstructionHandler = lambda t, d: _abort("FORBIDDEN_XML_PROCESSING_INSTRUCTION", str(t))
    parser.CommentHandler = lambda d: _abort("FORBIDDEN_XML_COMMENT")
    parser.StartCdataSectionHandler = lambda: _abort("FORBIDDEN_XML_CDATA")
    parser.StartElementHandler = _on_start_elem
    parser.CharacterDataHandler = _on_char_data
    parser.EndElementHandler = lambda _n: stack.pop() if stack else None

    try:
        parser.Parse(expat_payload, True)
    except DefusedXmlSecurityError:
        raise
    except expat.ExpatError as exc:
        if sec_abort:
            raise sec_abort[0] from exc
        if "entity" in str(exc).lower():
            raise DefusedXmlSecurityError("FORBIDDEN_XML_DOCTYPE_OR_ENTITY", str(exc)) from exc
        raise DefusedXmlSecurityError(f"XML_PARSE_ERROR:{exc}") from exc

    if not root_holder:
        raise DefusedXmlSecurityError("EMPTY_XML_INPUT")

    if HAS_DEFUSEDXML and _DEFUSED_ET is not None:
        try:
            _DEFUSED_ET.fromstring(
                expat_payload,
                forbid_dtd=True,
                forbid_entities=True,
                forbid_external=True,
            )
        except (_DefusedDTDForbidden, _DefusedEntitiesForbidden, _DefusedExternalReferenceForbidden) as exc:
            raise DefusedXmlSecurityError("FORBIDDEN_XML_DOCTYPE_OR_ENTITY", str(exc)) from exc
        except ET.ParseError as exc:
            raise DefusedXmlSecurityError(f"XML_PARSE_ERROR:{exc}") from exc

    return root_holder[0], raw_bytes, xml_text


def parse_xml_defused(xml_input: str | bytes, *, max_bytes: int = MAX_IO_BYTES) -> ET.Element:
    """Public defused XML parser rejecting DTD, internal/external entities, XInclude, and XML bombs."""
    root, _raw_bytes, _xml_text = _parse_xml_defused_core(xml_input, max_bytes=max_bytes)
    return root


def _sanitize_field_label(field_name: str) -> str:
    return str(field_name).replace(chr(36), "[CHR36_REDACTED]")


def _contains_surrogate(obj: Any) -> bool:
    if isinstance(obj, str):
        return any(0xD800 <= ord(ch) <= 0xDFFF for ch in obj)
    if isinstance(obj, Mapping):
        return any(_contains_surrogate(k) or _contains_surrogate(v) for k, v in obj.items())
    if isinstance(obj, Sequence) and not isinstance(obj, (bytes, bytearray)):
        return any(_contains_surrogate(item) for item in obj)
    return False


def _reject_chr36(value: str, field_name: str) -> None:
    if chr(36) in value:
        safe_field = _sanitize_field_label(field_name)
        raise CbamExportValidationError(f"FORBIDDEN_CHR36_IN_{safe_field.upper()}")


def _contains_chr36(obj: Any) -> bool:
    if isinstance(obj, str):
        return chr(36) in obj
    if isinstance(obj, Mapping):
        return any(_contains_chr36(k) or _contains_chr36(v) for k, v in obj.items())
    if isinstance(obj, Sequence) and not isinstance(obj, (bytes, bytearray)):
        return any(_contains_chr36(item) for item in obj)
    return False


def _require_nonempty_str(value: Any, field_name: str) -> str:
    safe_field = _sanitize_field_label(field_name)
    if not isinstance(value, str):
        raise CbamExportValidationError(f"INVALID_STRING_{safe_field.upper()}")
    if _contains_surrogate(value):
        raise CbamExportValidationError(f"FORBIDDEN_UTF16_SURROGATE_{safe_field.upper()}")
    _reject_chr36(value, safe_field)
    if ZERO_WIDTH_OR_INVISIBLE_RE.search(value):
        raise CbamExportValidationError(f"FORBIDDEN_INVISIBLE_CHAR_{safe_field.upper()}")
    cleaned = value.strip()
    if not cleaned:
        raise CbamExportValidationError(f"INVALID_STRING_{safe_field.upper()}")
    if XML_10_ILLEGAL_CTRL_RE.search(cleaned):
        raise CbamExportValidationError(f"INVALID_XML_CONTROL_CHAR_{safe_field.upper()}")
    return cleaned


def _validate_origin_country(value: Any, field_name: str) -> str:
    origin = _require_nonempty_str(value, field_name).upper()
    if not ORIGIN_COUNTRY_ISO2_RE.fullmatch(origin) and origin not in ANNEX_III_EXEMPT_ORIGINS:
        raise CbamExportValidationError(f"INVALID_ORIGIN_COUNTRY:{origin}")
    return origin


def _require_int_not_bool(value: Any, field_name: str) -> int:
    safe_field = _sanitize_field_label(field_name)
    if isinstance(value, bool) or not isinstance(value, int):
        raise CbamExportValidationError(f"INVALID_INT_{safe_field.upper()}")
    return value


def _require_decimal(value: Any, field_name: str, *, allow_zero: bool = True) -> Decimal:
    safe_field = _sanitize_field_label(field_name)
    if isinstance(value, bool):
        raise CbamExportValidationError(f"BOOL_NOT_ALLOWED_{safe_field.upper()}")
    if isinstance(value, Decimal):
        d = value
    elif isinstance(value, (int, str)):
        if isinstance(value, str):
            if _contains_surrogate(value):
                raise CbamExportValidationError(f"FORBIDDEN_UTF16_SURROGATE_{safe_field.upper()}")
            _reject_chr36(value, safe_field)
            if not value.strip():
                raise CbamExportValidationError(f"EMPTY_DECIMAL_{safe_field.upper()}")
        try:
            d = Decimal(str(value).strip())
        except InvalidOperation as exc:
            raise CbamExportValidationError(f"INVALID_DECIMAL_{safe_field.upper()}") from exc
    elif isinstance(value, float):
        try:
            d = Decimal(str(value))
        except InvalidOperation as exc:
            raise CbamExportValidationError(f"INVALID_DECIMAL_{safe_field.upper()}") from exc
    else:
        raise CbamExportValidationError(f"INVALID_TYPE_{safe_field.upper()}")

    if not d.is_finite():
        raise CbamExportValidationError(f"NON_FINITE_DECIMAL_{safe_field.upper()}")
    if allow_zero:
        if d < Decimal("0"):
            raise CbamExportValidationError(f"NEGATIVE_DECIMAL_{safe_field.upper()}")
        if d == Decimal("0"):
            d = Decimal("0")
    else:
        if d <= Decimal("0"):
            raise CbamExportValidationError(f"NON_POSITIVE_DECIMAL_{safe_field.upper()}")
    return d


def _q4(val: Decimal) -> Decimal:
    return val.quantize(QUANT_4, rounding=ROUND_HALF_UP)


def _q2(val: Decimal) -> Decimal:
    return val.quantize(QUANT_2, rounding=ROUND_HALF_UP)


def _split_xml_tag(tag: str) -> tuple[str, str]:
    if tag.startswith("{"):
        end = tag.find("}")
        if end != -1:
            return tag[1:end], tag[end + 1 :]
    return "", tag


def classify_cn_code(raw_cn_code: Any) -> AnnexIGoodSpec:
    """Normalize and classify an 8-digit Annex I CN code across all 6 CBAM sectors."""
    raw = _require_nonempty_str(raw_cn_code, "cn_code")
    digits_only = re.sub(r"[\s.\-]", "", raw)
    if not digits_only.isdigit():
        raise CbamExportValidationError("INVALID_CN_CODE_NON_NUMERIC")
    if len(digits_only) == 11:
        raise CbamExportValidationError("INVALID_CN_CODE_11DIGIT_TCKN_COLLISION")
    if len(digits_only) != 8:
        raise CbamExportValidationError("INVALID_CN_CODE_LENGTH_MUST_BE_8")
    spec = ANNEX_I_CN_CATALOG.get(digits_only)
    if spec is None:
        raise CbamExportValidationError(f"CN_CODE_NOT_IN_ANNEX_I_CATALOG:{digits_only}")
    return spec


def get_cbam_free_allocation_factor(reporting_year: int) -> Decimal:
    """Return EU ETS free allocation retention factor for definitive period (>=2026)."""
    yr = _require_int_not_bool(reporting_year, "reporting_year")
    if yr < 2026:
        raise CbamExportValidationError("REPORTING_YEAR_BEFORE_DEFINITIVE_PERIOD_2026")
    if yr >= 2034:
        return Decimal("0.000")
    return CBAM_FREE_ALLOCATION_FACTOR_BY_YEAR[yr]


def compute_canonical_sha256(payload: Mapping[str, Any]) -> str:
    """Compute deterministic SHA-256 hex digest over canonical JSON without receipt_sha256."""
    body = {k: v for k, v in payload.items() if k != "receipt_sha256"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _strict_loads_json(raw_json: str) -> tuple[Any, list[str]]:
    """Parse JSON strictly, recording duplicate keys and non-finite constants."""
    errors: list[str] = []

    def _pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                errors.append(f"DUPLICATE_JSON_KEY:{k}")
            obj[k] = v
        return obj

    def _parse_constant(token: str) -> None:
        errors.append(f"NON_FINITE_JSON_CONSTANT:{token}")
        return None

    parsed = json.loads(
        raw_json,
        object_pairs_hook=_pairs_hook,
        parse_constant=_parse_constant,
    )
    return parsed, errors


def _load_and_validate_request_json(raw_req: str) -> Mapping[str, Any]:
    if chr(36) in raw_req:
        raise CbamExportValidationError("FORBIDDEN_CHR36_IN_RAW_JSON")
    req_obj, strict_errs = _strict_loads_json(raw_req)
    if _contains_chr36(req_obj) or any(chr(36) in err for err in strict_errs):
        raise CbamExportValidationError("FORBIDDEN_CHR36_IN_DECODED_JSON")
    if _contains_surrogate(req_obj) or any(_contains_surrogate(err) for err in strict_errs):
        raise CbamExportValidationError("FORBIDDEN_UTF16_SURROGATE_IN_JSON")
    if strict_errs or not isinstance(req_obj, Mapping):
        raise CbamExportValidationError(f"INVALID_REQUEST_JSON:{_sanitize_chr36(strict_errs)}")
    return req_obj


def build_cbam_declaration(
    *,
    declaration_id: str,
    importer_eori: str,
    declarant_name: str,
    reporting_year: int,
    reporting_date: str,
    cbam_certificate_price_eur: Decimal | str | int | float,
    eur_to_usd_rate: Decimal | str | int | float,
    consignments: Sequence[Mapping[str, Any]],
    cross_sectoral_correction_factor: Decimal | str | int | float = Decimal("1.0000"),
) -> dict[str, Any]:
    """Build a validated EU CBAM 2026 Definitive Period declaration payload."""
    decl_id = _require_nonempty_str(declaration_id, "declaration_id")
    eori = _require_nonempty_str(importer_eori, "importer_eori").upper()
    if not EORI_RE.fullmatch(eori):
        raise CbamExportValidationError(f"INVALID_IMPORTER_EORI_FORMAT:{eori}")
    declarant = _require_nonempty_str(declarant_name, "declarant_name")
    yr = _require_int_not_bool(reporting_year, "reporting_year")
    rep_date = _require_nonempty_str(reporting_date, "reporting_date")
    if not ISO_DATE_RE.fullmatch(rep_date):
        raise CbamExportValidationError("INVALID_REPORTING_DATE_FORMAT_YYYY_MM_DD")
    try:
        rep_dt = date.fromisoformat(rep_date)
    except ValueError as exc:
        raise CbamExportValidationError(f"INVALID_CALENDAR_DATE:{rep_date}") from exc
    if rep_dt.year < 2026:
        raise CbamExportValidationError(f"REPORTING_DATE_BEFORE_DEFINITIVE_PERIOD_2026:{rep_date}")

    cbam_factor = get_cbam_free_allocation_factor(yr)
    cert_price_eur = _require_decimal(
        cbam_certificate_price_eur, "cbam_certificate_price_eur", allow_zero=False
    )
    fx_eur_usd = _require_decimal(eur_to_usd_rate, "eur_to_usd_rate", allow_zero=False)
    cscf = _require_decimal(
        cross_sectoral_correction_factor, "cross_sectoral_correction_factor", allow_zero=False
    )
    if cscf > Decimal("1"):
        raise CbamExportValidationError("CSCF_EXCEEDS_UNITY")

    if (
        not isinstance(consignments, Sequence)
        or isinstance(consignments, (str, bytes))
        or len(consignments) == 0
    ):
        raise CbamExportValidationError("CONSIGNMENTS_MUST_BE_NONEMPTY_SEQUENCE")

    parsed_items: list[dict[str, Any]] = []
    cumulative_mass_threshold_kg = Decimal("0")
    has_non_threshold_taxable_goods = False
    seen_ids: set[str] = set()

    for idx, item in enumerate(consignments):
        if not isinstance(item, Mapping):
            raise CbamExportValidationError(f"CONSIGNMENT_{idx}_NOT_MAPPING")
        cid = _require_nonempty_str(item.get("consignment_id"), f"consignment_id_{idx}")
        if cid in seen_ids:
            raise CbamExportValidationError(f"DUPLICATE_CONSIGNMENT_ID:{cid}")
        seen_ids.add(cid)

        spec = classify_cn_code(item.get("cn_code"))
        origin = _validate_origin_country(item.get("origin_country"), f"origin_country_{idx}")
        qty = _require_decimal(item.get("quantity_units"), f"quantity_units_{idx}", allow_zero=False)
        direct_see = _require_decimal(
            item.get("direct_embedded_tco2e_per_unit"),
            f"direct_embedded_tco2e_per_unit_{idx}",
            allow_zero=True,
        )
        indirect_see = _require_decimal(
            item.get("indirect_embedded_tco2e_per_unit", Decimal("0")),
            f"indirect_embedded_tco2e_per_unit_{idx}",
            allow_zero=True,
        )
        total_see = direct_see + indirect_see

        military_raw = item.get("military_ucc_exempt", False)
        if not isinstance(military_raw, bool):
            raise CbamExportValidationError(f"INVALID_BOOL_MILITARY_EXEMPT_{idx}")

        if (
            "eu_ets_benchmark_tco2e_per_unit" in item
            and item["eu_ets_benchmark_tco2e_per_unit"] is not None
        ):
            benchmark = _require_decimal(
                item["eu_ets_benchmark_tco2e_per_unit"],
                f"eu_ets_benchmark_tco2e_per_unit_{idx}",
                allow_zero=True,
            )
        else:
            benchmark = spec.default_benchmark_tco2e_per_unit

        if spec.sector == "electricity":
            if "net_mass_kg" in item and item["net_mass_kg"] is not None:
                provided_mass = _require_decimal(
                    item["net_mass_kg"], f"net_mass_kg_{idx}", allow_zero=True
                )
                if provided_mass != Decimal("0"):
                    raise CbamExportValidationError(
                        f"ELECTRICITY_NONZERO_MASS_NOT_ALLOWED:{cid}:{provided_mass}"
                    )
            mass_kg = Decimal("0")
        elif "net_mass_kg" in item and item["net_mass_kg"] is not None:
            mass_kg = _require_decimal(item["net_mass_kg"], f"net_mass_kg_{idx}", allow_zero=False)
            expected_mass_kg = qty * Decimal("1000")
            max_delta = expected_mass_kg * MASS_QUANTITY_TOLERANCE_RATIO
            if abs(mass_kg - expected_mass_kg) > max_delta:
                raise CbamExportValidationError(
                    f"MASS_QUANTITY_MISMATCH_CIRCUMVENTION:{cid}:mass={mass_kg}:expected={expected_mass_kg}"
                )
        else:
            mass_kg = qty * Decimal("1000")

        paid_usd = _require_decimal(
            item.get("origin_carbon_price_paid_usd_per_tco2e", Decimal("0")),
            f"origin_carbon_price_paid_usd_per_tco2e_{idx}",
            allow_zero=True,
        )
        rebate_usd = _require_decimal(
            item.get("origin_carbon_rebate_usd_per_tco2e", Decimal("0")),
            f"origin_carbon_rebate_usd_per_tco2e_{idx}",
            allow_zero=True,
        )
        if rebate_usd > paid_usd:
            raise CbamExportValidationError(f"ORIGIN_USD_REBATE_EXCEEDS_PAID_{idx}")

        paid_eur = _require_decimal(
            item.get("origin_carbon_price_paid_eur_per_tco2e", Decimal("0")),
            f"origin_carbon_price_paid_eur_per_tco2e_{idx}",
            allow_zero=True,
        )
        rebate_eur = _require_decimal(
            item.get("origin_carbon_rebate_eur_per_tco2e", Decimal("0")),
            f"origin_carbon_rebate_eur_per_tco2e_{idx}",
            allow_zero=True,
        )
        if rebate_eur > paid_eur:
            raise CbamExportValidationError(f"ORIGIN_EUR_REBATE_EXCEEDS_PAID_{idx}")

        net_origin_usd_per_tco2e = paid_usd - rebate_usd
        net_origin_eur_from_usd = net_origin_usd_per_tco2e / fx_eur_usd
        net_origin_eur_total_per_tco2e = (paid_eur - rebate_eur) + net_origin_eur_from_usd
        net_origin_usd_total_per_tco2e = net_origin_usd_per_tco2e + (
            (paid_eur - rebate_eur) * fx_eur_usd
        )

        exempt_reason: str | None = None
        if military_raw:
            exempt_reason = "ART_2_3_B_MILITARY_EXEMPT"
        elif origin in ANNEX_III_EXEMPT_ORIGINS:
            exempt_reason = "ANNEX_III_EU_ETS_LINKED_ORIGIN"

        if exempt_reason is None:
            if spec.mass_threshold_eligible:
                cumulative_mass_threshold_kg += mass_kg
            else:
                has_non_threshold_taxable_goods = True

        parsed_items.append(
            {
                "consignment_id": cid,
                "spec": spec,
                "origin": origin,
                "qty": qty,
                "mass_kg": mass_kg,
                "direct_see": direct_see,
                "indirect_see": indirect_see,
                "total_see": total_see,
                "benchmark": benchmark,
                "net_origin_usd_total_per_tco2e": net_origin_usd_total_per_tco2e,
                "net_origin_eur_total_per_tco2e": net_origin_eur_total_per_tco2e,
                "exempt_reason": exempt_reason,
            }
        )

    mass_de_minimis_applies = (
        cumulative_mass_threshold_kg > Decimal("0")
        and cumulative_mass_threshold_kg <= MASS_THRESHOLD_KG
    )
    anti_circumvention_flags: list[str] = []
    if mass_de_minimis_applies and cumulative_mass_threshold_kg >= (
        MASS_THRESHOLD_KG * NEAR_THRESHOLD_REVIEW_RATIO
    ):
        anti_circumvention_flags.append("ART_27_2_B_NEAR_50T_THRESHOLD_REVIEW")
    if mass_de_minimis_applies and has_non_threshold_taxable_goods:
        anti_circumvention_flags.append("NON_THRESHOLD_SECTOR_STILL_TAXABLE_ELECTRICITY_OR_HYDROGEN")

    # Exact additive line-quantized accounting: totals strictly equal the sum of quantized lines.
    total_gross_direct = Decimal("0.0000")
    total_gross_indirect = Decimal("0.0000")
    total_gross_embedded = Decimal("0.0000")
    total_free_alloc_deduction = Decimal("0.0000")
    total_net_before_art9 = Decimal("0.0000")
    total_art9_credit = Decimal("0.0000")
    total_certificates = Decimal("0.0000")
    total_origin_credit_usd = Decimal("0.00")
    total_cost_eur = Decimal("0.00")
    total_cost_usd = Decimal("0.00")
    line_results: list[dict[str, Any]] = []

    for p in parsed_items:
        spec: AnnexIGoodSpec = p["spec"]
        qty: Decimal = p["qty"]
        direct_see: Decimal = p["direct_see"]
        indirect_see: Decimal = p["indirect_see"]
        total_see: Decimal = p["total_see"]
        benchmark: Decimal = p["benchmark"]
        net_origin_eur_per_tco2e: Decimal = p["net_origin_eur_total_per_tco2e"]
        net_origin_usd_per_tco2e: Decimal = p["net_origin_usd_total_per_tco2e"]
        exempt_reason: str | None = p["exempt_reason"]

        if exempt_reason is None and spec.mass_threshold_eligible and mass_de_minimis_applies:
            exempt_reason = "ART_2A_OMNIBUS_50T_DE_MINIMIS_EXEMPT"

        gross_direct_q = _q4(qty * direct_see)
        gross_indirect_q = _q4(qty * indirect_see)
        gross_total_q = gross_direct_q + gross_indirect_q

        if exempt_reason is not None:
            free_deduction_q = Decimal("0.0000")
            net_before_art9_q = Decimal("0.0000")
            art9_cert_reduction_q = Decimal("0.0000")
            certs_due_q = Decimal("0.0000")
            origin_credit_usd_q = Decimal("0.00")
        else:
            if spec.free_allocation_eligible:
                raw_free_q = _q4(qty * cbam_factor * cscf * benchmark)
                free_deduction_q = min(gross_total_q, raw_free_q)
            else:
                free_deduction_q = Decimal("0.0000")

            net_before_art9_q = max(Decimal("0.0000"), gross_total_q - free_deduction_q)
            origin_total_paid_eur = gross_total_q * net_origin_eur_per_tco2e
            art9_cert_reduction_q = min(
                net_before_art9_q, _q4(origin_total_paid_eur / cert_price_eur)
            )
            certs_due_q = max(Decimal("0.0000"), net_before_art9_q - art9_cert_reduction_q)
            origin_credit_usd_q = _q2(art9_cert_reduction_q * cert_price_eur * fx_eur_usd)

        line_cost_eur_q = _q2(certs_due_q * cert_price_eur)
        line_cost_usd_q = _q2(certs_due_q * cert_price_eur * fx_eur_usd)

        total_gross_direct += gross_direct_q
        total_gross_indirect += gross_indirect_q
        total_gross_embedded += gross_total_q
        total_free_alloc_deduction += free_deduction_q
        total_net_before_art9 += net_before_art9_q
        total_art9_credit += art9_cert_reduction_q
        total_certificates += certs_due_q
        total_origin_credit_usd += origin_credit_usd_q
        total_cost_eur += line_cost_eur_q
        total_cost_usd += line_cost_usd_q

        line_results.append(
            {
                "consignment_id": p["consignment_id"],
                "cn_code": spec.cn_code,
                "sector": spec.sector,
                "description": spec.description,
                "origin_country": p["origin"],
                "unit": spec.unit,
                "quantity_units": str(_q4(qty)),
                "net_mass_kg": str(_q4(p["mass_kg"])),
                "direct_embedded_tco2e_per_unit": str(_q4(direct_see)),
                "indirect_embedded_tco2e_per_unit": str(_q4(indirect_see)),
                "total_embedded_tco2e_per_unit": str(_q4(total_see)),
                "gross_direct_tco2e": str(gross_direct_q),
                "gross_indirect_tco2e": str(gross_indirect_q),
                "gross_total_tco2e": str(gross_total_q),
                "eu_ets_benchmark_tco2e_per_unit": str(_q4(benchmark)),
                "free_allocation_deduction_tco2e": str(free_deduction_q),
                "net_chargeable_before_art9_tco2e": str(net_before_art9_q),
                "origin_carbon_price_net_usd_per_tco2e": f"{str(_q4(net_origin_usd_per_tco2e))} USD",
                "origin_carbon_price_net_eur_per_tco2e": f"{str(_q4(net_origin_eur_per_tco2e))} EUR",
                "art9_origin_credit_tco2e": str(art9_cert_reduction_q),
                "art9_origin_credit_usd": f"{str(origin_credit_usd_q)} USD",
                "certificates_to_surrender": str(certs_due_q),
                "liability_eur": f"{str(line_cost_eur_q)} EUR",
                "liability_usd": f"{str(line_cost_usd_q)} USD",
                "exemption_status": exempt_reason or "TAXABLE",
            }
        )

    declaration: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "xml_namespace": XML_NAMESPACE,
        "legal_basis": [
            "Regulation (EU) 2023/956",
            "Commission Implementing Regulation (EU) 2023/1773",
            "Regulation (EU) 2025/2083 (50-tonne de minimis threshold)",
            "Directive 2003/87/EC Art. 10a(1a)",
        ],
        "header": {
            "declaration_id": decl_id,
            "importer_eori": eori,
            "declarant_name": declarant,
            "reporting_year": yr,
            "reporting_date": rep_date,
            "cbam_free_allocation_factor": str(cbam_factor),
            "cross_sectoral_correction_factor": str(_q4(cscf)),
            "cbam_certificate_price_eur": f"{str(_q2(cert_price_eur))} EUR",
            "eur_to_usd_rate": str(_q4(fx_eur_usd)),
            "cumulative_mass_threshold_kg": str(_q4(cumulative_mass_threshold_kg)),
            "mass_de_minimis_threshold_kg": str(_q4(MASS_THRESHOLD_KG)),
            "mass_de_minimis_exempt": mass_de_minimis_applies,
            "non_threshold_taxable_goods_present": has_non_threshold_taxable_goods,
            "anti_circumvention_flags": anti_circumvention_flags,
            "currency_policy": "ISO_EUR_USD_ZERO_CHR36",
        },
        "consignments": line_results,
        "totals": {
            "consignment_count": len(line_results),
            "gross_direct_tco2e": str(_q4(total_gross_direct)),
            "gross_indirect_tco2e": str(_q4(total_gross_indirect)),
            "gross_total_tco2e": str(_q4(total_gross_embedded)),
            "free_allocation_deduction_tco2e": str(_q4(total_free_alloc_deduction)),
            "net_chargeable_before_art9_tco2e": str(_q4(total_net_before_art9)),
            "art9_origin_credit_tco2e": str(_q4(total_art9_credit)),
            "art9_origin_credit_usd": f"{str(_q2(total_origin_credit_usd))} USD",
            "certificates_to_surrender": str(_q4(total_certificates)),
            "total_liability_eur": f"{str(_q2(total_cost_eur))} EUR",
            "total_liability_usd": f"{str(_q2(total_cost_usd))} USD",
        },
    }
    declaration["receipt_sha256"] = compute_canonical_sha256(declaration)
    return declaration


def export_declaration_json(declaration: Mapping[str, Any]) -> str:
    """Serialize a CBAM declaration dictionary to deterministic canonical JSON."""
    text = json.dumps(declaration, sort_keys=True, indent=2, ensure_ascii=True)
    if chr(36) in text:
        raise CbamExportValidationError("FORBIDDEN_CHR36_IN_JSON_OUTPUT")
    return text


def _sub(parent: ET.Element, tag: str, text: Any) -> ET.Element:
    elem = ET.SubElement(parent, tag)
    elem.text = str(text)
    return elem


def export_declaration_xml(declaration: Mapping[str, Any]) -> str:
    """Serialize a CBAM declaration to deterministic XML and verify parseability."""
    if declaration.get("schema") != SCHEMA_VERSION:
        raise CbamExportValidationError("INVALID_DECLARATION_SCHEMA")
    expected_hash = compute_canonical_sha256(declaration)
    if declaration.get("receipt_sha256") != expected_hash:
        raise CbamExportValidationError("RECEIPT_SHA256_MISMATCH_BEFORE_XML_EXPORT")

    ET.register_namespace("", XML_NAMESPACE)
    ns = f"{{{XML_NAMESPACE}}}"
    root = ET.Element(
        f"{ns}CBAMDefinitiveDeclaration",
        {"schemaVersion": SCHEMA_VERSION},
    )

    legal_el = ET.SubElement(root, f"{ns}LegalBasis")
    for ref in declaration.get("legal_basis", []):
        _sub(legal_el, f"{ns}Regulation", ref)

    hdr = declaration["header"]
    hdr_el = ET.SubElement(root, f"{ns}Header")
    _sub(hdr_el, f"{ns}DeclarationId", hdr["declaration_id"])
    _sub(hdr_el, f"{ns}ImporterEORI", hdr["importer_eori"])
    _sub(hdr_el, f"{ns}DeclarantName", hdr["declarant_name"])
    _sub(hdr_el, f"{ns}ReportingYear", hdr["reporting_year"])
    _sub(hdr_el, f"{ns}ReportingDate", hdr["reporting_date"])
    _sub(hdr_el, f"{ns}CBAMFreeAllocationFactor", hdr["cbam_free_allocation_factor"])
    _sub(hdr_el, f"{ns}CrossSectoralCorrectionFactor", hdr["cross_sectoral_correction_factor"])
    _sub(hdr_el, f"{ns}CBAMCertificatePriceEUR", hdr["cbam_certificate_price_eur"])
    _sub(hdr_el, f"{ns}EurToUsdRate", hdr["eur_to_usd_rate"])
    _sub(hdr_el, f"{ns}CumulativeMassThresholdKg", hdr["cumulative_mass_threshold_kg"])
    _sub(hdr_el, f"{ns}MassDeMinimisThresholdKg", hdr["mass_de_minimis_threshold_kg"])
    _sub(hdr_el, f"{ns}MassDeMinimisExempt", "true" if hdr["mass_de_minimis_exempt"] else "false")
    _sub(
        hdr_el,
        f"{ns}NonThresholdTaxableGoodsPresent",
        "true" if hdr["non_threshold_taxable_goods_present"] else "false",
    )
    _sub(hdr_el, f"{ns}CurrencyPolicy", hdr["currency_policy"])
    flags_el = ET.SubElement(hdr_el, f"{ns}AntiCircumventionFlags")
    for fl in hdr.get("anti_circumvention_flags", []):
        _sub(flags_el, f"{ns}Flag", fl)

    cons_el = ET.SubElement(root, f"{ns}Consignments")
    for c in declaration["consignments"]:
        item_el = ET.SubElement(cons_el, f"{ns}Consignment", {"id": c["consignment_id"]})
        _sub(item_el, f"{ns}CNCode", c["cn_code"])
        _sub(item_el, f"{ns}Sector", c["sector"])
        _sub(item_el, f"{ns}Description", c["description"])
        _sub(item_el, f"{ns}OriginCountry", c["origin_country"])
        _sub(item_el, f"{ns}Unit", c["unit"])
        _sub(item_el, f"{ns}QuantityUnits", c["quantity_units"])
        _sub(item_el, f"{ns}NetMassKg", c["net_mass_kg"])
        _sub(item_el, f"{ns}DirectEmbeddedTCO2ePerUnit", c["direct_embedded_tco2e_per_unit"])
        _sub(item_el, f"{ns}IndirectEmbeddedTCO2ePerUnit", c["indirect_embedded_tco2e_per_unit"])
        _sub(item_el, f"{ns}TotalEmbeddedTCO2ePerUnit", c["total_embedded_tco2e_per_unit"])
        _sub(item_el, f"{ns}GrossDirectTCO2e", c["gross_direct_tco2e"])
        _sub(item_el, f"{ns}GrossIndirectTCO2e", c["gross_indirect_tco2e"])
        _sub(item_el, f"{ns}GrossTotalTCO2e", c["gross_total_tco2e"])
        _sub(item_el, f"{ns}EUETSBenchmarkTCO2ePerUnit", c["eu_ets_benchmark_tco2e_per_unit"])
        _sub(item_el, f"{ns}FreeAllocationDeductionTCO2e", c["free_allocation_deduction_tco2e"])
        _sub(item_el, f"{ns}NetChargeableBeforeArt9TCO2e", c["net_chargeable_before_art9_tco2e"])
        _sub(item_el, f"{ns}OriginCarbonPriceNetUSDPerTCO2e", c["origin_carbon_price_net_usd_per_tco2e"])
        _sub(item_el, f"{ns}OriginCarbonPriceNetEURPerTCO2e", c["origin_carbon_price_net_eur_per_tco2e"])
        _sub(item_el, f"{ns}Art9OriginCreditTCO2e", c["art9_origin_credit_tco2e"])
        _sub(item_el, f"{ns}Art9OriginCreditUSD", c["art9_origin_credit_usd"])
        _sub(item_el, f"{ns}CertificatesToSurrender", c["certificates_to_surrender"])
        _sub(item_el, f"{ns}LiabilityEUR", c["liability_eur"])
        _sub(item_el, f"{ns}LiabilityUSD", c["liability_usd"])
        _sub(item_el, f"{ns}ExemptionStatus", c["exemption_status"])

    tot = declaration["totals"]
    tot_el = ET.SubElement(root, f"{ns}Totals")
    _sub(tot_el, f"{ns}ConsignmentCount", tot["consignment_count"])
    _sub(tot_el, f"{ns}GrossDirectTCO2e", tot["gross_direct_tco2e"])
    _sub(tot_el, f"{ns}GrossIndirectTCO2e", tot["gross_indirect_tco2e"])
    _sub(tot_el, f"{ns}GrossTotalTCO2e", tot["gross_total_tco2e"])
    _sub(tot_el, f"{ns}FreeAllocationDeductionTCO2e", tot["free_allocation_deduction_tco2e"])
    _sub(tot_el, f"{ns}NetChargeableBeforeArt9TCO2e", tot["net_chargeable_before_art9_tco2e"])
    _sub(tot_el, f"{ns}Art9OriginCreditTCO2e", tot["art9_origin_credit_tco2e"])
    _sub(tot_el, f"{ns}Art9OriginCreditUSD", tot["art9_origin_credit_usd"])
    _sub(tot_el, f"{ns}CertificatesToSurrender", tot["certificates_to_surrender"])
    _sub(tot_el, f"{ns}TotalLiabilityEUR", tot["total_liability_eur"])
    _sub(tot_el, f"{ns}TotalLiabilityUSD", tot["total_liability_usd"])

    rec_el = ET.SubElement(root, f"{ns}Receipt")
    _sub(rec_el, f"{ns}ReceiptSha256", expected_hash)

    ET.indent(root, space="  ")
    xml_bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    xml_text = xml_bytes.decode("utf-8")
    if chr(36) in xml_text:
        raise CbamExportValidationError("FORBIDDEN_CHR36_IN_XML_OUTPUT")

    # Mandatory parse verification before returning.
    try:
        parse_xml_defused(xml_text)
    except CbamExportValidationError as exc:
        raise CbamExportValidationError(f"INVALID_GENERATED_XML:{exc}") from exc
    return xml_text


def verify_declaration_json(payload: str | Mapping[str, Any]) -> dict[str, Any]:
    """Verify canonical SHA-256 integrity, strict JSON syntax, and zero-chr36 compliance."""
    reasons: list[str] = []
    if isinstance(payload, str):
        if chr(36) in payload:
            reasons.append("FORBIDDEN_CHR36_IN_RAW_JSON")
        try:
            parsed, strict_errors = _strict_loads_json(payload)
        except json.JSONDecodeError:
            return {"verified": False, "reasons": ["INVALID_JSON_SYNTAX"]}
        reasons.extend(strict_errors)
        if not isinstance(parsed, Mapping):
            return {"verified": False, "reasons": reasons + ["JSON_ROOT_NOT_OBJECT"]}
        obj = dict(parsed)
        if _contains_chr36(obj):
            reasons.append("FORBIDDEN_CHR36_IN_PARSED_JSON")
    elif isinstance(payload, Mapping):
        obj = dict(payload)
        try:
            dumped = json.dumps(obj, sort_keys=True, ensure_ascii=True, allow_nan=False)
        except ValueError:
            reasons.append("NON_FINITE_JSON_CONSTANT:MAPPING")
            dumped = ""
        if chr(36) in dumped or _contains_chr36(obj):
            reasons.append("FORBIDDEN_CHR36_IN_MAPPING")
    else:
        return {"verified": False, "reasons": ["UNSUPPORTED_PAYLOAD_TYPE"]}

    if obj.get("schema") != SCHEMA_VERSION:
        reasons.append("INVALID_SCHEMA_VERSION")
    expected = compute_canonical_sha256(obj)
    actual = obj.get("receipt_sha256")
    if not isinstance(actual, str) or actual != expected:
        reasons.append("RECEIPT_SHA256_MISMATCH")

    # ALTECH-SEC-03: Structural and accounting integrity validation for JSON declarations.
    hdr = obj.get("header")
    if not isinstance(hdr, Mapping):
        reasons.append("MISSING_OR_INVALID_HEADER_IN_JSON")
    else:
        eori_val = hdr.get("importer_eori")
        if not isinstance(eori_val, str) or not EORI_RE.fullmatch(eori_val.strip().upper()):
            reasons.append("INVALID_IMPORTER_EORI_IN_JSON")
        ry_val = hdr.get("reporting_year")
        if isinstance(ry_val, bool) or not isinstance(ry_val, int) or ry_val < 2026:
            reasons.append("INVALID_REPORTING_YEAR_IN_JSON")
        rd_val = hdr.get("reporting_date")
        if not isinstance(rd_val, str) or not ISO_DATE_RE.fullmatch(rd_val):
            reasons.append("INVALID_REPORTING_DATE_IN_JSON")
        else:
            try:
                rd_dt = date.fromisoformat(rd_val)
                if rd_dt.year < 2026:
                    reasons.append("REPORTING_DATE_BEFORE_DEFINITIVE_PERIOD_2026_IN_JSON")
            except ValueError:
                reasons.append("INVALID_CALENDAR_DATE_IN_JSON")
        if not isinstance(hdr.get("mass_de_minimis_exempt"), bool):
            reasons.append("INVALID_BOOL_DE_MINIMIS_IN_JSON")
        if not isinstance(hdr.get("non_threshold_taxable_goods_present"), bool):
            reasons.append("INVALID_BOOL_NON_THRESHOLD_IN_JSON")

    cons_list = obj.get("consignments")
    tot_obj = obj.get("totals")
    if not isinstance(cons_list, list) or len(cons_list) == 0:
        reasons.append("EMPTY_OR_INVALID_CONSIGNMENTS_IN_JSON")
    elif not isinstance(tot_obj, Mapping):
        reasons.append("MISSING_OR_INVALID_TOTALS_IN_JSON")
    else:
        cc = tot_obj.get("consignment_count")
        if isinstance(cc, bool) or not isinstance(cc, int) or cc != len(cons_list):
            reasons.append("TOTAL_CONSIGNMENT_COUNT_MISMATCH_IN_JSON")
        j_seen_cids: set[str] = set()
        j_sum_certs = Decimal("0")
        j_sum_liab_eur = Decimal("0")
        j_sum_liab_usd = Decimal("0")
        j_sum_art9_usd = Decimal("0")
        for c_item in cons_list:
            if not isinstance(c_item, Mapping):
                reasons.append("INVALID_CONSIGNMENT_ENTRY_IN_JSON")
                continue
            cid_j = c_item.get("consignment_id")
            if not isinstance(cid_j, str) or not cid_j.strip():
                reasons.append("EMPTY_CONSIGNMENT_ID_IN_JSON")
            elif cid_j in j_seen_cids:
                reasons.append(f"DUPLICATE_CONSIGNMENT_ID_IN_JSON:{cid_j}")
            else:
                j_seen_cids.add(cid_j)
            gd_j = _parse_finite_nonneg_decimal(str(c_item.get("gross_direct_tco2e", "")), reasons, "INVALID_DECIMAL_IN_JSON")
            gi_j = _parse_finite_nonneg_decimal(str(c_item.get("gross_indirect_tco2e", "")), reasons, "INVALID_DECIMAL_IN_JSON")
            gt_j = _parse_finite_nonneg_decimal(str(c_item.get("gross_total_tco2e", "")), reasons, "INVALID_DECIMAL_IN_JSON")
            fa_j = _parse_finite_nonneg_decimal(str(c_item.get("free_allocation_deduction_tco2e", "")), reasons, "INVALID_DECIMAL_IN_JSON")
            nb_j = _parse_finite_nonneg_decimal(str(c_item.get("net_chargeable_before_art9_tco2e", "")), reasons, "INVALID_DECIMAL_IN_JSON")
            a9_j = _parse_finite_nonneg_decimal(str(c_item.get("art9_origin_credit_tco2e", "")), reasons, "INVALID_DECIMAL_IN_JSON")
            ct_j = _parse_finite_nonneg_decimal(str(c_item.get("certificates_to_surrender", "")), reasons, "INVALID_DECIMAL_IN_JSON")
            le_j = _parse_currency_amount(str(c_item.get("liability_eur", "")), "EUR", reasons, "INVALID_CURRENCY_IN_JSON")
            lu_j = _parse_currency_amount(str(c_item.get("liability_usd", "")), "USD", reasons, "INVALID_CURRENCY_IN_JSON")
            au_j = _parse_currency_amount(str(c_item.get("art9_origin_credit_usd", "")), "USD", reasons, "INVALID_CURRENCY_IN_JSON")
            if gd_j is not None and gi_j is not None and gt_j is not None:
                if _q4(gd_j + gi_j) != _q4(gt_j):
                    reasons.append(f"DIRECT_PLUS_INDIRECT_MISMATCH_IN_JSON:{cid_j}")
            if gt_j is not None and fa_j is not None and nb_j is not None:
                if c_item.get("exemption_status") == "TAXABLE" and _q4(gt_j - fa_j) != _q4(nb_j):
                    reasons.append(f"NET_BEFORE_ART9_MISMATCH_IN_JSON:{cid_j}")
            if nb_j is not None and a9_j is not None and ct_j is not None:
                if _q4(nb_j - a9_j) != _q4(ct_j):
                    reasons.append(f"CERTIFICATES_CONSERVATION_MISMATCH_IN_JSON:{cid_j}")
            if ct_j is not None:
                j_sum_certs += ct_j
            if le_j is not None:
                j_sum_liab_eur += le_j
            if lu_j is not None:
                j_sum_liab_usd += lu_j
            if au_j is not None:
                j_sum_art9_usd += au_j
        t_certs = _parse_finite_nonneg_decimal(str(tot_obj.get("certificates_to_surrender", "")), reasons, "INVALID_TOTALS_IN_JSON")
        t_leur = _parse_currency_amount(str(tot_obj.get("total_liability_eur", "")), "EUR", reasons, "INVALID_TOTALS_CURRENCY_IN_JSON")
        t_lusd = _parse_currency_amount(str(tot_obj.get("total_liability_usd", "")), "USD", reasons, "INVALID_TOTALS_CURRENCY_IN_JSON")
        t_ausd = _parse_currency_amount(str(tot_obj.get("art9_origin_credit_usd", "")), "USD", reasons, "INVALID_TOTALS_CURRENCY_IN_JSON")
        if t_certs is not None and _q4(j_sum_certs) != _q4(t_certs):
            reasons.append("TOTAL_CERTIFICATES_MISMATCH_IN_JSON")
        if t_leur is not None and _q2(j_sum_liab_eur) != _q2(t_leur):
            reasons.append("TOTAL_LIABILITY_EUR_MISMATCH_IN_JSON")
        if t_lusd is not None and _q2(j_sum_liab_usd) != _q2(t_lusd):
            reasons.append("TOTAL_LIABILITY_USD_MISMATCH_IN_JSON")
        if t_ausd is not None and _q2(j_sum_art9_usd) != _q2(t_ausd):
            reasons.append("TOTAL_ART9_CREDIT_USD_MISMATCH_IN_JSON")

    return {
        "verified": len(reasons) == 0,
        "reasons": reasons,
        "receipt_sha256": expected,
    }


def _check_singleton_children(
    parent: ET.Element,
    section_name: str,
    required_tags: frozenset[str],
    reasons: list[str],
) -> None:
    counts: Counter[str] = Counter()
    for child in list(parent):
        c_ns, local = _split_xml_tag(child.tag)
        if c_ns != XML_NAMESPACE:
            continue
        counts[local] += 1
        if local not in required_tags:
            reasons.append(f"UNEXPECTED_XML_ELEMENT:{section_name}:{local}")
    for local, cnt in sorted(counts.items()):
        if cnt > 1:
            reasons.append(f"XSW_DUPLICATE_XML_ELEMENT:{section_name}:{local}")
    for req in sorted(required_tags):
        if counts.get(req, 0) == 0:
            reasons.append(f"MISSING_REQUIRED_XML_ELEMENT:{section_name}:{req}")


def _parse_finite_nonneg_decimal(raw: str, reasons: list[str], err_code: str) -> Decimal | None:
    try:
        d = Decimal(raw)
    except InvalidOperation:
        reasons.append(err_code)
        return None
    if not d.is_finite():
        reasons.append(f"NON_FINITE_DECIMAL_IN_XML:{err_code}")
        return None
    if d < Decimal("0"):
        reasons.append("NEGATIVE_VALUE_IN_XML")
        return None
    return d


def _parse_currency_amount(
    raw: str, currency: str, reasons: list[str], err_code: str
) -> Decimal | None:
    suffix = f" {currency}"
    if not isinstance(raw, str) or not raw.endswith(suffix):
        reasons.append(f"{err_code}:BAD_CURRENCY_{currency}")
        return None
    num_part = raw[: -len(suffix)].strip()
    return _parse_finite_nonneg_decimal(num_part, reasons, err_code)


def parse_and_validate_xml(
    xml_text: str | bytes, *, max_bytes: int = MAX_IO_BYTES
) -> dict[str, Any]:
    """Parse and validate an exported CBAM XML declaration with C-level Expat/defusedxml XXE, XSW, and canonical hash checks."""
    reasons: list[str] = []
    try:
        root, raw_xml_bytes, decoded_xml_text = _parse_xml_defused_core(
            xml_text, max_bytes=max_bytes
        )
    except DefusedXmlSecurityError as exc:
        return {"verified": False, "reasons": [exc.reason_code]}
    if chr(36) in decoded_xml_text:
        reasons.append("FORBIDDEN_CHR36_IN_XML")

    ns = f"{{{XML_NAMESPACE}}}"
    if root.tag != f"{ns}CBAMDefinitiveDeclaration":
        reasons.append("UNEXPECTED_ROOT_TAG")
    if root.attrib.get("schemaVersion") != SCHEMA_VERSION:
        reasons.append("UNEXPECTED_SCHEMA_VERSION")

    # Strict namespace, attribute allowlist, and post-decode chr(36) check across entire tree (ALTECH-SEC-01).
    found_parsed_chr36 = False
    for elem in root.iter():
        if not found_parsed_chr36 and (
            chr(36) in (elem.text or "")
            or chr(36) in (elem.tail or "")
            or any(chr(36) in str(k) or chr(36) in str(v) for k, v in elem.attrib.items())
        ):
            reasons.append("FORBIDDEN_CHR36_IN_PARSED_XML")
            found_parsed_chr36 = True
        e_ns, local = _split_xml_tag(elem.tag)
        if e_ns != XML_NAMESPACE:
            reasons.append(f"XML_NAMESPACE_VIOLATION_OR_RESET:{e_ns or 'EMPTY_NS'}:{local}")
        if local == "CBAMDefinitiveDeclaration":
            allowed_attrs = {"schemaVersion"}
        elif local == "Consignment":
            allowed_attrs = {"id"}
        else:
            allowed_attrs = set()
        for attr_key in elem.attrib:
            if "{" in attr_key:
                reasons.append(f"XML_NAMESPACE_VIOLATION_OR_RESET:ATTR:{attr_key}")
            elif attr_key not in allowed_attrs:
                reasons.append(f"UNEXPECTED_XML_ATTRIBUTE:{local}:{attr_key}")
        if local not in CONTAINER_XML_TAGS and len(elem) > 0:
            reasons.append(f"UNEXPECTED_LEAF_CHILD_ELEMENT:{local}")
        if local in CONTAINER_XML_TAGS and (elem.text or "").strip():
            reasons.append(f"UNEXPECTED_CONTAINER_TEXT:{local}")
        if (elem.tail or "").strip():
            reasons.append(f"UNEXPECTED_XML_TAIL_TEXT:{local}")

    # Root-level XSW duplicate and missing-section detection.
    _check_singleton_children(root, "ROOT", ROOT_SINGLETON_SECTIONS, reasons)

    legal_el = root.find(f"{ns}LegalBasis")
    hdr_el = root.find(f"{ns}Header")
    cons_el = root.find(f"{ns}Consignments")
    tot_el = root.find(f"{ns}Totals")
    rec_el = root.find(f"{ns}Receipt")
    if hdr_el is None or cons_el is None or tot_el is None or rec_el is None:
        reasons.append("MISSING_REQUIRED_TOP_LEVEL_SECTION")
        return {"verified": False, "reasons": reasons}

    _check_singleton_children(hdr_el, "Header", HEADER_SINGLETON_TAGS, reasons)
    _check_singleton_children(tot_el, "Totals", TOTALS_SINGLETON_TAGS, reasons)
    _check_singleton_children(rec_el, "Receipt", frozenset({"ReceiptSha256"}), reasons)
    if legal_el is not None:
        for child in list(legal_el):
            c_ns, local = _split_xml_tag(child.tag)
            if c_ns == XML_NAMESPACE and local != "Regulation":
                reasons.append(f"UNEXPECTED_XML_ELEMENT:LegalBasis:{local}")
    flags_check_el = hdr_el.find(f"{ns}AntiCircumventionFlags")
    if flags_check_el is not None:
        for child in list(flags_check_el):
            c_ns, local = _split_xml_tag(child.tag)
            if c_ns == XML_NAMESPACE and local != "Flag":
                reasons.append(f"UNEXPECTED_XML_ELEMENT:AntiCircumventionFlags:{local}")

    def _txt(parent: ET.Element, tag: str) -> str:
        el = parent.find(f"{ns}{tag}")
        return (el.text or "").strip() if el is not None else ""

    consignment_nodes = cons_el.findall(f"{ns}Consignment")
    if not consignment_nodes:
        reasons.append("EMPTY_CONSIGNMENTS")
    for child in list(cons_el):
        c_ns, local = _split_xml_tag(child.tag)
        if c_ns == XML_NAMESPACE and local != "Consignment":
            reasons.append(f"UNEXPECTED_XML_ELEMENT:Consignments:{local}")

    sum_direct = Decimal("0")
    sum_indirect = Decimal("0")
    sum_total = Decimal("0")
    sum_free = Decimal("0")
    sum_net_before_art9 = Decimal("0")
    sum_art9 = Decimal("0")
    sum_certs = Decimal("0")
    sum_liab_eur = Decimal("0")
    sum_liab_usd = Decimal("0")
    sum_art9_usd = Decimal("0")
    seen_cids: set[str] = set()
    parsed_consignments: list[dict[str, str]] = []
    reconstructed_consignments: list[dict[str, Any]] = []

    for node in consignment_nodes:
        _check_singleton_children(node, "Consignment", CONSIGNMENT_SINGLETON_TAGS, reasons)
        cid = node.attrib.get("id", "").strip()
        if not cid:
            reasons.append("EMPTY_CONSIGNMENT_ID_IN_XML")
        elif cid in seen_cids:
            reasons.append(f"DUPLICATE_CONSIGNMENT_ID_IN_XML:{cid}")
        else:
            seen_cids.add(cid)

        cn_code = _txt(node, "CNCode")
        try:
            spec = classify_cn_code(cn_code)
        except CbamExportValidationError:
            reasons.append(f"INVALID_CN_IN_XML:{cn_code}")
            spec = None
        sector = _txt(node, "Sector")
        if spec is not None and sector != spec.sector:
            reasons.append(f"SECTOR_MISMATCH_IN_XML:{cn_code}")

        gd = _parse_finite_nonneg_decimal(
            _txt(node, "GrossDirectTCO2e"), reasons, "NON_DECIMAL_EMISSION_OR_CERT_IN_XML"
        )
        gi = _parse_finite_nonneg_decimal(
            _txt(node, "GrossIndirectTCO2e"), reasons, "NON_DECIMAL_EMISSION_OR_CERT_IN_XML"
        )
        gt = _parse_finite_nonneg_decimal(
            _txt(node, "GrossTotalTCO2e"), reasons, "NON_DECIMAL_EMISSION_OR_CERT_IN_XML"
        )
        fa = _parse_finite_nonneg_decimal(
            _txt(node, "FreeAllocationDeductionTCO2e"), reasons, "NON_DECIMAL_EMISSION_OR_CERT_IN_XML"
        )
        nb = _parse_finite_nonneg_decimal(
            _txt(node, "NetChargeableBeforeArt9TCO2e"), reasons, "NON_DECIMAL_EMISSION_OR_CERT_IN_XML"
        )
        a9 = _parse_finite_nonneg_decimal(
            _txt(node, "Art9OriginCreditTCO2e"), reasons, "NON_DECIMAL_EMISSION_OR_CERT_IN_XML"
        )
        certs = _parse_finite_nonneg_decimal(
            _txt(node, "CertificatesToSurrender"), reasons, "NON_DECIMAL_EMISSION_OR_CERT_IN_XML"
        )
        liab_eur = _parse_currency_amount(
            _txt(node, "LiabilityEUR"), "EUR", reasons, "INVALID_CURRENCY_IN_XML"
        )
        liab_usd = _parse_currency_amount(
            _txt(node, "LiabilityUSD"), "USD", reasons, "INVALID_CURRENCY_IN_XML"
        )
        art9_usd = _parse_currency_amount(
            _txt(node, "Art9OriginCreditUSD"), "USD", reasons, "INVALID_CURRENCY_IN_XML"
        )
        ex_status = _txt(node, "ExemptionStatus")
        if (
            gd is not None
            and gi is not None
            and gt is not None
            and fa is not None
            and nb is not None
            and a9 is not None
            and certs is not None
        ):
            if _q4(gd + gi) != _q4(gt):
                reasons.append(f"DIRECT_PLUS_INDIRECT_MISMATCH:{cid}")
            if ex_status == "TAXABLE" and _q4(gt - fa) != _q4(nb):
                reasons.append(f"NET_BEFORE_ART9_MISMATCH:{cid}")
            if _q4(nb - a9) != _q4(certs):
                reasons.append(f"CERTIFICATES_CONSERVATION_MISMATCH:{cid}")
            sum_direct += gd
            sum_indirect += gi
            sum_total += gt
            sum_free += fa
            sum_net_before_art9 += nb
            sum_art9 += a9
            sum_certs += certs
        if liab_eur is not None:
            sum_liab_eur += liab_eur
        if liab_usd is not None:
            sum_liab_usd += liab_usd
        if art9_usd is not None:
            sum_art9_usd += art9_usd

        parsed_consignments.append(
            {
                "consignment_id": cid,
                "cn_code": cn_code,
                "sector": sector,
                "exemption_status": _txt(node, "ExemptionStatus"),
                "certificates_to_surrender": _txt(node, "CertificatesToSurrender"),
            }
        )
        reconstructed_consignments.append(
            {
                "consignment_id": cid,
                "cn_code": cn_code,
                "sector": sector,
                "description": _txt(node, "Description"),
                "origin_country": _txt(node, "OriginCountry"),
                "unit": _txt(node, "Unit"),
                "quantity_units": _txt(node, "QuantityUnits"),
                "net_mass_kg": _txt(node, "NetMassKg"),
                "direct_embedded_tco2e_per_unit": _txt(node, "DirectEmbeddedTCO2ePerUnit"),
                "indirect_embedded_tco2e_per_unit": _txt(node, "IndirectEmbeddedTCO2ePerUnit"),
                "total_embedded_tco2e_per_unit": _txt(node, "TotalEmbeddedTCO2ePerUnit"),
                "gross_direct_tco2e": _txt(node, "GrossDirectTCO2e"),
                "gross_indirect_tco2e": _txt(node, "GrossIndirectTCO2e"),
                "gross_total_tco2e": _txt(node, "GrossTotalTCO2e"),
                "eu_ets_benchmark_tco2e_per_unit": _txt(node, "EUETSBenchmarkTCO2ePerUnit"),
                "free_allocation_deduction_tco2e": _txt(node, "FreeAllocationDeductionTCO2e"),
                "net_chargeable_before_art9_tco2e": _txt(node, "NetChargeableBeforeArt9TCO2e"),
                "origin_carbon_price_net_usd_per_tco2e": _txt(node, "OriginCarbonPriceNetUSDPerTCO2e"),
                "origin_carbon_price_net_eur_per_tco2e": _txt(node, "OriginCarbonPriceNetEURPerTCO2e"),
                "art9_origin_credit_tco2e": _txt(node, "Art9OriginCreditTCO2e"),
                "art9_origin_credit_usd": _txt(node, "Art9OriginCreditUSD"),
                "certificates_to_surrender": _txt(node, "CertificatesToSurrender"),
                "liability_eur": _txt(node, "LiabilityEUR"),
                "liability_usd": _txt(node, "LiabilityUSD"),
                "exemption_status": _txt(node, "ExemptionStatus"),
            }
        )

    tot_direct = _parse_finite_nonneg_decimal(
        _txt(tot_el, "GrossDirectTCO2e"), reasons, "INVALID_TOTALS_DECIMAL_IN_XML"
    )
    tot_indirect = _parse_finite_nonneg_decimal(
        _txt(tot_el, "GrossIndirectTCO2e"), reasons, "INVALID_TOTALS_DECIMAL_IN_XML"
    )
    tot_total = _parse_finite_nonneg_decimal(
        _txt(tot_el, "GrossTotalTCO2e"), reasons, "INVALID_TOTALS_DECIMAL_IN_XML"
    )
    tot_free = _parse_finite_nonneg_decimal(
        _txt(tot_el, "FreeAllocationDeductionTCO2e"), reasons, "INVALID_TOTALS_DECIMAL_IN_XML"
    )
    tot_net_before_art9 = _parse_finite_nonneg_decimal(
        _txt(tot_el, "NetChargeableBeforeArt9TCO2e"), reasons, "INVALID_TOTALS_DECIMAL_IN_XML"
    )
    tot_art9 = _parse_finite_nonneg_decimal(
        _txt(tot_el, "Art9OriginCreditTCO2e"), reasons, "INVALID_TOTALS_DECIMAL_IN_XML"
    )
    tot_certs = _parse_finite_nonneg_decimal(
        _txt(tot_el, "CertificatesToSurrender"), reasons, "INVALID_TOTALS_DECIMAL_IN_XML"
    )
    if tot_direct is not None and _q4(sum_direct) != _q4(tot_direct):
        reasons.append("TOTAL_GROSS_DIRECT_MISMATCH")
    if tot_indirect is not None and _q4(sum_indirect) != _q4(tot_indirect):
        reasons.append("TOTAL_GROSS_INDIRECT_MISMATCH")
    if tot_total is not None and _q4(sum_total) != _q4(tot_total):
        reasons.append("TOTAL_GROSS_TOTAL_MISMATCH")
    if tot_free is not None and _q4(sum_free) != _q4(tot_free):
        reasons.append("TOTAL_FREE_ALLOCATION_MISMATCH")
    if tot_net_before_art9 is not None and _q4(sum_net_before_art9) != _q4(tot_net_before_art9):
        reasons.append("TOTAL_NET_BEFORE_ART9_MISMATCH")
    if tot_art9 is not None and _q4(sum_art9) != _q4(tot_art9):
        reasons.append("TOTAL_ART9_CREDIT_MISMATCH")
    if tot_certs is not None and _q4(sum_certs) != _q4(tot_certs):
        reasons.append("TOTAL_CERTIFICATES_MISMATCH")
    tot_liab_eur = _parse_currency_amount(
        _txt(tot_el, "TotalLiabilityEUR"), "EUR", reasons, "INVALID_TOTALS_CURRENCY_IN_XML"
    )
    tot_liab_usd = _parse_currency_amount(
        _txt(tot_el, "TotalLiabilityUSD"), "USD", reasons, "INVALID_TOTALS_CURRENCY_IN_XML"
    )
    tot_art9_usd = _parse_currency_amount(
        _txt(tot_el, "Art9OriginCreditUSD"), "USD", reasons, "INVALID_TOTALS_CURRENCY_IN_XML"
    )
    if tot_liab_eur is not None and _q2(sum_liab_eur) != _q2(tot_liab_eur):
        reasons.append("TOTAL_LIABILITY_EUR_MISMATCH")
    if tot_liab_usd is not None and _q2(sum_liab_usd) != _q2(tot_liab_usd):
        reasons.append("TOTAL_LIABILITY_USD_MISMATCH")
    if tot_art9_usd is not None and _q2(sum_art9_usd) != _q2(tot_art9_usd):
        reasons.append("TOTAL_ART9_CREDIT_USD_MISMATCH")
    eori_xml = _txt(hdr_el, "ImporterEORI")
    if not eori_xml or not EORI_RE.fullmatch(eori_xml.upper()):
        reasons.append("INVALID_IMPORTER_EORI_IN_XML")
    ry_xml_raw = _txt(hdr_el, "ReportingYear")
    try:
        ry_xml_int = int(ry_xml_raw)
        if ry_xml_int < 2026:
            reasons.append("INVALID_REPORTING_YEAR_IN_XML")
    except ValueError:
        reasons.append("INVALID_REPORTING_YEAR_IN_XML")
    rd_xml = _txt(hdr_el, "ReportingDate")
    if not ISO_DATE_RE.fullmatch(rd_xml):
        reasons.append("INVALID_REPORTING_DATE_IN_XML")
    else:
        try:
            rd_xml_dt = date.fromisoformat(rd_xml)
            if rd_xml_dt.year < 2026:
                reasons.append("REPORTING_DATE_BEFORE_DEFINITIVE_PERIOD_2026_IN_XML")
        except ValueError:
            reasons.append("INVALID_CALENDAR_DATE_IN_XML")
    cert_price_xml = _parse_currency_amount(
        _txt(hdr_el, "CBAMCertificatePriceEUR"), "EUR", reasons, "INVALID_CERT_PRICE_IN_XML"
    )
    if cert_price_xml is not None and cert_price_xml <= Decimal("0"):
        reasons.append("NON_POSITIVE_CERT_PRICE_IN_XML")
    fx_xml = _parse_finite_nonneg_decimal(
        _txt(hdr_el, "EurToUsdRate"), reasons, "INVALID_EUR_TO_USD_RATE_IN_XML"
    )
    if fx_xml is not None and fx_xml <= Decimal("0"):
        reasons.append("NON_POSITIVE_EUR_TO_USD_RATE_IN_XML")
    cscf_xml = _parse_finite_nonneg_decimal(
        _txt(hdr_el, "CrossSectoralCorrectionFactor"), reasons, "INVALID_CSCF_IN_XML"
    )
    if cscf_xml is not None and (cscf_xml <= Decimal("0") or cscf_xml > Decimal("1")):
        reasons.append("INVALID_CSCF_RANGE_IN_XML")
    dm_raw = _txt(hdr_el, "MassDeMinimisExempt")
    if dm_raw not in ("true", "false"):
        reasons.append(f"INVALID_BOOL_IN_XML:MassDeMinimisExempt:{dm_raw}")
    nt_raw = _txt(hdr_el, "NonThresholdTaxableGoodsPresent")
    if nt_raw not in ("true", "false"):
        reasons.append(f"INVALID_BOOL_IN_XML:NonThresholdTaxableGoodsPresent:{nt_raw}")

    try:
        cons_count_int = int(_txt(tot_el, "ConsignmentCount"))
        if cons_count_int != len(consignment_nodes):
            reasons.append("TOTAL_CONSIGNMENT_COUNT_MISMATCH")
    except ValueError:
        reasons.append("INVALID_INT_FIELD_IN_XML")
        cons_count_int = -1

    receipt_sha = _txt(rec_el, "ReceiptSha256")
    if len(receipt_sha) != 64 or not all(ch in "0123456789abcdef" for ch in receipt_sha):
        reasons.append("INVALID_RECEIPT_SHA256_IN_XML")
    else:
        legal_basis = (
            [(el.text or "").strip() for el in legal_el.findall(f"{ns}Regulation")]
            if legal_el is not None
            else []
        )
        flags_el = hdr_el.find(f"{ns}AntiCircumventionFlags")
        flags = (
            [(el.text or "").strip() for el in flags_el.findall(f"{ns}Flag")]
            if flags_el is not None
            else []
        )
        try:
            rep_year_int = int(_txt(hdr_el, "ReportingYear"))
        except ValueError:
            reasons.append("INVALID_INT_FIELD_IN_XML")
            rep_year_int = -1

        reconstructed_decl: dict[str, Any] = {
            "schema": root.attrib.get("schemaVersion", ""),
            "xml_namespace": XML_NAMESPACE,
            "legal_basis": legal_basis,
            "header": {
                "declaration_id": _txt(hdr_el, "DeclarationId"),
                "importer_eori": _txt(hdr_el, "ImporterEORI"),
                "declarant_name": _txt(hdr_el, "DeclarantName"),
                "reporting_year": rep_year_int,
                "reporting_date": _txt(hdr_el, "ReportingDate"),
                "cbam_free_allocation_factor": _txt(hdr_el, "CBAMFreeAllocationFactor"),
                "cross_sectoral_correction_factor": _txt(hdr_el, "CrossSectoralCorrectionFactor"),
                "cbam_certificate_price_eur": _txt(hdr_el, "CBAMCertificatePriceEUR"),
                "eur_to_usd_rate": _txt(hdr_el, "EurToUsdRate"),
                "cumulative_mass_threshold_kg": _txt(hdr_el, "CumulativeMassThresholdKg"),
                "mass_de_minimis_threshold_kg": _txt(hdr_el, "MassDeMinimisThresholdKg"),
                "mass_de_minimis_exempt": _txt(hdr_el, "MassDeMinimisExempt") == "true",
                "non_threshold_taxable_goods_present": (
                    _txt(hdr_el, "NonThresholdTaxableGoodsPresent") == "true"
                ),
                "anti_circumvention_flags": flags,
                "currency_policy": _txt(hdr_el, "CurrencyPolicy"),
            },
            "consignments": reconstructed_consignments,
            "totals": {
                "consignment_count": cons_count_int,
                "gross_direct_tco2e": _txt(tot_el, "GrossDirectTCO2e"),
                "gross_indirect_tco2e": _txt(tot_el, "GrossIndirectTCO2e"),
                "gross_total_tco2e": _txt(tot_el, "GrossTotalTCO2e"),
                "free_allocation_deduction_tco2e": _txt(tot_el, "FreeAllocationDeductionTCO2e"),
                "net_chargeable_before_art9_tco2e": _txt(tot_el, "NetChargeableBeforeArt9TCO2e"),
                "art9_origin_credit_tco2e": _txt(tot_el, "Art9OriginCreditTCO2e"),
                "art9_origin_credit_usd": _txt(tot_el, "Art9OriginCreditUSD"),
                "certificates_to_surrender": _txt(tot_el, "CertificatesToSurrender"),
                "total_liability_eur": _txt(tot_el, "TotalLiabilityEUR"),
                "total_liability_usd": _txt(tot_el, "TotalLiabilityUSD"),
            },
        }
        reconstructed_sha = compute_canonical_sha256(reconstructed_decl)
        if reconstructed_sha != receipt_sha:
            reasons.append("XML_RECEIPT_SHA256_MISMATCH")

    xml_sha256 = hashlib.sha256(raw_xml_bytes).hexdigest()
    return {
        "verified": len(reasons) == 0,
        "reasons": reasons,
        "declaration_id": _txt(hdr_el, "DeclarationId"),
        "importer_eori": _txt(hdr_el, "ImporterEORI"),
        "reporting_year": _txt(hdr_el, "ReportingYear"),
        "mass_de_minimis_exempt": _txt(hdr_el, "MassDeMinimisExempt") == "true",
        "consignment_count": len(parsed_consignments),
        "consignments": parsed_consignments,
        "certificates_to_surrender": _txt(tot_el, "CertificatesToSurrender"),
        "total_liability_eur": _txt(tot_el, "TotalLiabilityEUR"),
        "total_liability_usd": _txt(tot_el, "TotalLiabilityUSD"),
        "receipt_sha256": receipt_sha,
        "xml_sha256": xml_sha256,
    }


def export_cbam_bundle(
    *,
    declaration_id: str,
    importer_eori: str,
    declarant_name: str,
    reporting_year: int,
    reporting_date: str,
    cbam_certificate_price_eur: Decimal | str | int | float,
    eur_to_usd_rate: Decimal | str | int | float,
    consignments: Sequence[Mapping[str, Any]],
    cross_sectoral_correction_factor: Decimal | str | int | float = Decimal("1.0000"),
) -> dict[str, Any]:
    """Generate validated JSON + XML declaration bundle with deterministic SHA-256 digests."""
    decl = build_cbam_declaration(
        declaration_id=declaration_id,
        importer_eori=importer_eori,
        declarant_name=declarant_name,
        reporting_year=reporting_year,
        reporting_date=reporting_date,
        cbam_certificate_price_eur=cbam_certificate_price_eur,
        eur_to_usd_rate=eur_to_usd_rate,
        consignments=consignments,
        cross_sectoral_correction_factor=cross_sectoral_correction_factor,
    )
    json_text = export_declaration_json(decl)
    xml_text = export_declaration_xml(decl)
    xml_check = parse_and_validate_xml(xml_text)
    if not xml_check["verified"]:
        raise CbamExportValidationError(f"XML_SELF_VALIDATION_FAILED:{xml_check['reasons']}")
    return {
        "declaration": decl,
        "json_text": json_text,
        "xml_text": xml_text,
        "receipt_sha256": decl["receipt_sha256"],
        "xml_sha256": xml_check["xml_sha256"],
    }


def _check_no_symlink_components(path_obj: Path) -> None:
    """Check every path prefix (before normalizing ..) for symlinks."""
    parts = path_obj.parts
    if not parts:
        return
    if path_obj.is_absolute():
        cur = Path(parts[0])
        rest = parts[1:]
    else:
        cur = Path(os.getcwd())
        rest = parts
    for part in rest:
        if part in ("", "."):
            continue
        if part == "..":
            cur = cur.parent
            continue
        cur = cur / part
        if cur.is_symlink():
            raise CbamExportValidationError(f"SYMLINK_REJECTED:{cur}")


def _resolve_safe_path(raw_path: str, anchor: Path | None) -> Path:
    """Validate path against control/NUL bytes, symlink attacks (including intermediate/.. dirs), and optional anchor jail."""
    if not isinstance(raw_path, str) or not raw_path or not raw_path.strip():
        raise CbamExportValidationError("EMPTY_PATH")
    _reject_chr36(raw_path, "path")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path):
        raise CbamExportValidationError("CONTROL_OR_NUL_CHAR_IN_PATH")
    raw = Path(raw_path)
    _check_no_symlink_components(raw)
    abs_unnormalized = Path(os.path.abspath(str(raw)))
    _check_no_symlink_components(abs_unnormalized)

    if anchor is not None:
        _check_no_symlink_components(anchor)
        anchor_real = anchor.resolve(strict=False)
        resolved = abs_unnormalized.resolve(strict=False)
        try:
            resolved.relative_to(anchor_real)
        except ValueError as exc:
            raise CbamExportValidationError(f"PATH_ESCAPES_ANCHOR:{raw_path}") from exc
        return resolved
    return abs_unnormalized.resolve(strict=False)


def _validate_max_bytes(max_bytes: int) -> int:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1 or max_bytes > MAX_IO_BYTES:
        raise CbamExportValidationError(f"INVALID_MAX_BYTES:{max_bytes}")
    return max_bytes


def _read_bytes_nofollow(path: Path, *, max_bytes: int | None = None) -> bytes:
    """Read raw bytes safely with O_NOFOLLOW, regular-file check, and bounded size cap."""
    limit = MAX_IO_BYTES if max_bytes is None else _validate_max_bytes(max_bytes)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise CbamExportValidationError(f"SYMLINK_REJECTED:{path}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise CbamExportValidationError(f"NON_REGULAR_FILE_REJECTED:{path}")
        if st.st_size > limit:
            raise CbamExportValidationError(f"FILE_TOO_LARGE:{st.st_size}>{limit}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(limit + 1)
        if len(raw) > limit:
            raise CbamExportValidationError(f"FILE_TOO_LARGE:>{limit}")
        return raw
    finally:
        if fd >= 0:
            os.close(fd)


def _read_text_nofollow(path: Path, *, max_bytes: int | None = None) -> str:
    """Read UTF-8 text safely with O_NOFOLLOW, regular-file check, NUL rejection, and size cap."""
    raw = _read_bytes_nofollow(path, max_bytes=max_bytes)
    if b"\x00" in raw:
        raise CbamExportValidationError("FORBIDDEN_NUL_BYTE_IN_TEXT_FILE")
    return raw.decode("utf-8")


def _write_text_nofollow(path: Path, text: str) -> None:
    """Write UTF-8 text atomically via O_NOFOLLOW exclusive temp file + fsync + os.replace."""
    try:
        lst = os.lstat(str(path))
        if stat.S_ISLNK(lst.st_mode):
            raise CbamExportValidationError(f"SYMLINK_REJECTED:{path}")
        if not stat.S_ISREG(lst.st_mode):
            raise CbamExportValidationError(f"NON_REGULAR_FILE_REJECTED:{path}")
    except FileNotFoundError:
        pass
    encoded = text.encode("utf-8")
    tmp_name = f".{path.name}.altech_{os.getpid()}_{hashlib.sha256(encoded).hexdigest()[:12]}.tmp"
    tmp_path = path.parent / tmp_name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(str(tmp_path), flags, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(encoded)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp_path), str(path))
    except OSError as exc:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        if exc.errno == errno.ELOOP:
            raise CbamExportValidationError(f"SYMLINK_REJECTED:{path}") from exc
        raise
    finally:
        if fd >= 0:
            os.close(fd)


def _sanitize_chr36(value: Any) -> str:
    return str(value).replace(chr(36), "[CHR36_REDACTED]")


def build_sarif_report(
    artifact_uri: str, verification: Mapping[str, Any], *, artifact_kind: str = "CBAM XML"
) -> dict[str, Any]:
    """Build a deterministic SARIF 2.1.0 report (zero chr(36)) from verification output."""
    safe_uri = _sanitize_chr36(artifact_uri)
    safe_kind = _sanitize_chr36(artifact_kind)
    reasons = list(verification.get("reasons", []))
    rules: list[dict[str, Any]] = []
    seen_rules: set[str] = set()
    results: list[dict[str, Any]] = []
    for reason in reasons:
        rule_id = _sanitize_chr36(reason)
        if rule_id not in seen_rules:
            seen_rules.add(rule_id)
            rules.append(
                {
                    "id": rule_id,
                    "shortDescription": {"text": f"AlTech CBAM verification failure: {rule_id}"},
                }
            )
        results.append(
            {
                "ruleId": rule_id,
                "level": "error",
                "message": {"text": f"{safe_kind} validation failed: {rule_id}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": safe_uri},
                        }
                    }
                ],
            }
        )
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "altech-cbam-cli",
                        "version": TOOL_VERSION,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    if _contains_chr36(sarif):
        raise CbamExportValidationError("FORBIDDEN_CHR36_IN_SARIF")
    return sarif


def _run_self_test() -> dict[str, Any]:
    sample = {
        "declaration_id": "ALTECH-2026-SELFTEST-01",
        "importer_eori": "DE123456789012345",
        "declarant_name": "AlTech SelfTest GmbH",
        "reporting_year": 2026,
        "reporting_date": "2026-12-04",
        "cbam_certificate_price_eur": "80.00",
        "eur_to_usd_rate": "1.1000",
        "consignments": [
            {
                "consignment_id": "STEEL-ST-100",
                "cn_code": "72081000",
                "origin_country": "TR",
                "quantity_units": "100",
                "direct_embedded_tco2e_per_unit": "1.8500",
                "indirect_embedded_tco2e_per_unit": "0.2500",
                "origin_carbon_price_paid_usd_per_tco2e": "11.00",
                "origin_carbon_rebate_usd_per_tco2e": "2.20",
            }
        ],
    }
    bundle = export_cbam_bundle(**sample)
    ok_xml = parse_and_validate_xml(bundle["xml_text"])
    ok_json = verify_declaration_json(bundle["json_text"])
    tampered = parse_and_validate_xml(
        bundle["xml_text"].replace("AlTech SelfTest GmbH", "Tampered Corp", 1)
    )
    xxe = parse_and_validate_xml('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><r/>')

    # Multi-consignment repeating-decimal Art. 9 rounding-drift check (v1.2.0 regression guard).
    drift_bundle = export_cbam_bundle(
        declaration_id="ALTECH-2026-SELFTEST-DRIFT",
        importer_eori="DE123456789012345",
        declarant_name="AlTech Drift Guard GmbH",
        reporting_year=2026,
        reporting_date="2026-12-04",
        cbam_certificate_price_eur="83.00",
        eur_to_usd_rate="1.0700",
        consignments=[
            {
                "consignment_id": f"DRIFT-{i}",
                "cn_code": "72081000",
                "origin_country": "TR",
                "quantity_units": "100",
                "direct_embedded_tco2e_per_unit": "1.8500",
                "indirect_embedded_tco2e_per_unit": "0.2500",
                "origin_carbon_price_paid_usd_per_tco2e": "10.00",
            }
            for i in range(1, 5)
        ],
    )
    ok_drift = parse_and_validate_xml(drift_bundle["xml_text"])["verified"]

    passed = (
        ok_xml["verified"] is True
        and ok_json["verified"] is True
        and ok_drift is True
        and tampered["verified"] is False
        and "XML_RECEIPT_SHA256_MISMATCH" in tampered["reasons"]
        and xxe["verified"] is False
        and xxe["reasons"] == ["FORBIDDEN_XML_DOCTYPE_OR_ENTITY"]
    )
    return {
        "ok": passed,
        "version": TOOL_VERSION,
        "schema": SCHEMA_VERSION,
        "receipt_sha256": bundle["receipt_sha256"],
        "xml_sha256": bundle["xml_sha256"],
        "checks": {
            "xml_roundtrip": ok_xml["verified"],
            "json_roundtrip": ok_json["verified"],
            "multi_consignment_rounding_drift_reconciled": ok_drift,
            "tamper_rejected": not tampered["verified"],
            "xxe_rejected": not xxe["verified"],
        },
    }


class _CliArgumentError(Exception):
    """Structured CLI argument parsing failure."""


class _HardenedArgumentParser(argparse.ArgumentParser):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)

    def error(self, message: str) -> None:  # type: ignore[override]
        raise _CliArgumentError(message)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for altech-cbam-cli (self-test | export | verify-xml | verify-json | quarterly-rollup | settle-2026 | allocate-2026 | verif-roi)."""
    parser = _HardenedArgumentParser(
        prog="altech-cbam-cli",
        description="AlTech EU CBAM 2026 Definitive Period XML/JSON exporter and verifier.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {TOOL_VERSION} (schema {SCHEMA_VERSION})",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        dest="self_test_flag",
        help="Run built-in deterministic security and round-trip checks.",
    )
    sub = parser.add_subparsers(dest="command", required=False, parser_class=_HardenedArgumentParser)

    sub.add_parser("self-test", help="Run built-in deterministic security and round-trip checks.")

    exp_p = sub.add_parser("export", help="Export CBAM XML/JSON bundle from a request JSON file.")
    exp_p.add_argument("--input", required=True, help="Input request JSON path.")
    exp_p.add_argument("--out-xml", required=True, help="Output XML path.")
    exp_p.add_argument("--out-json", default=None, help="Optional output JSON path.")
    exp_p.add_argument("--anchor", default=None, help="Optional anchor directory jail.")
    exp_p.add_argument("--max-bytes", type=int, default=None, help="Optional max input file size in bytes.")

    ver_p = sub.add_parser("verify-xml", help="Verify a CBAM XML declaration and optionally emit SARIF 2.1.0.")
    ver_p.add_argument("--input", required=True, help="Input CBAM XML path.")
    ver_p.add_argument("--sarif", default=None, help="Optional SARIF 2.1.0 output path.")
    ver_p.add_argument("--anchor", default=None, help="Optional anchor directory jail.")
    ver_p.add_argument("--max-bytes", type=int, default=None, help="Optional max input XML size in bytes.")

    vj_p = sub.add_parser("verify-json", help="Verify a CBAM JSON declaration and optionally emit SARIF 2.1.0.")
    vj_p.add_argument("--input", required=True, help="Input CBAM JSON path.")
    vj_p.add_argument("--sarif", default=None, help="Optional SARIF 2.1.0 output path.")
    vj_p.add_argument("--anchor", default=None, help="Optional anchor directory jail.")
    vj_p.add_argument("--max-bytes", type=int, default=None, help="Optional max input JSON size in bytes.")

    qr_p = sub.add_parser("quarterly-rollup", help="Compute Q1..Q4 annual rollup and 50%% certificate holdings.")
    qr_p.add_argument("--input", required=True, help="Input quarterly rollup request JSON path.")
    qr_p.add_argument("--out-json", default=None, help="Optional output rollup JSON path.")
    qr_p.add_argument("--anchor", default=None, help="Optional anchor directory jail.")
    qr_p.add_argument("--max-bytes", type=int, default=None, help="Optional max input JSON size in bytes.")

    s26_p = sub.add_parser("settle-2026", help="Compute 2026 Art. 21(1a) quarterly-average settlement, Art. 23 repurchase, Art. 24 cancellation & Art. 26 penalty.")
    s26_p.add_argument("--input", required=True, help="Input 2026 settlement request JSON path.")
    s26_p.add_argument("--out-json", default=None, help="Optional output settlement JSON path.")
    s26_p.add_argument("--anchor", default=None, help="Optional anchor directory jail.")
    s26_p.add_argument("--max-bytes", type=int, default=None, help="Optional max input JSON size in bytes.")

    a26_p = sub.add_parser("allocate-2026", help="Split a verified 2026 CBAM settlement USD liability across cost centers with Hamilton exact-Decimal conservation.")
    a26_p.add_argument("--input", required=True, help="Input 2026 allocation request JSON path.")
    a26_p.add_argument("--out-json", default=None, help="Optional output allocation JSON path.")
    a26_p.add_argument("--anchor", default=None, help="Optional anchor directory jail.")
    a26_p.add_argument("--max-bytes", type=int, default=None, help="Optional max input JSON size in bytes.")

    vr_p = sub.add_parser("verif-roi", help="Optimize 2026-2034 CBAM verification ROI, IR 2025/2621 + 2026/1740 default markups & 50-tonne Omnibus cliff.")
    vr_p.add_argument("--input", required=True, help="Input verification ROI portfolio JSON path.")
    vr_p.add_argument("--out-json", default=None, help="Optional output verification ROI JSON path.")
    vr_p.add_argument("--anchor", default=None, help="Optional anchor directory jail.")
    vr_p.add_argument("--max-bytes", type=int, default=None, help="Optional max input JSON size in bytes.")

    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except _CliArgumentError as exc:
        print(
            json.dumps(
                {"ok": False, "error": f"CLI_ARGUMENT_ERROR:{_sanitize_chr36(exc)}"},
                sort_keys=True,
                ensure_ascii=True,
            )
        )
        return 2
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 0
        return code

    if args.self_test_flag and args.command is not None:
        print(
            json.dumps(
                {"ok": False, "error": "CLI_ARGUMENT_ERROR:--self-test cannot be combined with subcommand"},
                sort_keys=True,
                ensure_ascii=True,
            )
        )
        return 2
    if not args.self_test_flag and args.command is None:
        print(
            json.dumps(
                {"ok": False, "error": "CLI_ARGUMENT_ERROR:the following arguments are required: command"},
                sort_keys=True,
                ensure_ascii=True,
            )
        )
        return 2
    if args.self_test_flag or args.command == "self-test":
        res = _run_self_test()
        rendered_st = json.dumps(res, sort_keys=True, ensure_ascii=True)
        if chr(36) in rendered_st:
            raise CbamExportValidationError("FORBIDDEN_CHR36_IN_SELFTEST_OUTPUT")
        print(rendered_st)
        return 0 if res["ok"] else 2

    try:
        anchor = _resolve_safe_path(args.anchor, None) if getattr(args, "anchor", None) else None
        max_b_arg = getattr(args, "max_bytes", None)
        eff_max_bytes = MAX_IO_BYTES if max_b_arg is None else _validate_max_bytes(max_b_arg)
        if args.command == "export":
            in_path = _resolve_safe_path(args.input, anchor)
            out_xml = _resolve_safe_path(args.out_xml, anchor)
            out_json = _resolve_safe_path(args.out_json, anchor) if args.out_json else None
            raw_req = _read_text_nofollow(in_path, max_bytes=eff_max_bytes)
            req_obj = _load_and_validate_request_json(raw_req)
            bundle = export_cbam_bundle(
                declaration_id=req_obj["declaration_id"],
                importer_eori=req_obj["importer_eori"],
                declarant_name=req_obj["declarant_name"],
                reporting_year=req_obj["reporting_year"],
                reporting_date=req_obj["reporting_date"],
                cbam_certificate_price_eur=req_obj["cbam_certificate_price_eur"],
                eur_to_usd_rate=req_obj["eur_to_usd_rate"],
                consignments=req_obj["consignments"],
                cross_sectoral_correction_factor=req_obj.get(
                    "cross_sectoral_correction_factor", Decimal("1.0000")
                ),
            )
            _write_text_nofollow(out_xml, bundle["xml_text"])
            if out_json is not None:
                _write_text_nofollow(out_json, bundle["json_text"])
            summary = {
                "ok": True,
                "receipt_sha256": bundle["receipt_sha256"],
                "xml_sha256": bundle["xml_sha256"],
                "out_xml": str(out_xml),
                "out_json": str(out_json) if out_json is not None else None,
            }
            print(json.dumps(summary, sort_keys=True, ensure_ascii=True))
            return 0

        if args.command == "verify-xml":
            in_path = _resolve_safe_path(args.input, anchor)
            sarif_path = _resolve_safe_path(args.sarif, anchor) if args.sarif else None
            xml_bytes = _read_bytes_nofollow(in_path, max_bytes=eff_max_bytes)
            ver = parse_and_validate_xml(xml_bytes, max_bytes=eff_max_bytes)
            if sarif_path is not None:
                sarif_doc = build_sarif_report(in_path.name, ver, artifact_kind="CBAM XML")
                sarif_text = json.dumps(sarif_doc, sort_keys=True, indent=2, ensure_ascii=True)
                if chr(36) in sarif_text:
                    raise CbamExportValidationError("FORBIDDEN_CHR36_IN_SARIF_OUTPUT")
                _write_text_nofollow(sarif_path, sarif_text)
            print(json.dumps(ver, sort_keys=True, ensure_ascii=True))
            return 0 if ver["verified"] else 2

        if args.command == "verify-json":
            in_path = _resolve_safe_path(args.input, anchor)
            sarif_path = _resolve_safe_path(args.sarif, anchor) if args.sarif else None
            json_text = _read_text_nofollow(in_path, max_bytes=eff_max_bytes)
            ver = verify_declaration_json(json_text)
            if sarif_path is not None:
                sarif_doc = build_sarif_report(in_path.name, ver, artifact_kind="CBAM JSON")
                sarif_text = json.dumps(sarif_doc, sort_keys=True, indent=2, ensure_ascii=True)
                if chr(36) in sarif_text:
                    raise CbamExportValidationError("FORBIDDEN_CHR36_IN_SARIF_OUTPUT")
                _write_text_nofollow(sarif_path, sarif_text)
            print(json.dumps(ver, sort_keys=True, ensure_ascii=True))
            return 0 if ver["verified"] else 2

        if args.command == "quarterly-rollup":
            from altech_cbam_quarterly_rollup import compute_annual_quarterly_rollup

            in_path = _resolve_safe_path(args.input, anchor)
            out_json = _resolve_safe_path(args.out_json, anchor) if args.out_json else None
            raw_req = _read_text_nofollow(in_path, max_bytes=eff_max_bytes)
            req_obj = _load_and_validate_request_json(raw_req)
            rollup = compute_annual_quarterly_rollup(
                importer_eori=req_obj["importer_eori"],
                declarant_name=req_obj["declarant_name"],
                reporting_year=req_obj["reporting_year"],
                cbam_certificate_price_eur=req_obj["cbam_certificate_price_eur"],
                eur_to_usd_rate=req_obj["eur_to_usd_rate"],
                quarterly_batches=req_obj["quarterly_batches"],
                cross_sectoral_correction_factor=req_obj.get(
                    "cross_sectoral_correction_factor", Decimal("1.0000")
                ),
            )
            rendered = json.dumps(rollup, sort_keys=True, indent=2, ensure_ascii=True)
            if chr(36) in rendered:
                raise CbamExportValidationError("FORBIDDEN_CHR36_IN_ROLLUP_OUTPUT")
            if out_json is not None:
                _write_text_nofollow(out_json, rendered)
            print(rendered)
            return 0

        if args.command == "settle-2026":
            from altech_cbam_2026_settlement_engine import compute_2026_cbam_settlement

            in_path = _resolve_safe_path(args.input, anchor)
            out_json = _resolve_safe_path(args.out_json, anchor) if args.out_json else None
            raw_req = _read_text_nofollow(in_path, max_bytes=eff_max_bytes)
            req_obj = _load_and_validate_request_json(raw_req)
            settlement = compute_2026_cbam_settlement(
                importer_eori=req_obj["importer_eori"],
                declarant_name=req_obj["declarant_name"],
                reporting_year=req_obj["reporting_year"],
                quarterly_certificate_prices_eur=req_obj["quarterly_certificate_prices_eur"],
                eur_to_usd_rate=req_obj["eur_to_usd_rate"],
                quarterly_batches=req_obj["quarterly_batches"],
                purchased_certificates_total=req_obj["purchased_certificates_total"],
                surrendered_certificates_by_sep30=req_obj.get("surrendered_certificates_by_sep30"),
                contested_dispute_certificates=req_obj.get("contested_dispute_certificates", 0),
                hicp_penalty_index_factor=req_obj.get("hicp_penalty_index_factor", Decimal("1.2800")),
                cross_sectoral_correction_factor=req_obj.get(
                    "cross_sectoral_correction_factor", Decimal("1.0000")
                ),
            )
            rendered = json.dumps(settlement, sort_keys=True, indent=2, ensure_ascii=True)
            if chr(36) in rendered:
                raise CbamExportValidationError("FORBIDDEN_CHR36_IN_SETTLEMENT_OUTPUT")
            if out_json is not None:
                _write_text_nofollow(out_json, rendered)
            print(rendered)
            return 0

        if args.command == "allocate-2026":
            from altech_cbam_payout_allocator import allocate_cbam_settlement_liability_usd

            in_path = _resolve_safe_path(args.input, anchor)
            out_json = _resolve_safe_path(args.out_json, anchor) if args.out_json else None
            raw_req = _read_text_nofollow(in_path, max_bytes=eff_max_bytes)
            req_obj = _load_and_validate_request_json(raw_req)
            raw_weights = req_obj.get("cost_center_weights")
            if not isinstance(raw_weights, Mapping) or not raw_weights:
                raise CbamExportValidationError("COST_CENTER_WEIGHTS_MUST_BE_NONEMPTY_MAPPING")
            parsed_weights = {
                str(k): _require_decimal(v, f"cost_center_weight_{k}", allow_zero=False)
                for k, v in raw_weights.items()
            }
            quantum_dec = _require_decimal(
                req_obj.get("quantum", "0.01"), "quantum", allow_zero=False
            )
            alloc = allocate_cbam_settlement_liability_usd(
                req_obj["settlement_result"],
                parsed_weights,
                liability_field=str(
                    req_obj.get("liability_field", "art21_quarterly_weighted_liability_usd")
                ),
                quantum=quantum_dec,
            )
            rendered = json.dumps(alloc, sort_keys=True, indent=2, ensure_ascii=True)
            if chr(36) in rendered:
                raise CbamExportValidationError("FORBIDDEN_CHR36_IN_ALLOCATION_OUTPUT")
            if out_json is not None:
                _write_text_nofollow(out_json, rendered)
            print(rendered)
            return 0
        if args.command == "verif-roi":
            from altech_cbam_2026_verification_roi_engine import (
                InstallationCase,
                optimize_verification_portfolio,
            )

            in_path = _resolve_safe_path(args.input, anchor)
            out_json = _resolve_safe_path(args.out_json, anchor) if args.out_json else None
            raw_req = _read_text_nofollow(in_path, max_bytes=eff_max_bytes)
            req_obj = _load_and_validate_request_json(raw_req)
            raw_inst = req_obj.get("installations")
            if not isinstance(raw_inst, list) or not raw_inst:
                raise CbamExportValidationError("INSTALLATIONS_MUST_BE_NONEMPTY_LIST")
            cases = [
                InstallationCase(
                    installation_id=str(item["installation_id"]),
                    sector=str(item["sector"]),
                    annual_tonnes=_require_decimal(item["annual_tonnes"], "annual_tonnes", allow_zero=False),
                    actual_tco2e_per_t=_require_decimal(item["actual_tco2e_per_t"], "actual_tco2e_per_t", allow_zero=True),
                    base_default_tco2e_per_t=_require_decimal(item["base_default_tco2e_per_t"], "base_default_tco2e_per_t", allow_zero=True),
                    cbam_benchmark_tco2e_per_t=_require_decimal(item["cbam_benchmark_tco2e_per_t"], "cbam_benchmark_tco2e_per_t", allow_zero=True),
                    verification_fee_usd=_require_decimal(item["verification_fee_usd"], "verification_fee_usd", allow_zero=True),
                    origin_carbon_price_eur_per_tco2e=_require_decimal(
                        item.get("origin_carbon_price_eur_per_tco2e", "0.00"),
                        "origin_carbon_price_eur_per_tco2e",
                        allow_zero=True,
                    ),
                )
                for item in raw_inst
            ]
            roi_out = optimize_verification_portfolio(
                cases,
                year=req_obj["year"],
                ets_price_eur=_require_decimal(req_obj["ets_price_eur"], "ets_price_eur", allow_zero=False),
                eur_to_usd=_require_decimal(req_obj["eur_to_usd"], "eur_to_usd", allow_zero=False),
                verification_budget_usd=_require_decimal(req_obj["verification_budget_usd"], "verification_budget_usd", allow_zero=True),
            )
            rendered = json.dumps(roi_out, sort_keys=True, indent=2, ensure_ascii=True)
            if chr(36) in rendered:
                raise CbamExportValidationError("FORBIDDEN_CHR36_IN_VERIF_ROI_OUTPUT")
            if out_json is not None:
                _write_text_nofollow(out_json, rendered)
            print(rendered)
            return 0
    except KeyError as exc:
        missing_key = exc.args[0] if exc.args else str(exc)
        print(
            json.dumps(
                {"ok": False, "error": f"MISSING_REQUIRED_FIELD:{_sanitize_chr36(missing_key)}"},
                sort_keys=True,
                ensure_ascii=True,
            )
        )
        return 1
    except (CbamExportValidationError, OSError, TypeError, AttributeError, ValueError, json.JSONDecodeError) as exc:
        err_out = json.dumps({"ok": False, "error": _sanitize_chr36(exc)}, sort_keys=True, ensure_ascii=True)
        if chr(36) in err_out:
            err_out = err_out.replace(chr(36), "[CHR36_REDACTED]")
        print(err_out)
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())

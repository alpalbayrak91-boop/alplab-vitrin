#!/usr/bin/env python3
"""Red-team security hardening tests for tahtalab_eudr_2025_2650_engine v1.1.1 (TL2650-SEC-01..08)."""

from __future__ import annotations

from datetime import date
from decimal import Decimal
from pathlib import Path
import sys
import unittest

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import tahtalab_eudr_2025_2650_engine as eng


class TestTahtaLab20252650SecurityHardening(unittest.TestCase):
    def _profile(self, **overrides) -> eng.UndertakingProfile:
        base = dict(
            operator_name="Tahta Lab Kastamonu Craft",
            country_of_establishment="TR",
            established_on=date(2022, 5, 10),
            is_primary_producer=True,
            balance_sheet_usd=Decimal("320000.0000"),
            net_turnover_usd=Decimal("680000.0000"),
            avg_employees=8,
        )
        base.update(overrides)
        return eng.UndertakingProfile(**base)

    def _decl(self, **overrides) -> eng.SimplifiedDeclarationInput:
        base = dict(
            operator_address="Organize Sanayi 14, Kastamonu, TR",
            crosses_eu_border=True,
            operator_eori="DE123456789012345",
            hs_code="4419.11",
            product_description="Solid beech wood tableware",
            trade_name="Tahta Lab Beech",
            country_of_production="TR",
            annual_quantity=Decimal("4500.0000"),
            quantity_unit="kg",
            quantity_deviation_pct=Decimal("15.0000"),
            annex3_due_diligence_confirmed=True,
            postal_address_of_plots="Daday Parsel 42, 37800 Kastamonu, TR",
        )
        base.update(overrides)
        return eng.SimplifiedDeclarationInput(**base)

    def _downstream(self, **overrides) -> eng.DownstreamChainAuditInput:
        base = dict(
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
            upstream_ref_id="TL-EUDR-SD-V1-ABCDEF012345",
            upstream_ref_type="SIMPLIFIED_DECL_ID",
        )
        base.update(overrides)
        return eng.DownstreamChainAuditInput(**base)

    def test_sec01_nan_infinity_and_exponent_dos_rejected(self) -> None:
        for bad in (Decimal("NaN"), Decimal("Infinity"), Decimal("-Infinity"), Decimal("1e999999")):
            with self.assertRaises(eng.Eudr20252650Error):
                eng.classify_undertaking_size(self._profile(balance_sheet_usd=bad))
            with self.assertRaises(eng.Eudr20252650Error):
                eng.classify_undertaking_size(self._profile(eur_to_usd_rate=bad))
            with self.assertRaises(eng.Eudr20252650Error):
                eng.audit_downstream_and_transitional_compliance(self._downstream(mixed_unknown_origin_m3=bad))
            with self.assertRaises(eng.Eudr20252650Error):
                eng.evaluate_art4a_simplified_declaration(self._profile(), self._decl(annual_quantity=bad))
            with self.assertRaises(eng.Eudr20252650Error):
                eng.evaluate_art4a_simplified_declaration(self._profile(), self._decl(quantity_deviation_pct=bad))

    def test_sec02_bool_as_int_and_truthy_string_flags_rejected(self) -> None:
        with self.assertRaises(eng.Eudr20252650Error):
            eng.classify_undertaking_size(self._profile(avg_employees=True))  # type: ignore[arg-type]
        with self.assertRaises(eng.Eudr20252650Error):
            eng.classify_undertaking_size(self._profile(is_primary_producer="true"))  # type: ignore[arg-type]
        res = eng.evaluate_art4a_simplified_declaration(
            self._profile(), self._decl(annex3_due_diligence_confirmed="yes")  # type: ignore[arg-type]
        )
        self.assertFalse(res["eligible_for_art4a_simplified_declaration"])
        self.assertIn("ANNEX3_INVALID_BOOLEAN_FLAG", res["violations"])
        with self.assertRaises(eng.Eudr20252650Error):
            eng.audit_downstream_and_transitional_compliance(
                self._downstream(physical_segregation_verified="false")  # type: ignore[arg-type]
            )

    def test_sec03_xml_whitespace_xxe_pi_ctrl_surrogate_smuggle_and_non_hex_sha_rejected(self) -> None:
        for payload in (
            '<?xml version="1.0"?><! DOCTYPE x><SimplifiedDeclaration/>',
            '<?xml version="1.0"?><?xml-stylesheet type="text/xsl" href="evil.xsl"?><SimplifiedDeclaration/>',
            '<?xml version="1.0"?><?evil pi?><SimplifiedDeclaration/>',
            '<?xml version="1.0"?><SimplifiedDeclaration>\x07</SimplifiedDeclaration>',
            '<?xml version="1.0"?><SimplifiedDeclaration>\ud800</SimplifiedDeclaration>',
        ):
            v = eng.verify_simplified_declaration_xml(payload)
            self.assertFalse(v["valid"], payload)

        forged_xml = (
            '<?xml version="1.0"?>'
            '<SimplifiedDeclaration schemaVersion="TAHTALAB-EUDR-SD-V1" '
            'declarationIdentifier="TL-EUDR-SD-V1-ZZZZZZZZZZZZ" '
            'sha256="zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz">'
            '<AnnexIIIConfirmation/>'
            '</SimplifiedDeclaration>'
        )
        v_hex = eng.verify_simplified_declaration_xml(forged_xml)
        self.assertFalse(v_hex["valid"])
        self.assertIn("INVALID_DECLARATION_ID_OR_SHA256", v_hex["reasons"])
        self.assertIn("XML_EMPTY_ANNEX3_CONFIRMATION", v_hex["reasons"])

    def test_sec04_non_ascii_iso2_and_hs_digits_rejected(self) -> None:
        for bad_cc in ("ÖÜ", "ΑΒ", "T1", "TUR", ""):
            with self.assertRaises(eng.Eudr20252650Error):
                eng.classify_country_risk_2025_1093(bad_cc)
        res_hs = eng.evaluate_art4a_simplified_declaration(
            self._profile(), self._decl(hs_code="٤٤١٩.١١")
        )
        self.assertFalse(res_hs["eligible_for_art4a_simplified_declaration"])
        self.assertIn("ANNEX3_HS_CODE_NOT_IN_EUDR_WOOD_SCOPE", res_hs["violations"])

    def test_sec05_invalid_previous_declared_quantity_fails_closed(self) -> None:
        for bad_prev in (Decimal("-10"), Decimal("0")):
            res = eng.evaluate_art4a_simplified_declaration(
                self._profile(), self._decl(previous_declared_quantity=bad_prev)
            )
            self.assertFalse(res["eligible_for_art4a_simplified_declaration"])
            self.assertIn("ANNEX3_INVALID_PREVIOUS_QUANTITY", res["violations"])
        with self.assertRaises(eng.Eudr20252650Error):
            eng.evaluate_art4a_simplified_declaration(
                self._profile(), self._decl(previous_declared_quantity=Decimal("NaN"))
            )

    def test_sec06_chronological_inversion_in_downstream_audit_rejected(self) -> None:
        res = eng.audit_downstream_and_transitional_compliance(
            self._downstream(
                harvest_date=date(2028, 1, 1),
                market_placement_date=date(2027, 7, 10),
                receipt_date=date(2027, 7, 10),
            )
        )
        self.assertFalse(res["passed"])
        self.assertIn("EUDR_CHRONOLOGY_INVERSION", res["violations"])
        self.assertIn("HARVEST_AFTER_MARKET_PLACEMENT_DATE", res["violations"])
        self.assertIn("HARVEST_AFTER_RECEIPT_DATE", res["violations"])

    def test_sec07_eori_and_country_of_establishment_strictly_validated(self) -> None:
        with self.assertRaises(eng.Eudr20252650Error):
            eng.classify_undertaking_size(self._profile(country_of_establishment="99"))
        res = eng.evaluate_art4a_simplified_declaration(
            self._profile(), self._decl(operator_eori="1234567890")
        )
        self.assertFalse(res["eligible_for_art4a_simplified_declaration"])
        self.assertIn("ANNEX3_EORI_REQUIRED_FOR_BORDER_CROSSING", res["violations"])

    def test_sec08_zero_chr36_in_hardened_files(self) -> None:
        for p in (SRC_DIR / "tahtalab_eudr_2025_2650_engine.py", Path(__file__)):
            self.assertEqual(p.read_text(encoding="utf-8").count(chr(36)), 0)


if __name__ == "__main__":
    unittest.main()

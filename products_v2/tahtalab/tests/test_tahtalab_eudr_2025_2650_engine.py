#!/usr/bin/env python3
"""Adversarial & conformance test suite for Tahta Lab EUDR Reg. (EU) 2025/2650 & 2025/1093 Engine (v1.1.0)."""

from __future__ import annotations

from datetime import date
from decimal import Decimal
import json
from pathlib import Path
import subprocess
import sys
import unittest

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import tahtalab_eudr_2025_2650_engine as eng


class TestTahtaLabEudr20252650Engine(unittest.TestCase):
    def _base_profile(self, **overrides) -> eng.UndertakingProfile:
        data = dict(
            operator_name="Tahta Lab Kastamonu Craft",
            country_of_establishment="TR",
            established_on=date(2022, 5, 10),
            is_primary_producer=True,
            balance_sheet_usd=Decimal("320000.0000"),
            net_turnover_usd=Decimal("680000.0000"),
            avg_employees=8,
        )
        data.update(overrides)
        return eng.UndertakingProfile(**data)

    def _base_decl(self, **overrides) -> eng.SimplifiedDeclarationInput:
        data = dict(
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
        data.update(overrides)
        return eng.SimplifiedDeclarationInput(**data)

    def test_01_country_risk_2025_1093_tiers_and_turkiye_low_risk(self) -> None:
        tr = eng.classify_country_risk_2025_1093("tr")
        self.assertEqual(tr["risk_tier"], "low")
        self.assertEqual(tr["min_operator_check_pct"], "1.0000")
        self.assertTrue(tr["art13_simplified_dd_eligible"])

        de = eng.classify_country_risk_2025_1093("DE")
        self.assertEqual(de["risk_tier"], "low")

        br = eng.classify_country_risk_2025_1093("BR")
        self.assertEqual(br["risk_tier"], "standard")
        self.assertEqual(br["min_operator_check_pct"], "3.0000")
        self.assertFalse(br["art13_simplified_dd_eligible"])

        for high_cc in ("BY", "KP", "MM", "RU"):
            hi = eng.classify_country_risk_2025_1093(high_cc)
            self.assertEqual(hi["risk_tier"], "high")
            self.assertEqual(hi["min_operator_check_pct"], "9.0000")
            self.assertEqual(hi["min_volume_check_pct"], "9.0000")

    def test_02_art4a_simplified_declaration_pass_and_xml_roundtrip(self) -> None:
        res = eng.evaluate_art4a_simplified_declaration(self._base_profile(), self._base_decl())
        self.assertTrue(res["eligible_for_art4a_simplified_declaration"])
        self.assertEqual(res["decision"], "PASS_SIMPLIFIED_DECLARATION_ISSUED")
        self.assertEqual(res["applicable_deadline"], "2027-06-30")
        self.assertTrue(res["declaration_identifier"].startswith("TL-EUDR-SD-V1-"))

        xml_out = eng.export_simplified_declaration_xml(res)
        check = eng.verify_simplified_declaration_xml(xml_out)
        self.assertTrue(check["valid"])
        self.assertEqual(check["declaration_identifier"], res["declaration_identifier"])

        tampered = xml_out.replace(res["declaration_identifier"], "TL-EUDR-SD-V1-FFFFFFFFFFFF")
        bad = eng.verify_simplified_declaration_xml(tampered)
        self.assertFalse(bad["valid"])
        self.assertIn("DECLARATION_ID_SHA256_MISMATCH", bad["reasons"])

    def test_03_art4a_rejects_trader_standard_risk_and_large_undertaking(self) -> None:
        res = eng.evaluate_art4a_simplified_declaration(
            self._base_profile(
                is_primary_producer=False,
                balance_sheet_usd=Decimal("40000000.0000"),
                net_turnover_usd=Decimal("80000000.0000"),
                avg_employees=350,
            ),
            self._base_decl(country_of_production="BR", annex3_due_diligence_confirmed=False),
        )
        self.assertFalse(res["eligible_for_art4a_simplified_declaration"])
        self.assertIsNone(res["declaration_identifier"])
        for code in (
            "ART4A_NOT_PRIMARY_PRODUCER",
            "ART4A_NOT_MICRO_OR_SMALL",
            "ART4A_COUNTRY_NOT_LOW_RISK",
            "ANNEX3_CONFIRMATION_MISSING",
        ):
            self.assertIn(code, res["violations"])

    def test_04_art38_3_post_2024_establishment_loses_micro_small_deferral(self) -> None:
        res = eng.evaluate_art4a_simplified_declaration(
            self._base_profile(established_on=date(2025, 2, 1)),
            self._base_decl(hs_code="4419.11"),
        )
        self.assertTrue(res["eligible_for_art4a_simplified_declaration"])
        self.assertEqual(res["applicable_deadline"], "2026-12-30")
        self.assertEqual(
            res["deadline_rule"], "ART38_3_POST_2024_ESTABLISHMENT_NO_DEFERRAL_2026_12_30"
        )

    def test_05_art4a_3_material_change_update_trigger(self) -> None:
        res = eng.evaluate_art4a_simplified_declaration(
            self._base_profile(),
            self._base_decl(
                annual_quantity=Decimal("6000.0000"),
                previous_declared_quantity=Decimal("4500.0000"),
                quantity_deviation_pct=Decimal("15.0000"),
                material_plot_change=True,
            ),
        )
        self.assertTrue(res["art4a_3_update_required"])
        self.assertIn("ART4A_3_MATERIAL_PLOT_CHANGE", res["art4a_3_update_reasons"])
        self.assertIn(
            "ART4A_3_ANNUAL_QUANTITY_EXCEEDS_DECLARED_DEVIATION",
            res["art4a_3_update_reasons"],
        )

    def test_06_downstream_first_vs_subsequent_non_sme_and_retention(self) -> None:
        res_fail = eng.audit_downstream_and_transitional_compliance(
            eng.DownstreamChainAuditInput(
                entity_name="EuroWood Wholesale AG",
                role="first_downstream_trader",
                size_tier="large",
                traces_nt_registered=False,
                hs_code="9403.60",
                harvest_date=date(2026, 1, 15),
                market_placement_date=date(2027, 2, 1),
                receipt_date=date(2028, 2, 29),
                physical_segregation_verified=False,
                mixed_unknown_origin_m3=Decimal("1.5000"),
                eu_annual_turnover_usd=Decimal("12500000.0000"),
                upstream_ref_id=None,
                upstream_ref_type=None,
            )
        )
        self.assertFalse(res_fail["passed"])
        self.assertFalse(res_fail["own_dds_filing_required"])
        self.assertEqual(res_fail["five_year_retention_until"], "2033-02-28")
        self.assertEqual(res_fail["art25_min_statutory_max_fine_usd"], "500000.0000 USD")
        for code in (
            "ART5_FIRST_DOWNSTREAM_MISSING_UPSTREAM_REF",
            "ART5_NON_SME_TRACES_NT_REGISTRATION_REQUIRED",
            "EUDR_PHYSICAL_SEGREGATION_VIOLATED",
        ):
            self.assertIn(code, res_fail["violations"])

    def test_07_art4_5_substantiated_concern_lockout_and_art1_2_pre_2023_matrix(self) -> None:
        res_concern = eng.audit_downstream_and_transitional_compliance(
            eng.DownstreamChainAuditInput(
                entity_name="Nordic Retail GmbH",
                role="subsequent_downstream_trader",
                size_tier="small",
                traces_nt_registered=False,
                hs_code="4419.11",
                harvest_date=date(2022, 10, 1),
                market_placement_date=date(2027, 5, 1),
                receipt_date=date(2027, 5, 1),
                physical_segregation_verified=True,
                mixed_unknown_origin_m3=Decimal("0.0000"),
                eu_annual_turnover_usd=Decimal("800000.0000"),
                substantiated_concern_raised=True,
                competent_authority_notified=False,
                downstream_buyers_notified=False,
            )
        )
        self.assertEqual(
            res_concern["transitional_regime"],
            "ART1_2_PERMANENTLY_OUT_OF_SCOPE_PRE_2023_NON_EUTR",
        )
        self.assertFalse(res_concern["passed"])
        self.assertIn("ART4_5_SUBSTANTIATED_CONCERN_HOLD", res_concern["violations"])
        self.assertIn("ART4_5_COMPETENT_AUTHORITY_NOTIFICATION_MISSING", res_concern["violations"])
        self.assertIn("ART4_5_DOWNSTREAM_BUYER_NOTIFICATION_MISSING", res_concern["violations"])

    def test_08_xml_xxe_rejected_and_cli_zero_chr36(self) -> None:
        xxe = (
            '<?xml version="1.0"?>'
            '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            '<SimplifiedDeclaration schemaVersion="TAHTALAB-EUDR-SD-V1">&xxe;</SimplifiedDeclaration>'
        )
        res_xxe = eng.verify_simplified_declaration_xml(xxe)
        self.assertFalse(res_xxe["valid"])
        self.assertIn("XML_SECURITY_XXE_REJECTED", res_xxe["reasons"])

        script = SRC_DIR / "tahtalab_eudr_2025_2650_engine.py"
        proc = subprocess.run(
            [sys.executable, str(script), "--self-test"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertTrue(parsed["self_test_passed"])
        self.assertEqual(parsed["tr_risk_tier_2025_1093"], "low")

        for path in (script, Path(__file__)):
            txt = path.read_text(encoding="utf-8")
            self.assertEqual(txt.count(chr(36)), 0, f"chr(36) found in {path}")


if __name__ == "__main__":
    unittest.main()

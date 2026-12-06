#!/usr/bin/env python3
"""Red-team security hardening test suite for Tahta Lab v1.2.0 (TAHTA-SEC-01..08).

Covers:
  - TAHTA-SEC-01: Plot-ID aliasing and cross-species overlapping-cluster yield laundering.
  - TAHTA-SEC-02: Negative/zero/NaN/Infinity claimed volume and turnover fail-closed checks.
  - TAHTA-SEC-03: Duplicate lot_id overwrite, out-of-range WGS84 coordinates, and bowtie self-intersection.
  - TAHTA-SEC-04: CLI strict bool parsing, duplicate JSON key rejection, symlink/O_NOFOLLOW rejection, python -O.
  - TAHTA-SEC-05: Non-finite Decimal (NaN/Infinity) and bool-as-int bypasses in 2025/2650 engine.
  - TAHTA-SEC-06: Annex III XML forgery (non-hex SHA-256, empty/missing nodes, smuggled children/attrs/PI).
  - TAHTA-SEC-07: Unicode ISO country spoofing, dirty HS-code injection, establishment country, chronology inversion.
  - TAHTA-SEC-08: KURAL-3 chr(36) fail-closed enforcement and python -O CLI verification.
"""

from __future__ import annotations

from datetime import date
from decimal import Decimal
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import tahtalab_eudr_2025_2650_engine as eng
import tahtalab_eudr_batch_yield_overlap_auditor as batch

RING_BOLU_A = (
    (Decimal("31.600000"), Decimal("40.730000")),
    (Decimal("31.603740"), Decimal("40.730000")),
    (Decimal("31.603740"), Decimal("40.732840")),
    (Decimal("31.600000"), Decimal("40.732840")),
    (Decimal("31.600000"), Decimal("40.730000")),
)

RING_BOLU_SHIFTED = (
    (Decimal("31.601000"), Decimal("40.730500")),
    (Decimal("31.604740"), Decimal("40.730500")),
    (Decimal("31.604740"), Decimal("40.733340")),
    (Decimal("31.601000"), Decimal("40.733340")),
    (Decimal("31.601000"), Decimal("40.730500")),
)

RING_BOWTIE = (
    (Decimal("31.600000"), Decimal("40.730000")),
    (Decimal("31.603000"), Decimal("40.733000")),
    (Decimal("31.603000"), Decimal("40.730000")),
    (Decimal("31.600000"), Decimal("40.733000")),
    (Decimal("31.600000"), Decimal("40.730000")),
)


class TestTahtaLabV120SecurityHardening(unittest.TestCase):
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

    def test_sec01_plot_id_aliasing_and_cross_species_overlap_blocked(self) -> None:
        # Same ~10 ha polygon aliased under PLOT-A and PLOT-B: 80 + 80 = 160 m3 > ~85 m3 cap
        lots_alias = [
            batch.TimberLot("L1", "PLOT-A", 2026, "PINUS_NIGRA", Decimal("80.0000"), True, "PHYSICAL_SEGREGATION", RING_BOLU_A),
            batch.TimberLot("L2", "PLOT-B", 2026, "PINUS_NIGRA", Decimal("80.0000"), True, "PHYSICAL_SEGREGATION", RING_BOLU_A),
        ]
        res_alias = batch.audit_eudr_timber_batch(lots_alias)
        self.assertTrue(res_alias["batch_blocked"])
        self.assertIn("TAHTA-EUDR-BATCH-002", {v["rule_id"] for v in res_alias["violations"]})

        # Shifted overlapping polygon with different species on ~14 ha union: 80/119 + 80/154 > 1.0
        lots_shifted = [
            batch.TimberLot("L3", "PLOT-C", 2026, "PINUS_NIGRA", Decimal("80.0000"), True, "PHYSICAL_SEGREGATION", RING_BOLU_A),
            batch.TimberLot("L4", "PLOT-D", 2026, "FAGUS_ORIENTALIS", Decimal("105.0000"), True, "PHYSICAL_SEGREGATION", RING_BOLU_SHIFTED),
        ]
        res_shifted = batch.audit_eudr_timber_batch(lots_shifted)
        self.assertTrue(res_shifted["batch_blocked"])
        self.assertIn("TAHTA-EUDR-BATCH-002", {v["rule_id"] for v in res_shifted["violations"]})

    def test_sec02_negative_zero_and_non_finite_volume_and_turnover_blocked(self) -> None:
        # Negative volume offset attack must be blocked and must NOT offset positive lot
        lots_neg = [
            batch.TimberLot("L1", "PLOT-A", 2026, "PINUS_NIGRA", Decimal("500.0000"), True, "PHYSICAL_SEGREGATION", RING_BOLU_A),
            batch.TimberLot("L2", "PLOT-A", 2026, "PINUS_NIGRA", Decimal("-450.0000"), True, "PHYSICAL_SEGREGATION", RING_BOLU_A),
        ]
        res_neg = batch.audit_eudr_timber_batch(lots_neg)
        self.assertTrue(res_neg["batch_blocked"])
        rules = {v["rule_id"] for v in res_neg["violations"]}
        self.assertIn("TAHTA-EUDR-BATCH-004", rules)
        self.assertIn("TAHTA-EUDR-BATCH-002", rules)

        # NaN volume must not crash or bypass
        lots_nan = [
            batch.TimberLot("L-NAN", "PLOT-A", 2026, "PINUS_NIGRA", Decimal("NaN"), True, "PHYSICAL_SEGREGATION", RING_BOLU_A),
        ]
        res_nan = batch.audit_eudr_timber_batch(lots_nan)
        self.assertTrue(res_nan["batch_blocked"])

        # Negative or NaN turnover must raise ValueError fail-closed
        for bad_turnover in (Decimal("-1.0000"), Decimal("NaN"), Decimal("Infinity")):
            with self.assertRaises(ValueError):
                batch.audit_eudr_timber_batch([], operator_eu_annual_turnover_usd=bad_turnover)

    def test_sec03_duplicate_lot_id_wgs84_bounds_and_bowtie_rejected(self) -> None:
        # Duplicate lot_id
        lots_dup = [
            batch.TimberLot("L-DUP", "PLOT-A", 2026, "PINUS_NIGRA", Decimal("10.0000"), True, "PHYSICAL_SEGREGATION", RING_BOLU_A),
            batch.TimberLot("L-DUP", "PLOT-A", 2026, "PINUS_NIGRA", Decimal("10.0000"), True, "PHYSICAL_SEGREGATION", RING_BOLU_A),
        ]
        res_dup = batch.audit_eudr_timber_batch(lots_dup)
        self.assertTrue(res_dup["batch_blocked"])
        self.assertTrue(any("Duplicate lot_id" in v["message"] for v in res_dup["violations"]))

        # Out-of-range WGS84 coordinates
        bad_ring = (
            (Decimal("999.0"), Decimal("95.0")),
            (Decimal("999.1"), Decimal("95.0")),
            (Decimal("999.1"), Decimal("95.1")),
            (Decimal("999.0"), Decimal("95.1")),
            (Decimal("999.0"), Decimal("95.0")),
        )
        res_coord = batch.audit_eudr_timber_batch([
            batch.TimberLot("L-COORD", "PLOT-X", 2026, "PINUS_NIGRA", Decimal("10.0000"), True, "PHYSICAL_SEGREGATION", bad_ring),
        ])
        self.assertTrue(res_coord["batch_blocked"])

        # Self-intersecting bowtie polygon
        res_bowtie = batch.audit_eudr_timber_batch([
            batch.TimberLot("L-BOW", "PLOT-Y", 2026, "PINUS_NIGRA", Decimal("10.0000"), True, "PHYSICAL_SEGREGATION", RING_BOWTIE),
        ])
        self.assertTrue(res_bowtie["batch_blocked"])
        self.assertTrue(any("self-intersecting" in v["message"] for v in res_bowtie["violations"]))

    def test_sec04_cli_strict_bool_duplicate_json_key_and_symlink_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            # 1) String "false" for deforestation_free_2020 must raise ValueError (never bool("false") == True)
            p_strbool = Path(tmpdir) / "strbool.json"
            p_strbool.write_text(json.dumps({
                "lots": [{
                    "lot_id": "L1", "plot_id": "P1", "harvest_year": 2026,
                    "species_code": "PINUS_NIGRA", "claimed_volume_m3": "10.0",
                    "deforestation_free_2020": "false", "segregation_mode": "PHYSICAL_SEGREGATION",
                    "ring": [[str(x), str(y)] for x, y in RING_BOLU_A],
                }]
            }), encoding="utf-8")
            with self.assertRaises(ValueError):
                batch.main(["--input", str(p_strbool)])

            # 2) Duplicate JSON keys must be rejected
            p_dupkey = Path(tmpdir) / "dupkey.json"
            p_dupkey.write_text('{"lots": [], "lots": []}', encoding="utf-8")
            with self.assertRaises(ValueError):
                batch.main(["--input", str(p_dupkey)])

            # 3) Symlink must be rejected via O_NOFOLLOW
            p_target = Path(tmpdir) / "target.json"
            p_target.write_text('{"lots": []}', encoding="utf-8")
            p_link = Path(tmpdir) / "link.json"
            os.symlink(p_target, p_link)
            with self.assertRaises(OSError):
                batch.main(["--input", str(p_link)])

    def test_sec05_non_finite_decimal_and_bool_int_rejected_in_2025_2650_engine(self) -> None:
        with self.assertRaises(eng.Eudr20252650Error):
            eng.classify_undertaking_size(self._base_profile(balance_sheet_usd=Decimal("NaN")))
        with self.assertRaises(eng.Eudr20252650Error):
            eng.classify_undertaking_size(self._base_profile(eur_to_usd_rate=Decimal("Infinity")))
        with self.assertRaises(eng.Eudr20252650Error):
            eng.classify_undertaking_size(self._base_profile(avg_employees=True))  # type: ignore[arg-type]
        with self.assertRaises(eng.Eudr20252650Error):
            eng.evaluate_art4a_simplified_declaration(self._base_profile(), self._base_decl(annual_quantity=Decimal("NaN")))
        with self.assertRaises(eng.Eudr20252650Error):
            eng.audit_downstream_and_transitional_compliance(
                eng.DownstreamChainAuditInput(
                    entity_name="Test",
                    role="subsequent_downstream_trader",
                    size_tier="small",
                    traces_nt_registered=False,
                    hs_code="4419.11",
                    harvest_date=date(2026, 1, 1),
                    market_placement_date=date(2027, 1, 1),
                    receipt_date=date(2027, 1, 1),
                    physical_segregation_verified=True,
                    mixed_unknown_origin_m3=Decimal("NaN"),
                    eu_annual_turnover_usd=Decimal("1000000.0000"),
                )
            )

    def test_sec06_forged_empty_and_smuggled_annex3_xml_rejected(self) -> None:
        # Forged empty XML with non-hex sha256
        forged = (
            '<SimplifiedDeclaration schemaVersion="TAHTALAB-EUDR-SD-V1" '
            'declarationIdentifier="TL-EUDR-SD-V1-ZZZZZZZZZZZZ" '
            'sha256="' + ('z' * 64) + '"><AnnexIIIConfirmation/></SimplifiedDeclaration>'
        )
        res_forged = eng.verify_simplified_declaration_xml(forged)
        self.assertFalse(res_forged["valid"])
        self.assertIn("INVALID_DECLARATION_ID_OR_SHA256", res_forged["reasons"])
        self.assertIn("XML_EMPTY_ANNEX3_CONFIRMATION", res_forged["reasons"])

        # Smuggled child element on otherwise valid XML
        valid_res = eng.evaluate_art4a_simplified_declaration(self._base_profile(), self._base_decl())
        valid_xml = eng.export_simplified_declaration_xml(valid_res)
        smuggled_xml = valid_xml.replace("</SimplifiedDeclaration>", "<SmuggledBypass>1</SmuggledBypass></SimplifiedDeclaration>")
        res_smuggled = eng.verify_simplified_declaration_xml(smuggled_xml)
        self.assertFalse(res_smuggled["valid"])
        self.assertIn("XML_SMUGGLED_CHILD:SimplifiedDeclaration:SmuggledBypass", res_smuggled["reasons"])

        # Processing instruction smuggling
        pi_xml = valid_xml.replace("</SimplifiedDeclaration>", "<?evil payload?></SimplifiedDeclaration>")
        res_pi = eng.verify_simplified_declaration_xml(pi_xml)
        self.assertFalse(res_pi["valid"])
        self.assertIn("XML_PROCESSING_INSTRUCTION_REJECTED", res_pi["reasons"])

    def test_sec07_unicode_iso_dirty_hs_and_chronology_inversion_rejected(self) -> None:
        for bad_cc in ("αβ", "İİ", "12", "TUR"):
            with self.assertRaises(eng.Eudr20252650Error):
                eng.classify_country_risk_2025_1093(bad_cc)

        # Invalid country_of_establishment
        with self.assertRaises(eng.Eudr20252650Error):
            eng.classify_undertaking_size(self._base_profile(country_of_establishment="99"))

        # Dirty HS code injection
        res_hs = eng.evaluate_art4a_simplified_declaration(
            self._base_profile(), self._base_decl(hs_code="abc4419; DROP TABLE")
        )
        self.assertFalse(res_hs["eligible_for_art4a_simplified_declaration"])
        self.assertIn("ANNEX3_HS_CODE_NOT_IN_EUDR_WOOD_SCOPE", res_hs["violations"])

        # Chronology inversion (harvest_date > market_placement_date)
        res_chrono = eng.audit_downstream_and_transitional_compliance(
            eng.DownstreamChainAuditInput(
                entity_name="Chrono Test",
                role="subsequent_downstream_trader",
                size_tier="small",
                traces_nt_registered=False,
                hs_code="4419.11",
                harvest_date=date(2027, 8, 1),
                market_placement_date=date(2027, 1, 1),
                receipt_date=date(2027, 2, 1),
                physical_segregation_verified=True,
                mixed_unknown_origin_m3=Decimal("0.0000"),
                eu_annual_turnover_usd=Decimal("500000.0000"),
            )
        )
        self.assertFalse(res_chrono["passed"])
        self.assertIn("EUDR_CHRONOLOGY_INVERSION", res_chrono["violations"])

    def test_sec08_chr36_fail_closed_and_python_dash_O_cli(self) -> None:
        # ASCII-36 in operator_name must fail closed in evaluate_art4a_simplified_declaration
        with self.assertRaises(eng.Eudr20252650Error):
            eng.evaluate_art4a_simplified_declaration(
                self._base_profile(operator_name="Bad " + chr(36) + " Corp"),
                self._base_decl(),
            )

        # Both CLIs must pass under python -O (no assert-dependent checks)
        for script_name in ("tahtalab_eudr_2025_2650_engine.py", "tahtalab_eudr_batch_yield_overlap_auditor.py"):
            script_path = SRC_DIR / script_name
            proc = subprocess.run(
                [sys.executable, "-O", str(script_path), "--self-test"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.count(chr(36)), 0)
            self.assertEqual(script_path.read_text(encoding="utf-8").count(chr(36)), 0)
        self.assertEqual(Path(__file__).read_text(encoding="utf-8").count(chr(36)), 0)


if __name__ == "__main__":
    unittest.main()

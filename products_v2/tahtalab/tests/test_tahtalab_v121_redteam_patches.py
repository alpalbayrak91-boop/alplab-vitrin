"""Adversarial regression tests for TahtaLab v1.2.1 red-team patches (TL-RT-01..06)."""

from __future__ import annotations

from datetime import date
from decimal import Decimal
import json
import pathlib
import sys
import tempfile
import unittest

SRC_DIR = pathlib.Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import tahtalab_eudr_batch_yield_overlap_auditor as tl_batch  # type: ignore
import tahtalab_eudr_2025_2650_engine as tl_2650  # type: ignore


_VALID_RING = (
    (Decimal("31.600000"), Decimal("40.730000")),
    (Decimal("31.603740"), Decimal("40.730000")),
    (Decimal("31.603740"), Decimal("40.732840")),
    (Decimal("31.600000"), Decimal("40.732840")),
    (Decimal("31.600000"), Decimal("40.730000")),
)


class TestTahtaLabRedTeamPatches(unittest.TestCase):
    def test_tl_rt_01_empty_batch_locks_out_fail_closed(self) -> None:
        res = tl_batch.audit_eudr_timber_batch([])
        self.assertTrue(res["batch_blocked"])
        self.assertEqual(res["violation_count"], 1)
        self.assertEqual(res["violations"][0]["rule_id"], "TAHTA-EUDR-BATCH-004")
        self.assertIn(res["violations"][0]["lot_id"], {"EMPTY_BATCH", "BATCH_EMPTY"})

    def test_tl_rt_02_whitespace_dup_lot_id_and_blank_plot_species_locked(self) -> None:
        lots = [
            tl_batch.TimberLot("LOT-1", "PLOT-1", 2026, "FAGUS_ORIENTALIS", Decimal("10"), True, "PHYSICAL_SEGREGATION", _VALID_RING),
            tl_batch.TimberLot("LOT-1 ", "PLOT-1", 2026, "FAGUS_ORIENTALIS", Decimal("10"), True, "PHYSICAL_SEGREGATION", _VALID_RING),
            tl_batch.TimberLot("LOT-2", "   ", 2026, "FAGUS_ORIENTALIS", Decimal("10"), True, "PHYSICAL_SEGREGATION", _VALID_RING),
            tl_batch.TimberLot("LOT-3", "PLOT-3", 2026, "   ", Decimal("10"), True, "PHYSICAL_SEGREGATION", _VALID_RING),
        ]
        res = tl_batch.audit_eudr_timber_batch(lots)
        self.assertTrue(res["batch_blocked"])
        self.assertGreaterEqual(res["violation_count"], 3)
        self.assertNotIn(chr(36), json.dumps(res))

    def test_tl_rt_02_chr36_in_plot_id_locked_without_crash(self) -> None:
        bad_plot = "PLOT-" + chr(36) + "99"
        lots = [
            tl_batch.TimberLot("LOT-X", bad_plot, 2026, "FAGUS_ORIENTALIS", Decimal("10"), True, "PHYSICAL_SEGREGATION", _VALID_RING),
        ]
        res = tl_batch.audit_eudr_timber_batch(lots)
        self.assertTrue(res["batch_blocked"])
        self.assertNotIn(chr(36), json.dumps(res))

    def test_tl_rt_03_exponent_dos_and_cli_none_string_rejected(self) -> None:
        with self.assertRaises(ValueError):
            tl_batch._parse_strict_decimal("1e1000000", "claimed_volume_m3")
        with tempfile.TemporaryDirectory() as td:
            bad_json = pathlib.Path(td) / "bad.json"
            bad_json.write_text(
                json.dumps({
                    "lots": [{
                        "lot_id": None,
                        "plot_id": "PLOT-1",
                        "harvest_year": 2026,
                        "species_code": "FAGUS_ORIENTALIS",
                        "claimed_volume_m3": "10.0",
                        "deforestation_free_2020": True,
                        "segregation_mode": "PHYSICAL_SEGREGATION",
                        "ring": [[31.6, 40.73], [31.60374, 40.73], [31.60374, 40.73284], [31.6, 40.73284], [31.6, 40.73]],
                    }]
                }),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                tl_batch.main(["--input", str(bad_json)])

    def test_tl_rt_04_sarif_artifact_uri_sanitized_and_zero_chr36(self) -> None:
        res = tl_batch.audit_eudr_timber_batch([])
        dirty_uri = "file:///../../etc/passwd" + chr(36) + "\x00"
        sarif = tl_batch.build_batch_sarif_report(res, artifact_uri=dirty_uri)
        uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertNotIn("..", uri)
        self.assertNotIn("://", uri)
        self.assertNotIn(chr(36), json.dumps(sarif))

    def test_tl_rt_05_stripped_xml_and_invalid_asof_rejected(self) -> None:
        fake_sha = "a" * 64
        stripped = (
            f'<SimplifiedDeclaration schemaVersion="TAHTALAB-EUDR-SD-V1" asOf="NOT-A-DATE" '
            f'declarationIdentifier="TL-EUDR-SD-V1-AAAAAAAAAAAA" sha256="{fake_sha}">'
            f'<AnnexIIIConfirmation>ok</AnnexIIIConfirmation></SimplifiedDeclaration>'
        )
        v = tl_2650.verify_simplified_declaration_xml(stripped)
        self.assertFalse(v["valid"])
        self.assertIn("INVALID_OR_MISSING_AS_OF_DATE", v["reasons"])
        self.assertIn("MISSING_REQUIRED_NODE:PrimaryOperator", v["reasons"])
        self.assertIn("MISSING_REQUIRED_NODE:Product", v["reasons"])
        self.assertIn("MISSING_REQUIRED_NODE:ProductionLocation", v["reasons"])

    def test_tl_rt_06_blank_entity_name_and_negative_plot_area_rejected(self) -> None:
        chain_res = tl_2650.audit_downstream_and_transitional_compliance(
            tl_2650.DownstreamChainAuditInput(
                entity_name="   ",
                role="subsequent_downstream_trader",
                size_tier="small",
                traces_nt_registered=False,
                hs_code="4419.11",
                harvest_date=date(2026, 3, 1),
                market_placement_date=date(2026, 4, 1),
                receipt_date=date(2026, 4, 1),
                physical_segregation_verified=True,
                mixed_unknown_origin_m3=Decimal("0"),
                eu_annual_turnover_usd=Decimal("100000"),
            )
        )
        self.assertFalse(chain_res["passed"])
        self.assertIn("DOWNSTREAM_MISSING_ENTITY_NAME", chain_res["violations"])

        profile = tl_2650.UndertakingProfile(
            operator_name="Tahta Lab Craft",
            country_of_establishment="TR",
            established_on=date(2022, 1, 1),
            is_primary_producer=True,
            balance_sheet_usd=Decimal("100000"),
            net_turnover_usd=Decimal("200000"),
            avg_employees=5,
        )
        decl = tl_2650.SimplifiedDeclarationInput(
            operator_address="Organize Sanayi Bolgesi 14, Kastamonu, TR",
            crosses_eu_border=False,
            hs_code="4419.11",
            product_description="Beech wood cutting board",
            trade_name="Tahta Lab Board",
            country_of_production="TR",
            annual_quantity=Decimal("100"),
            quantity_unit="kg",
            quantity_deviation_pct=Decimal("10"),
            annex3_due_diligence_confirmed=True,
            postal_address_of_plots="Daday Parsel 42, Kastamonu, TR",
            declared_plot_area_ha=Decimal("-2.5"),
        )
        sd_res = tl_2650.evaluate_art4a_simplified_declaration(profile, decl)
        self.assertFalse(sd_res["eligible_for_art4a_simplified_declaration"])
        self.assertIn("ANNEX3_INVALID_DECLARED_PLOT_AREA_HA", sd_res["violations"])


if __name__ == "__main__":
    unittest.main()

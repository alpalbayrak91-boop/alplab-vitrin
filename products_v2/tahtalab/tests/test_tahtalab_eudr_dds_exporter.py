#!/usr/bin/env python3
"""Adversarial & conformance test suite for products_v2/tahtalab (EUDR DDS Exporter v1.0.0).

Covers positive reference paths plus negative counterexamples:
  - RFC 7946 Sec. 3.1.6 CCW outer ring & CW hole ring enforcement
  - Bowtie self-intersection, unclosed ring, <6 decimals, >4.0 ha Point lockout
  - Chain-of-Custody (CoC) mass-balance inflation rejection
  - Regulation (EU) 2025/2650 EUTR-legacy micro/small 2026-12-30 vs non-EUTR 2027-06-30
  - XXE / DOCTYPE / ENTITY / tampered receipt XML verification lockout
  - SARIF 2.1.0 structured error reporting, CLI exit codes, and zero ASCII-36 check
"""

from __future__ import annotations

from datetime import date
from decimal import Decimal
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import tahtalab_eudr_dds_exporter as mod


class TestTahtaLabEudrDdsExporter(unittest.TestCase):
    def test_01_reference_bundle_passes_and_receipt_is_deterministic(self) -> None:
        b1 = mod.build_dds_bundle("DE123456789012345", "Tahta Lab", mod.build_reference_sample_lots())
        b2 = mod.build_dds_bundle("DE123456789012345", "Tahta Lab", mod.build_reference_sample_lots())
        self.assertTrue(b1["overall_passed"])
        self.assertEqual(b1["lot_count"], 2)
        self.assertEqual(b1["passed_lot_count"], 2)
        self.assertEqual(b1["total_compliance_cost_usd"], "195.0000 USD")
        self.assertEqual(b1["canonical_sha256"], b2["canonical_sha256"])
        self.assertTrue(b1["canonical_receipt"].startswith("TL-EUDR-DDS-V1-"))
        self.assertEqual(b1["lots"][0]["geojson_validation"]["winding_order"], "CCW")

    def test_02_adversarial_cw_outer_ring_rejected_per_rfc7946(self) -> None:
        cw_poly = {
            "type": "Polygon",
            "coordinates": [[
                ["31.608000", "40.735000"],
                ["31.608000", "40.737113"],
                ["31.610786", "40.737113"],
                ["31.610786", "40.735000"],
                ["31.608000", "40.735000"],
            ]],
        }
        res = mod.validate_rfc7946_traces_geometry(cw_poly, Decimal("5.5000"))
        self.assertFalse(res["valid"])
        self.assertEqual(res["winding_order"], "CW")
        self.assertIn("POLYGON_OUTER_RING_NOT_CCW", res["violations"])

    def test_03_adversarial_ccw_hole_ring_rejected_and_cw_hole_accepted(self) -> None:
        outer_ccw = [
            ["31.608000", "40.735000"],
            ["31.610786", "40.735000"],
            ["31.610786", "40.737113"],
            ["31.608000", "40.737113"],
            ["31.608000", "40.735000"],
        ]
        bad_hole_ccw = [
            ["31.609000", "40.735500"],
            ["31.609700", "40.735500"],
            ["31.609700", "40.736200"],
            ["31.609000", "40.736200"],
            ["31.609000", "40.735500"],
        ]
        res_bad = mod.validate_rfc7946_traces_geometry(
            {"type": "Polygon", "coordinates": [outer_ccw, bad_hole_ccw]}, Decimal("5.0000")
        )
        self.assertFalse(res_bad["valid"])
        self.assertIn("POLYGON_HOLE_RING_NOT_CW", res_bad["violations"])

        good_hole_cw = list(reversed(bad_hole_ccw))
        res_good = mod.validate_rfc7946_traces_geometry(
            {"type": "Polygon", "coordinates": [outer_ccw, good_hole_cw]}, Decimal("5.0000")
        )
        self.assertTrue(res_good["valid"])

    def test_04_adversarial_bowtie_self_intersection_rejected(self) -> None:
        bowtie = {
            "type": "Polygon",
            "coordinates": [[
                ["31.608000", "40.735000"],
                ["31.610786", "40.737113"],
                ["31.610786", "40.735000"],
                ["31.608000", "40.737113"],
                ["31.608000", "40.735000"],
            ]],
        }
        res = mod.validate_rfc7946_traces_geometry(bowtie, Decimal("5.0000"))
        self.assertFalse(res["valid"])
        self.assertIn("POLYGON_RING_SELF_INTERSECTING", res["violations"])

    def test_05_adversarial_point_over_4ha_and_low_precision_rejected(self) -> None:
        res = mod.validate_rfc7946_traces_geometry(
            {"type": "Point", "coordinates": ["31.6080", "40.7350"]},
            Decimal("4.5000"),
        )
        self.assertFalse(res["valid"])
        self.assertIn("EUDR_ART2_28_POLYGON_REQUIRED_OVER_4HA", res["violations"])
        self.assertIn("EUDR_COORD_PRECISION_BELOW_6_DECIMALS", res["violations"])

    def test_06_adversarial_coc_mass_balance_laundering_rejected(self) -> None:
        res = mod.audit_coc_mass_balance(Decimal("10.0000"), Decimal("8.6000"), Decimal("0.1500"))
        self.assertFalse(res["passed"])
        self.assertEqual(res["max_allowed_output_m3"], "8.5000")
        self.assertIn("COC_MASS_BALANCE_EXCEEDED", res["violations"])

    def test_07_deadline_rule_eutr_legacy_vs_non_eutr_micro_small(self) -> None:
        lot_eutr = mod.build_reference_sample_lots()[1]
        rep_eutr = mod.evaluate_dds_lot(lot_eutr)
        self.assertEqual(rep_eutr["applicable_deadline"], "2026-12-30")
        self.assertEqual(rep_eutr["deadline_rule"], "REG2025_2650_EUTR_TIMBER_NO_SME_DELAY_2026_12_30")

        lot_non_eutr = mod.DdsTimberLot(
            lot_id="TL-DDS-2026-TABLEWARE-03",
            hs_code="4419.11",
            scientific_name="Fagus sylvatica",
            country_of_production="DE",
            harvest_date=date(2026, 3, 1),
            market_placement_date=date(2026, 12, 30),
            operator_tier="micro_small",
            supply_chain_role="first_operator",
            country_risk_tier="low",
            deforestation_free_verified=True,
            legally_produced_verified=True,
            declared_plot_area_ha=Decimal("1.5000"),
            upstream_verified_input_m3=Decimal("4.0000"),
            downstream_output_m3=Decimal("3.2000"),
            process_yield_loss_ratio=Decimal("0.1500"),
            compliance_cost_usd=Decimal("45.0000"),
            postal_address_fallback="Holzweg 12, 80331 Munich, DE",
        )
        rep_non_eutr = mod.evaluate_dds_lot(lot_non_eutr)
        self.assertEqual(rep_non_eutr["decision"], "PASS_DDS_READY")
        self.assertEqual(rep_non_eutr["applicable_deadline"], "2027-06-30")
        self.assertEqual(rep_non_eutr["deadline_rule"], "REG2025_2650_MICRO_SMALL_NON_EUTR_2027_06_30")

    def test_08_adversarial_xml_xxe_and_receipt_tampering_rejected(self) -> None:
        xxe_payload = (
            '<?xml version="1.0"?>'
            '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            '<DueDiligenceStatement schemaVersion="TAHTALAB-EUDR-DDS-V1">&xxe;</DueDiligenceStatement>'
        )
        res_xxe = mod.verify_dds_xml(xxe_payload)
        self.assertFalse(res_xxe["valid"])
        self.assertIn("XML_SECURITY_XXE_REJECTED", res_xxe["reasons"])

        bundle = mod.build_dds_bundle("DE123456789012345", "Tahta Lab", mod.build_reference_sample_lots())
        xml_ok = mod.export_dds_xml(bundle)
        self.assertTrue(mod.verify_dds_xml(xml_ok)["valid"])

        tampered = xml_ok.replace(bundle["canonical_receipt"], "TL-EUDR-DDS-V1-000000000000")
        res_tamper = mod.verify_dds_xml(tampered)
        self.assertFalse(res_tamper["valid"])
        self.assertIn("RECEIPT_SHA256_MISMATCH", res_tamper["reasons"])

    def test_09_sarif_210_reports_violations_on_failing_batch(self) -> None:
        bad_lot = mod.DdsTimberLot(
            lot_id="TL-BAD-01",
            hs_code="4407.92",
            scientific_name="Fagus sylvatica",
            country_of_production="TR",
            harvest_date=date(2026, 4, 1),
            market_placement_date=date(2026, 12, 30),
            operator_tier="large_medium",
            supply_chain_role="first_operator",
            country_risk_tier="standard",
            deforestation_free_verified=False,
            legally_produced_verified=True,
            declared_plot_area_ha=Decimal("5.0000"),
            upstream_verified_input_m3=Decimal("5.0000"),
            downstream_output_m3=Decimal("5.0000"),
            process_yield_loss_ratio=Decimal("0.1000"),
            compliance_cost_usd=Decimal("50.0000"),
            geojson_geometry=None,
        )
        bundle = mod.build_dds_bundle("DE123456789012345", "Tahta Lab", [bad_lot, bad_lot])
        self.assertFalse(bundle["overall_passed"])
        self.assertIn("DUPLICATE_LOT_ID", bundle["batch_violations"])
        sarif = mod.export_sarif_report(bundle)
        self.assertEqual(sarif["version"], "2.1.0")
        rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
        self.assertIn("DUPLICATE_LOT_ID", rule_ids)
        self.assertIn("EUDR_ART3A_DEFORESTATION_FREE_UNVERIFIED", rule_ids)
        self.assertIn("EUDR_ART9_1D_MISSING_GEOJSON", rule_ids)
        self.assertIn("COC_MASS_BALANCE_EXCEEDED", rule_ids)
        self.assertEqual(json.dumps(sarif).count(chr(36)), 0)

    def test_10_cli_self_test_and_verify_xml_roundtrip(self) -> None:
        script = SRC_DIR / "tahtalab_eudr_dds_exporter.py"
        proc = subprocess.run(
            [sys.executable, str(script), "--self-test"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["self_test_passed"])

        proc_xml = subprocess.run(
            [sys.executable, str(script), "--export-sample", "--format", "xml"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_xml.returncode, 0, proc_xml.stderr)
        with tempfile.TemporaryDirectory() as td:
            xp = Path(td) / "sample_dds.xml"
            xp.write_text(proc_xml.stdout, encoding="utf-8")
            proc_v = subprocess.run(
                [sys.executable, str(script), "--verify-xml", str(xp)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_v.returncode, 0, proc_v.stderr)
            v_out = json.loads(proc_v.stdout)
            self.assertTrue(v_out["valid"])

    def test_11_package_hygiene_zero_chr36_and_no_frozen_terms(self) -> None:
        pkg_root = Path(__file__).resolve().parent.parent
        forbidden_a = "Plaka" + "Kes"
        forbidden_b = "dist_konu9_" + "pages"
        for rel in (
            "pyproject.toml",
            "README.md",
            "src/tahtalab_eudr_dds_exporter.py",
            "tests/test_tahtalab_eudr_dds_exporter.py",
        ):
            txt = (pkg_root / rel).read_text(encoding="utf-8")
            self.assertEqual(txt.count(chr(36)), 0, f"chr(36) found in {rel}")
            self.assertNotIn(forbidden_a, txt, f"Frozen term found in {rel}")
            self.assertNotIn(forbidden_b, txt, f"Frozen term found in {rel}")


if __name__ == "__main__":
    unittest.main()

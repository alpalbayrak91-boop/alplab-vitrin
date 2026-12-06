#!/usr/bin/env python3
"""Adversarial RFC 7946 Section 3.1.6 / 3.1.9 & TRACES NT MultiPolygon topology tests for Tahta Lab EUDR."""

from __future__ import annotations

from datetime import date
from decimal import Decimal
from pathlib import Path
import sys
import unittest

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import tahtalab_eudr_dds_exporter as mod


def _ccw_rect(x0: str, y0: str, x1: str, y1: str) -> list[list[str]]:
    return [[x0, y0], [x1, y0], [x1, y1], [x0, y1], [x0, y0]]


def _cw_rect(x0: str, y0: str, x1: str, y1: str) -> list[list[str]]:
    return [[x0, y0], [x0, y1], [x1, y1], [x1, y0], [x0, y0]]


class TestTahtaLabEudrTopologyHardening(unittest.TestCase):
    def setUp(self) -> None:
        self.outer = _ccw_rect("32.100000", "41.200000", "32.105000", "41.205000")

    def test_01_disjoint_hole_outside_exterior_rejected(self) -> None:
        hole_outside = _cw_rect("32.200000", "41.200000", "32.201000", "41.201000")
        res = mod.validate_rfc7946_traces_geometry(
            {"type": "Polygon", "coordinates": [self.outer, hole_outside]},
            declared_area_ha=Decimal("22.0000"),
        )
        self.assertFalse(res["valid"])
        self.assertIn("POLYGON_HOLE_OUTSIDE_EXTERIOR", res["violations"])

    def test_02_hole_crossing_exterior_boundary_rejected(self) -> None:
        hole_straddle = _cw_rect("32.104000", "41.201000", "32.106000", "41.203000")
        res = mod.validate_rfc7946_traces_geometry(
            {"type": "Polygon", "coordinates": [self.outer, hole_straddle]},
            declared_area_ha=Decimal("20.0000"),
        )
        self.assertFalse(res["valid"])
        self.assertIn("POLYGON_HOLE_INTERSECTS_EXTERIOR", res["violations"])
        self.assertIn("POLYGON_HOLE_OUTSIDE_EXTERIOR", res["violations"])

    def test_03_overlapping_interior_holes_rejected(self) -> None:
        h1 = _cw_rect("32.101000", "41.201000", "32.103000", "41.203000")
        h2 = _cw_rect("32.102000", "41.201000", "32.104000", "41.203000")
        res = mod.validate_rfc7946_traces_geometry(
            {"type": "Polygon", "coordinates": [self.outer, h1, h2]},
            declared_area_ha=Decimal("16.0000"),
        )
        self.assertFalse(res["valid"])
        self.assertIn("POLYGON_HOLES_OVERLAP", res["violations"])

    def test_04_nested_hole_inside_hole_rejected(self) -> None:
        h_big = _cw_rect("32.101000", "41.201000", "32.104000", "41.204000")
        h_small = _cw_rect("32.102000", "41.202000", "32.103000", "41.203000")
        res = mod.validate_rfc7946_traces_geometry(
            {"type": "Polygon", "coordinates": [self.outer, h_big, h_small]},
            declared_area_ha=Decimal("14.0000"),
        )
        self.assertFalse(res["valid"])
        self.assertIn("POLYGON_HOLES_OVERLAP", res["violations"])

    def test_05_antimeridian_crossing_rejected_even_when_planar_ccw(self) -> None:
        # Reversed so naive planar shoelace would be positive, attempting to bypass winding check
        anti_planar_ccw = [
            ["179.999000", "10.000000"],
            ["179.999000", "10.002000"],
            ["-179.999000", "10.002000"],
            ["-179.999000", "10.000000"],
            ["179.999000", "10.000000"],
        ]
        res = mod.validate_rfc7946_traces_geometry(
            {"type": "Polygon", "coordinates": [anti_planar_ccw]},
            declared_area_ha=Decimal("876700.0000"),
        )
        self.assertFalse(res["valid"])
        self.assertIn("POLYGON_ANTIMERIDIAN_CROSSING", res["violations"])
        self.assertIsNone(res["computed_area_ha"])

    def test_06_valid_multipolygon_two_disjoint_parcels_accepted(self) -> None:
        p2 = _ccw_rect("32.120000", "41.200000", "32.125000", "41.205000")
        res = mod.validate_rfc7946_traces_geometry(
            {"type": "MultiPolygon", "coordinates": [[self.outer], [p2]]},
            declared_area_ha=Decimal("46.5138"),
        )
        self.assertTrue(res["valid"], res)
        self.assertEqual(res["geometry_type"], "MultiPolygon")
        self.assertEqual(res["winding_order"], "CCW")
        self.assertEqual(res["violations"], [])
        self.assertGreater(Decimal(res["computed_area_ha"]), Decimal("40.0000"))

    def test_07_multipolygon_overlapping_parcels_rejected(self) -> None:
        p_overlap = _ccw_rect("32.103000", "41.202000", "32.108000", "41.207000")
        res = mod.validate_rfc7946_traces_geometry(
            {"type": "MultiPolygon", "coordinates": [[self.outer], [p_overlap]]},
            declared_area_ha=Decimal("46.5138"),
        )
        self.assertFalse(res["valid"])
        self.assertIn("MULTIPOLYGON_POLYGONS_OVERLAP", res["violations"])

    def test_08_multipolygon_valid_enclave_inside_hole_accepted_and_boundary_breach_rejected(self) -> None:
        hole = _cw_rect("32.101000", "41.201000", "32.104000", "41.204000")
        enclave_ok = _ccw_rect("32.102000", "41.202000", "32.103000", "41.203000")
        res_ok = mod.validate_rfc7946_traces_geometry(
            {"type": "MultiPolygon", "coordinates": [[self.outer, hole], [enclave_ok]]},
            declared_area_ha=Decimal("15.8147"),
        )
        self.assertTrue(res_ok["valid"], res_ok)
        self.assertEqual(res_ok["violations"], [])

        enclave_breach = _ccw_rect("32.102000", "41.202000", "32.104500", "41.203000")
        res_bad = mod.validate_rfc7946_traces_geometry(
            {"type": "MultiPolygon", "coordinates": [[self.outer, hole], [enclave_breach]]},
            declared_area_ha=Decimal("17.0000"),
        )
        self.assertFalse(res_bad["valid"])
        self.assertIn("MULTIPOLYGON_POLYGONS_OVERLAP", res_bad["violations"])

    def test_09_multipolygon_end_to_end_dds_bundle_xml_and_sarif(self) -> None:
        p2 = _ccw_rect("32.120000", "41.200000", "32.125000", "41.205000")
        lot = mod.DdsTimberLot(
            lot_id="LOT-TR-MULTIPARCEL-001",
            hs_code="4407",
            scientific_name="Fagus orientalis",
            country_of_production="TR",
            harvest_date=date(2026, 9, 10),
            market_placement_date=date(2026, 12, 31),
            operator_tier="large_medium",
            supply_chain_role="first_operator",
            country_risk_tier="low",
            deforestation_free_verified=True,
            legally_produced_verified=True,
            declared_plot_area_ha=Decimal("46.5138"),
            upstream_verified_input_m3=Decimal("200.0000"),
            downstream_output_m3=Decimal("170.0000"),
            process_yield_loss_ratio=Decimal("0.1200"),
            compliance_cost_usd=Decimal("39.0000"),
            geojson_geometry={"type": "MultiPolygon", "coordinates": [[self.outer], [p2]]},
        )
        bundle = mod.build_dds_bundle("TR-EORI-TAHTALAB-MP", "Tahta Lab Demo Timber Ltd", [lot], as_of=date(2026, 12, 5))
        self.assertTrue(bundle["overall_passed"])
        xml_text = mod.export_dds_xml(bundle)
        v = mod.verify_dds_xml(xml_text)
        self.assertTrue(v["valid"])
        sarif = mod.export_sarif_report(bundle)
        self.assertEqual(sarif["runs"][0]["results"], [])

    def test_10_hygiene_zero_chr36_and_no_frozen_terms(self) -> None:
        me = Path(__file__).read_text(encoding="utf-8")
        self.assertEqual(me.count(chr(36)), 0)
        self.assertNotIn("Plaka" + "Kes", me)
        self.assertNotIn("dist_konu9_" + "pages", me)


if __name__ == "__main__":
    unittest.main()

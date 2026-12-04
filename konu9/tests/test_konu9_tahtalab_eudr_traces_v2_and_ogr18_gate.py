#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for KONU-9 Tahta Lab EUDR TRACES NT GeoJSON v2.0 & TasteTwin OGR-18 Gate."""

from __future__ import annotations

from decimal import Decimal
from fractions import Fraction
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import konu9_tahtalab_eudr_traces_v2_and_ogr18_gate as mod  # noqa: E402


class TestTahtaLabTracesV2AndOgr18(unittest.TestCase):
    def test_valid_type_ii_feature_collection(self) -> None:
        rep = mod.build_reference_report()
        self.assertTrue(rep["ok"])
        self.assertTrue(rep["tahtalab_traces_nt_v2"]["reference_fc_valid"])
        self.assertEqual(rep["tahtalab_traces_nt_v2"]["reference_fc_features_valid"], "3/3")
        self.assertEqual(rep["tahtalab_traces_nt_v2"]["adversarial_blocked"], "4/4")
        # Two ~5.52 ha oak polygons -> ~11.04 ha total
        area = Decimal(rep["tahtalab_traces_nt_v2"]["multipolygon_area_ha"])
        self.assertGreater(area, Decimal("10.5000"))
        self.assertLess(area, Decimal("11.5000"))

    def test_polygon_holes_rejected_per_traces_nt_spec(self) -> None:
        poly_with_hole = {
            "type": "Polygon",
            "coordinates": [
                [["31.608000", "40.735000"], ["31.610786", "40.735000"], ["31.610786", "40.737113"], ["31.608000", "40.737113"], ["31.608000", "40.735000"]],
                [["31.609000", "40.735500"], ["31.609500", "40.735500"], ["31.609500", "40.736000"], ["31.609000", "40.736000"], ["31.609000", "40.735500"]],
            ],
        }
        res = mod.validate_traces_nt_geometry_v2(poly_with_hole)
        self.assertFalse(res["valid"])
        self.assertIn("EUDR_TRACES_NT_POLYGON_HOLES_FORBIDDEN", res["violations"])

    def test_linestring_and_multilinestring_rejected(self) -> None:
        for gtype, coords in (
            ("LineString", [["31.608000", "40.735000"], ["31.610786", "40.737113"]]),
            ("MultiLineString", [[["31.608000", "40.735000"], ["31.610786", "40.737113"]]]),
        ):
            res = mod.validate_traces_nt_geometry_v2({"type": gtype, "coordinates": coords})
            self.assertFalse(res["valid"])
            self.assertIn(f"EUDR_TRACES_NT_REJECTED_GEOMETRY_TYPE_{gtype.upper()}", res["violations"])

    def test_point_default_4ha_and_over_4ha_rejection(self) -> None:
        pt = {"type": "Point", "coordinates": ["29.061234", "40.182654"]}
        ok = mod.validate_traces_nt_geometry_v2(pt)
        self.assertTrue(ok["valid"])
        self.assertEqual(ok["effective_area_ha"], "4.0000")

        bad = mod.validate_traces_nt_geometry_v2(pt, declared_area_ha=Decimal("4.0001"))
        self.assertFalse(bad["valid"])
        self.assertIn("EUDR_ART2_28_POLYGON_REQUIRED_OVER_4HA", bad["violations"])

    def test_type_ii_country_and_area_string_rejection(self) -> None:
        fc = {
            "type": "FeatureCollection",
            "features": [{
                "type": "Feature",
                "properties": {"ProducerName": "Test", "ProducerCountry": "TUR", "Area": "3.0"},
                "geometry": {"type": "Point", "coordinates": ["29.0612", "40.1826"]},
            }],
        }
        res = mod.validate_traces_nt_feature_collection(fc, file_type="TYPE_II")
        self.assertFalse(res["valid"])
        self.assertIn("EUDR_TYPE_II_MISSING_OR_INVALID_PRODUCER_COUNTRY_ISO2", res["violations"])
        self.assertIn("EUDR_AREA_PROPERTY_MUST_BE_NUMBER", res["violations"])
        self.assertIn("EUDR_COORD_PRECISION_BELOW_6_DECIMALS", res["violations"])

    def test_self_intersecting_polygon_rejected(self) -> None:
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
        res = mod.validate_traces_nt_geometry_v2(bowtie)
        self.assertFalse(res["valid"])
        self.assertIn("POLYGON_RING_SELF_INTERSECTING", res["violations"])

    def test_ogr18_golomb_and_exact_aliasing_cliff(self) -> None:
        g = mod.verify_golomb_marks(mod.OGR18_MARKS)
        self.assertTrue(g["valid"])
        self.assertEqual(g["order"], 18)
        self.assertEqual(g["length"], 216)
        self.assertEqual(g["distinct_diffs"], 153)

        n_min = mod.cyclic_dft_vendi_order2_exact(mod.OGR18_MARKS, 433)
        n_cliff = mod.cyclic_dft_vendi_order2_exact(mod.OGR18_MARKS, 432)
        self.assertEqual(n_min["nonzero_max_mult"], 1)
        self.assertEqual(n_cliff["nonzero_max_mult"], 2)
        self.assertGreater(n_min["_vs2"], n_cliff["_vs2"])
        self.assertIsInstance(n_min["_vs2"], Fraction)

    def test_pure_ast_gate_and_opsec(self) -> None:
        self.assertEqual(mod.konu9_tahtalab_tracesv2_ogr18_gate_bps.__code__.co_names, ())
        self.assertEqual(mod.konu9_tahtalab_tracesv2_ogr18_gate_bps(-1, 4, 153, 1, 2, 0), -35000)
        self.assertEqual(mod.konu9_tahtalab_tracesv2_ogr18_gate_bps(3, 4, 152, 1, 2, 0), -29000)
        self.assertEqual(mod.konu9_tahtalab_tracesv2_ogr18_gate_bps(3, 4, 153, 1, 2, 0), 9850)
        for path in (TOOLS / "konu9_tahtalab_eudr_traces_v2_and_ogr18_gate.py", pathlib.Path(__file__)):
            self.assertEqual(path.read_bytes().count(36), 0)


if __name__ == "__main__":
    unittest.main()

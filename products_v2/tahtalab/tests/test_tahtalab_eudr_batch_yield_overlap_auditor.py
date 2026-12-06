"""Unit & adversarial tests for Tahta Lab v1.2.0 EUDR Batch Yield & Geodesic Overlap Auditor."""

from __future__ import annotations

from decimal import Decimal
import json
import pathlib
import sys
import unittest

SRC_DIR = pathlib.Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from tahtalab_eudr_batch_yield_overlap_auditor import (  # type: ignore
    TimberLot,
    audit_eudr_timber_batch,
    build_batch_sarif_report,
    equirectangular_area_ha,
    main as batch_main,
    polygons_overlap,
)

RING_BOLU_A = (
    (Decimal("31.600000"), Decimal("40.730000")),
    (Decimal("31.603740"), Decimal("40.730000")),
    (Decimal("31.603740"), Decimal("40.732840")),
    (Decimal("31.600000"), Decimal("40.732840")),
    (Decimal("31.600000"), Decimal("40.730000")),
)

# Overlaps RING_BOLU_A by shifting slightly NE
RING_BOLU_OVERLAP = (
    (Decimal("31.601500"), Decimal("40.731000")),
    (Decimal("31.605000"), Decimal("40.731000")),
    (Decimal("31.605000"), Decimal("40.734000")),
    (Decimal("31.601500"), Decimal("40.734000")),
    (Decimal("31.601500"), Decimal("40.731000")),
)


class TestTahtaLabBatchYieldOverlapAuditor(unittest.TestCase):
    def test_clean_batch_passes_with_zero_fine_exposure(self) -> None:
        area = equirectangular_area_ha(RING_BOLU_A)
        self.assertGreater(area, Decimal("9.5000"))
        self.assertLess(area, Decimal("10.5000"))
        lots = [
            TimberLot("L1", "PLOT-1", 2026, "FAGUS_ORIENTALIS", Decimal("50.0000"), True, "PHYSICAL_SEGREGATION", RING_BOLU_A),
            TimberLot("L2", "PLOT-1", 2026, "FAGUS_ORIENTALIS", Decimal("40.0000"), True, "PHYSICAL_SEGREGATION", RING_BOLU_A),
        ]
        res = audit_eudr_timber_batch(lots)
        self.assertFalse(res["batch_blocked"])
        self.assertEqual(res["art25_statutory_fine_floor_exposure_usd"], "0.0000")
        raw = json.dumps(res, sort_keys=True)
        self.assertNotIn(chr(36), raw)

    def test_overlapping_polygon_conflicting_status_triggers_batch_001(self) -> None:
        self.assertTrue(polygons_overlap(RING_BOLU_A, RING_BOLU_OVERLAP))
        lots = [
            TimberLot("L-CLEAN", "PLOT-A", 2026, "PINUS_NIGRA", Decimal("20.0000"), True, "PHYSICAL_SEGREGATION", RING_BOLU_A),
            TimberLot("L-DEFOR", "PLOT-B", 2026, "PINUS_NIGRA", Decimal("20.0000"), False, "PHYSICAL_SEGREGATION", RING_BOLU_OVERLAP),
        ]
        res = audit_eudr_timber_batch(lots, operator_eu_annual_turnover_usd=Decimal("5000000.0000"))
        self.assertTrue(res["batch_blocked"])
        rule_ids = {v["rule_id"] for v in res["violations"]}
        self.assertIn("TAHTA-EUDR-BATCH-001", rule_ids)
        self.assertIn("TAHTA-EUDR-BATCH-004", rule_ids)
        self.assertEqual(res["art25_statutory_fine_floor_exposure_usd"], "200000.0000")
        sarif = build_batch_sarif_report(res)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertNotIn(chr(36), json.dumps(sarif))

    def test_cumulative_yield_overclaim_triggers_batch_002(self) -> None:
        # ~10 ha * 8.5 m3/ha/yr = ~85 m3 cap; claiming 140 m3 across 2 lots must fail
        lots = [
            TimberLot("L1", "PLOT-1", 2026, "PINUS_NIGRA", Decimal("80.0000"), True, "PHYSICAL_SEGREGATION", RING_BOLU_A),
            TimberLot("L2", "PLOT-1", 2026, "PINUS_NIGRA", Decimal("60.0000"), True, "PHYSICAL_SEGREGATION", RING_BOLU_A),
        ]
        res = audit_eudr_timber_batch(lots)
        self.assertTrue(res["batch_blocked"])
        rule_ids = {v["rule_id"] for v in res["violations"]}
        self.assertIn("TAHTA-EUDR-BATCH-002", rule_ids)
        self.assertGreater(Decimal(res["yield_summaries"][0]["excess_m3"]), Decimal("50.0000"))

    def test_mass_balance_mixing_triggers_batch_003(self) -> None:
        lots = [
            TimberLot("L-MB", "PLOT-1", 2026, "QUERCUS_SPP", Decimal("30.0000"), True, "MASS_BALANCE", RING_BOLU_A),
        ]
        res = audit_eudr_timber_batch(lots)
        self.assertTrue(res["batch_blocked"])
        rule_ids = {v["rule_id"] for v in res["violations"]}
        self.assertIn("TAHTA-EUDR-BATCH-003", rule_ids)

    def test_cli_self_test_returns_zero(self) -> None:
        self.assertEqual(batch_main(["--self-test"]), 0)


if __name__ == "__main__":
    unittest.main()

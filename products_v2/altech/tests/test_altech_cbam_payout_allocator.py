"""Verifier-First unit and integration tests for AlTech CBAM 2026 Exact-Decimal Payout Allocator.

KONU-9 MASA-3 Verifier-First discipline:
- 0 ast.Assert (python3 -O safe)
- 0 chr(36) (USD-only policy)
- Verifies exact-Decimal Hamilton Largest-Remainder liability allocation across
  EU CBAM 2026 cost centers/suppliers, end-to-end integration with
  altech_cbam_2026_settlement_engine.compute_2026_cbam_settlement,
  parity with tools/konu9_exact_decimal_payout_split.py, and fail-closed guards.
"""

from __future__ import annotations

import ast
from decimal import Decimal
from fractions import Fraction
import json
import pathlib
import sys
import unittest

ALTECH_ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC_DIR = ALTECH_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

WORKSPACE_TOOLS = pathlib.Path(__file__).resolve().parents[3] / "tools"
if WORKSPACE_TOOLS.is_dir() and str(WORKSPACE_TOOLS) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_TOOLS))

from altech_cbam_2026_settlement_engine import compute_2026_cbam_settlement  # type: ignore
import altech_cbam_payout_allocator as allocator_mod  # type: ignore
from altech_cbam_payout_allocator import (  # type: ignore
    ALLOCATOR_SCHEMA_VERSION,
    AllocationAuditResult,
    allocate_cbam_settlement_liability_usd,
    allocate_exact_shares,
    verify_conservation_and_bounds,
)
from altech_cbam_xml_exporter import CbamExportValidationError  # type: ignore


def _steel_item(cid: str, tonnes: str, see_direct: str = "1.8500") -> dict:
    return {
        "consignment_id": cid,
        "cn_code": "72081000",
        "origin_country": "TR",
        "quantity_units": Decimal(tonnes),
        "direct_embedded_tco2e_per_unit": Decimal(see_direct),
    }


class TestAltechCbamPayoutAllocator(unittest.TestCase):
    def test_end_to_end_retroactive_q3_settlement_split_exact_conservation(self) -> None:
        batches = {
            "Q1": [_steel_item("RETRO-Q1", "20")],
            "Q2": [_steel_item("RETRO-Q2", "20")],
            "Q3": [_steel_item("RETRO-Q3", "20")],
            "Q4": [_steel_item("RETRO-Q4", "20")],
        }
        prices = {"Q1": "70.00", "Q2": "75.00", "Q3": "95.00", "Q4": "100.00"}
        settlement = compute_2026_cbam_settlement(
            importer_eori="DE123456789012345",
            declarant_name="RetroActive Steel GmbH",
            reporting_year=2026,
            quarterly_certificate_prices_eur=prices,
            eur_to_usd_rate="1.1000",
            quarterly_batches=batches,
            purchased_certificates_total=42,
        )
        # Liability is 3846.59 USD; 384659 cents / 3 = 128219 remainder 2 cents
        # Lexicographic tie-break gives +0.01 USD to bu_alpha and bu_beta, 0 to bu_gamma
        weights = {"bu_gamma": Decimal("1"), "bu_alpha": Decimal("1"), "bu_beta": Decimal("1")}
        alloc = allocate_cbam_settlement_liability_usd(
            settlement,
            weights,
            liability_field="art21_quarterly_weighted_liability_usd",
        )
        self.assertEqual(alloc["schema"], ALLOCATOR_SCHEMA_VERSION)
        self.assertEqual(alloc["total_usd"], "3846.59 USD")
        self.assertTrue(alloc["conservation_audit"]["passed"])
        self.assertEqual(alloc["conservation_audit"]["reason"], "OK")
        self.assertEqual(alloc["conservation_audit"]["total_units"], 384659)
        self.assertEqual(alloc["conservation_audit"]["allocated_units"], 384659)
        self.assertEqual(alloc["allocations_usd"]["bu_alpha"], "1282.20 USD")
        self.assertEqual(alloc["allocations_usd"]["bu_beta"], "1282.20 USD")
        self.assertEqual(alloc["allocations_usd"]["bu_gamma"], "1282.19 USD")
        self.assertEqual(alloc["settlement_receipt_id"], settlement["settlement_receipt_id"])
        self.assertEqual(alloc["settlement_sha256"], settlement["settlement_sha256"])
        self.assertTrue(alloc["allocation_receipt_id"].startswith("ALTECHALLOC-"))
        self.assertEqual(len(alloc["allocation_sha256"]), 64)
        self.assertNotIn(chr(36), json.dumps(alloc))

        # Determinism check: re-running with reversed dict order produces identical SHA-256
        alloc2 = allocate_cbam_settlement_liability_usd(
            settlement,
            {"bu_alpha": Decimal("1"), "bu_gamma": Decimal("1"), "bu_beta": Decimal("1")},
            liability_field="art21_quarterly_weighted_liability_usd",
        )
        self.assertEqual(alloc["allocation_sha256"], alloc2["allocation_sha256"])

    def test_art26_shortfall_exposure_and_de_minimis_zero_split(self) -> None:
        settlement_shortfall = compute_2026_cbam_settlement(
            importer_eori="DE123456789012345",
            declarant_name="Shortfall AG",
            reporting_year=2026,
            quarterly_certificate_prices_eur={"Q1": "80.00"},
            eur_to_usd_rate="1.1000",
            quarterly_batches={"Q1": [_steel_item("SF-Q1", "100")]},
            purchased_certificates_total=2,
            surrendered_certificates_by_sep30=1,
            hicp_penalty_index_factor="1.3000",
        )
        alloc_sf = allocate_cbam_settlement_liability_usd(
            settlement_shortfall,
            {"plant_north": Decimal("0.65"), "plant_south": Decimal("0.35")},
            liability_field="total_shortfall_exposure_usd",
        )
        self.assertTrue(alloc_sf["conservation_audit"]["passed"])
        total_dec = Decimal(alloc_sf["total_usd"].split()[0])
        sum_dec = sum(
            (Decimal(v.split()[0]) for v in alloc_sf["allocations_usd"].values()),
            Decimal("0.00"),
        )
        self.assertEqual(sum_dec, total_dec)
        self.assertGreater(total_dec, Decimal("0.00"))

        settlement_exempt = compute_2026_cbam_settlement(
            importer_eori="NL998877665544332",
            declarant_name="Small Steel BV",
            reporting_year=2026,
            quarterly_certificate_prices_eur={"Q1": "75.36", "Q2": "78.00"},
            eur_to_usd_rate="1.0800",
            quarterly_batches={
                "Q1": [_steel_item("DM-Q1", "20")],
                "Q2": [_steel_item("DM-Q2", "20")],
            },
            purchased_certificates_total=15,
        )
        alloc_zero = allocate_cbam_settlement_liability_usd(
            settlement_exempt,
            {"plant_a": Decimal("1"), "plant_b": Decimal("2")},
            liability_field="forfeiture_loss_usd",
        )
        self.assertTrue(alloc_zero["conservation_audit"]["passed"])
        self.assertEqual(alloc_zero["total_usd"], "0.00 USD")
        self.assertEqual(alloc_zero["allocations_usd"], {"plant_a": "0.00 USD", "plant_b": "0.00 USD"})

    def test_parity_with_workspace_tools_module(self) -> None:
        try:
            import konu9_exact_decimal_payout_split as ws_mod  # type: ignore
        except ImportError:
            self.skipTest("Workspace tools/konu9_exact_decimal_payout_split.py not on path")

        cases = [
            (Decimal("0.01"), {"c": Decimal("1"), "a": Decimal("1"), "b": Decimal("1")}, Decimal("0.01")),
            (
                Decimal("3846.59"),
                {"seller": Decimal("0.8235"), "platform": Decimal("0.1415"), "tax": Decimal("0.0350")},
                Decimal("0.01"),
            ),
            (Decimal("10.00"), {"p1": Decimal("1"), "p2": Decimal("1"), "p3": Decimal("1")}, Decimal("0.01")),
        ]
        for total, weights, quantum in cases:
            got_altech = allocate_exact_shares(total, weights, quantum)
            got_ws = ws_mod.allocate_exact_shares(total, weights, quantum)
            self.assertEqual(got_altech, got_ws)

    def test_hardened_verifier_rejects_bad_bounds_and_invalid_fields(self) -> None:
        w = {"a": Decimal("1"), "b": Decimal("1")}
        bad_q = verify_conservation_and_bounds(Decimal("1.00"), w, {"a": Decimal("0.50"), "b": Decimal("0.50")}, Decimal("0.00"))
        self.assertFalse(bad_q.passed)
        self.assertEqual(bad_q.reason, "NON_POSITIVE_QUANTUM")

        bad_w = verify_conservation_and_bounds(Decimal("1.00"), {"a": Decimal("0")}, {"a": Decimal("1.00")}, Decimal("0.01"))
        self.assertFalse(bad_w.passed)
        self.assertEqual(bad_w.reason, "NON_POSITIVE_WEIGHT:a")

        bad_t = verify_conservation_and_bounds(Decimal("-1.00"), w, {"a": Decimal("0.00"), "b": Decimal("0.00")}, Decimal("0.01"))
        self.assertFalse(bad_t.passed)
        self.assertEqual(bad_t.reason, "NEGATIVE_TOTAL")

        empty_w = verify_conservation_and_bounds(Decimal("0.00"), {}, {}, Decimal("0.01"))
        self.assertFalse(empty_w.passed)
        self.assertEqual(empty_w.reason, "EMPTY_WEIGHTS")

        self.assertIsInstance(bad_q, AllocationAuditResult)
        self.assertEqual(bad_q.max_quota_error, Fraction(0))

        with self.assertRaises(CbamExportValidationError):
            allocate_cbam_settlement_liability_usd({}, w, liability_field="unknown_field")
        with self.assertRaises(CbamExportValidationError):
            allocate_cbam_settlement_liability_usd(
                {"pricing_reconciliation": {"art21_quarterly_weighted_liability_usd": "100.00 EUR"}},
                w,
                liability_field="art21_quarterly_weighted_liability_usd",
            )

    def test_static_policy_zero_assert_and_zero_chr36(self) -> None:
        mod_path = pathlib.Path(allocator_mod.__file__).resolve()
        mod_text = mod_path.read_text(encoding="utf-8")
        self.assertNotIn(chr(36), mod_text)
        mod_tree = ast.parse(mod_text)
        self.assertEqual(len([n for n in ast.walk(mod_tree) if isinstance(n, ast.Assert)]), 0)

        self_text = pathlib.Path(__file__).resolve().read_text(encoding="utf-8")
        self.assertNotIn(chr(36), self_text)
        self_tree = ast.parse(self_text)
        self.assertEqual(len([n for n in ast.walk(self_tree) if isinstance(n, ast.Assert)]), 0)


if __name__ == "__main__":
    unittest.main()

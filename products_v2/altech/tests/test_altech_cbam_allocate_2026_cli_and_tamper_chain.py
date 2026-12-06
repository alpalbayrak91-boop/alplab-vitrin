"""Verifier-First G1 tamper-chain and CLI tests for AlTech CBAM 2026 allocate-2026.

KONU-9 MASA-3 Verifier-First invariants:
- G1-1: Cryptographic receipt chain — allocate_cbam_settlement_liability_usd() and
  verify_settlement_receipt_integrity() MUST fail-closed on tampered settlement_sha256,
  tampered settlement_receipt_id, or missing receipt fields.
- G1-2: Zero ast.Assert (python3 -O safe) and zero chr(36) across allocator, CLI, and tests.
- G1-3: Recipient ID hygiene — reject chr(36) and untrimmed whitespace keys.
- G1-4: altech-cbam-cli allocate-2026 end-to-end execution with anchor jail, symlink
  rejection, bool-weight rejection, and tampered-settlement exit_code=1.
"""

from __future__ import annotations

import ast
from decimal import Decimal
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ALTECH_ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC_DIR = ALTECH_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from altech_cbam_2026_settlement_engine import compute_2026_cbam_settlement  # type: ignore
import altech_cbam_payout_allocator as allocator_mod  # type: ignore
import altech_cbam_xml_exporter as exporter  # type: ignore
from altech_cbam_xml_exporter import CbamExportValidationError  # type: ignore


def _sample_settlement() -> dict:
    return compute_2026_cbam_settlement(
        importer_eori="DE123456789012345",
        declarant_name="AlTech Chain GmbH",
        reporting_year=2026,
        quarterly_certificate_prices_eur={"Q1": "70.00", "Q2": "75.00", "Q3": "95.00", "Q4": "100.00"},
        eur_to_usd_rate="1.1000",
        quarterly_batches={
            "Q1": [{"consignment_id": "CH-Q1", "cn_code": "72081000", "origin_country": "TR", "quantity_units": Decimal("20"), "direct_embedded_tco2e_per_unit": Decimal("1.8500")}],
            "Q2": [{"consignment_id": "CH-Q2", "cn_code": "72081000", "origin_country": "TR", "quantity_units": Decimal("20"), "direct_embedded_tco2e_per_unit": Decimal("1.8500")}],
            "Q3": [{"consignment_id": "CH-Q3", "cn_code": "72081000", "origin_country": "TR", "quantity_units": Decimal("20"), "direct_embedded_tco2e_per_unit": Decimal("1.8500")}],
            "Q4": [{"consignment_id": "CH-Q4", "cn_code": "72081000", "origin_country": "TR", "quantity_units": Decimal("20"), "direct_embedded_tco2e_per_unit": Decimal("1.8500")}],
        },
        purchased_certificates_total=42,
    )


class TestAltechCbamAllocate2026CliAndTamperChain(unittest.TestCase):
    def test_01_tampered_settlement_liability_rejected_fail_closed(self) -> None:
        s = _sample_settlement()
        self.assertTrue(allocator_mod.verify_settlement_receipt_integrity(s))
        tampered = json.loads(json.dumps(s))
        tampered["pricing_reconciliation"]["art21_quarterly_weighted_liability_usd"] = "0.01 USD"
        with self.assertRaises(CbamExportValidationError) as ctx:
            allocator_mod.allocate_cbam_settlement_liability_usd(
                tampered,
                {"bu_a": Decimal("1"), "bu_b": Decimal("1")},
            )
        self.assertIn("SETTLEMENT_SHA256_MISMATCH", str(ctx.exception))

    def test_02_tampered_receipt_id_and_missing_sha_rejected(self) -> None:
        s = _sample_settlement()
        bad_id = json.loads(json.dumps(s))
        bad_id["settlement_receipt_id"] = "ALTECHS-000000000000"
        with self.assertRaises(CbamExportValidationError) as ctx1:
            allocator_mod.allocate_cbam_settlement_liability_usd(
                bad_id,
                {"bu_a": Decimal("1"), "bu_b": Decimal("1")},
            )
        self.assertIn("SETTLEMENT_RECEIPT_ID_MISMATCH", str(ctx1.exception))

        no_sha = json.loads(json.dumps(s))
        no_sha.pop("settlement_sha256", None)
        with self.assertRaises(CbamExportValidationError) as ctx2:
            allocator_mod.allocate_cbam_settlement_liability_usd(
                no_sha,
                {"bu_a": Decimal("1"), "bu_b": Decimal("1")},
            )
        self.assertIn("MISSING_SETTLEMENT_SHA256", str(ctx2.exception))

    def test_03_recipient_id_rejects_chr36_and_untrimmed_whitespace(self) -> None:
        with self.assertRaises(ValueError):
            allocator_mod.allocate_exact_shares(
                Decimal("10.00"),
                {"bu_" + chr(36) + "bad": Decimal("1")},
            )
        with self.assertRaises(ValueError):
            allocator_mod.allocate_exact_shares(
                Decimal("10.00"),
                {"bu_a ": Decimal("1"), "bu_a": Decimal("1")},
            )

    def test_04_cli_allocate_2026_end_to_end_and_security_guards(self) -> None:
        s = _sample_settlement()
        req_payload = {
            "settlement_result": s,
            "cost_center_weights": {"bu_gamma": "1", "bu_alpha": "1", "bu_beta": "1"},
            "liability_field": "art21_quarterly_weighted_liability_usd",
            "quantum": "0.01",
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            jail = root / "jail"
            jail.mkdir()
            in_path = jail / "alloc_req.json"
            out_path = jail / "alloc_out.json"
            in_path.write_text(json.dumps(req_payload), encoding="utf-8")

            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = exporter.main([
                    "allocate-2026",
                    "--input", str(in_path),
                    "--out-json", str(out_path),
                    "--anchor", str(jail),
                ])
            self.assertEqual(rc, 0)
            self.assertTrue(out_path.is_file())
            out_obj = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(out_obj["total_usd"], "3846.59 USD")
            self.assertEqual(out_obj["allocations_usd"]["bu_alpha"], "1282.20 USD")
            self.assertEqual(out_obj["allocations_usd"]["bu_beta"], "1282.20 USD")
            self.assertEqual(out_obj["allocations_usd"]["bu_gamma"], "1282.19 USD")
            self.assertTrue(out_obj["settlement_receipt_verified"])
            self.assertNotIn(chr(36), out_path.read_text(encoding="utf-8"))

            # Tampered settlement via CLI -> rc == 1
            tampered_req = json.loads(json.dumps(req_payload))
            tampered_req["settlement_result"]["pricing_reconciliation"]["art21_quarterly_weighted_liability_usd"] = "0.01 USD"
            tampered_in = jail / "tampered_req.json"
            tampered_in.write_text(json.dumps(tampered_req), encoding="utf-8")
            buf_t = io.StringIO()
            with mock.patch("sys.stdout", buf_t):
                rc_t = exporter.main(["allocate-2026", "--input", str(tampered_in), "--anchor", str(jail)])
            self.assertEqual(rc_t, 1)
            self.assertIn("SETTLEMENT_SHA256_MISMATCH", buf_t.getvalue())

            # Bool weight via CLI -> rc == 1
            bool_req = json.loads(json.dumps(req_payload))
            bool_req["cost_center_weights"] = {"bu_a": True}
            bool_in = jail / "bool_req.json"
            bool_in.write_text(json.dumps(bool_req), encoding="utf-8")
            buf_b = io.StringIO()
            with mock.patch("sys.stdout", buf_b):
                rc_b = exporter.main(["allocate-2026", "--input", str(bool_in), "--anchor", str(jail)])
            self.assertEqual(rc_b, 1)
            self.assertIn("BOOL_NOT_ALLOWED", buf_b.getvalue())

            # Anchor escape and symlink blocked
            outside = root / "outside.json"
            outside.write_text(json.dumps(req_payload), encoding="utf-8")
            sym = jail / "sym.json"
            os.symlink(outside, sym)

            buf_esc = io.StringIO()
            with mock.patch("sys.stdout", buf_esc):
                rc_esc = exporter.main(["allocate-2026", "--input", str(outside), "--anchor", str(jail)])
            self.assertEqual(rc_esc, 1)
            self.assertIn("PATH_ESCAPES_ANCHOR", buf_esc.getvalue())

            buf_sym = io.StringIO()
            with mock.patch("sys.stdout", buf_sym):
                rc_sym = exporter.main(["allocate-2026", "--input", str(sym), "--anchor", str(jail)])
            self.assertEqual(rc_sym, 1)
            self.assertIn("SYMLINK_REJECTED", buf_sym.getvalue())

    def test_05_zero_ast_assert_and_zero_chr36(self) -> None:
        for p in (
            pathlib.Path(allocator_mod.__file__).resolve(),
            pathlib.Path(exporter.__file__).resolve(),
            pathlib.Path(__file__).resolve(),
        ):
            txt = p.read_text(encoding="utf-8")
            self.assertNotIn(chr(36), txt)
            tree = ast.parse(txt)
            self.assertEqual(len([n for n in ast.walk(tree) if isinstance(n, ast.Assert)]), 0)


if __name__ == "__main__":
    unittest.main()

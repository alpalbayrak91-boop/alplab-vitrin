"""Adversarial red-team security & compliance hardening tests (ALTECH-SEC-01..08) for AlTech v1.3.1."""

from __future__ import annotations

from decimal import Decimal
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import altech_cbam_xml_exporter as exporter  # type: ignore
from altech_cbam_xml_exporter import CbamExportValidationError  # type: ignore
import altech_cbam_2026_settlement_engine as settlement  # type: ignore


def _sample_request() -> dict:
    return {
        "declaration_id": "ALTECH-2026-HARDEN-01",
        "importer_eori": "DE123456789012345",
        "declarant_name": "Hardened Steel GmbH",
        "reporting_year": 2026,
        "reporting_date": "2026-12-05",
        "cbam_certificate_price_eur": "80.00",
        "eur_to_usd_rate": "1.1000",
        "consignments": [
            {
                "consignment_id": "STEEL-H1",
                "cn_code": "72081000",
                "origin_country": "TR",
                "quantity_units": "100",
                "direct_embedded_tco2e_per_unit": "1.8500",
                "indirect_embedded_tco2e_per_unit": "0.2500",
                "origin_carbon_price_paid_usd_per_tco2e": "11.00",
                "origin_carbon_rebate_usd_per_tco2e": "2.20",
            }
        ],
    }


class TestAlTechV131SecurityHardening(unittest.TestCase):
    def test_sec01_xml_smuggling_in_legalbasis_flags_and_extra_attributes_rejected(self) -> None:
        bundle = exporter.export_cbam_bundle(**_sample_request())
        xml = bundle["xml_text"]

        smuggled_legal = xml.replace(
            "<LegalBasis>", "<LegalBasis><EvilTag>smuggled</EvilTag>", 1
        )
        res_legal = exporter.parse_and_validate_xml(smuggled_legal)
        self.assertFalse(res_legal["verified"])
        self.assertIn("UNEXPECTED_XML_ELEMENT:LegalBasis:EvilTag", res_legal["reasons"])

        smuggled_flags = xml.replace(
            "<AntiCircumventionFlags />",
            "<AntiCircumventionFlags><FakeFlag>x</FakeFlag></AntiCircumventionFlags>",
            1,
        )
        if smuggled_flags == xml:
            smuggled_flags = xml.replace(
                "</AntiCircumventionFlags>",
                "<FakeFlag>x</FakeFlag></AntiCircumventionFlags>",
                1,
            )
        res_flags = exporter.parse_and_validate_xml(smuggled_flags)
        self.assertFalse(res_flags["verified"])
        self.assertIn("UNEXPECTED_XML_ELEMENT:AntiCircumventionFlags:FakeFlag", res_flags["reasons"])

        extra_attr = xml.replace("<Header>", '<Header evil="1">', 1)
        res_attr = exporter.parse_and_validate_xml(extra_attr)
        self.assertFalse(res_attr["verified"])
        self.assertIn("UNEXPECTED_XML_ATTRIBUTE:Header:evil", res_attr["reasons"])

    def test_sec02_xml_invalid_bool_and_forged_currency_totals_rejected(self) -> None:
        bundle = exporter.export_cbam_bundle(**_sample_request())

        bad_bool_xml = bundle["xml_text"].replace(
            "<MassDeMinimisExempt>false</MassDeMinimisExempt>",
            "<MassDeMinimisExempt>MAYBE</MassDeMinimisExempt>",
            1,
        )
        res_bool = exporter.parse_and_validate_xml(bad_bool_xml)
        self.assertFalse(res_bool["verified"])
        self.assertIn("INVALID_BOOL_IN_XML:MassDeMinimisExempt:MAYBE", res_bool["reasons"])

        # Even if attacker recomputes receipt_sha256, forged TotalLiabilityUSD must fail reconciliation.
        forged = json.loads(bundle["json_text"])
        forged["totals"]["total_liability_usd"] = "0.00 USD"
        forged["receipt_sha256"] = exporter.compute_canonical_sha256(forged)
        forged_xml = exporter.export_declaration_xml(forged)
        res_forged = exporter.parse_and_validate_xml(forged_xml)
        self.assertFalse(res_forged["verified"])
        self.assertIn("TOTAL_LIABILITY_USD_MISMATCH", res_forged["reasons"])

    def test_sec03_verify_declaration_json_rejects_rehashed_structural_forgeries(self) -> None:
        bad_decl = {
            "schema": exporter.SCHEMA_VERSION,
            "header": {
                "importer_eori": "BAD_EORI",
                "reporting_year": 2020,
                "reporting_date": "2019-01-01",
                "mass_de_minimis_exempt": "no",
                "non_threshold_taxable_goods_present": False,
            },
            "consignments": [],
            "totals": {"consignment_count": 99},
        }
        bad_decl["receipt_sha256"] = exporter.compute_canonical_sha256(bad_decl)
        res = exporter.verify_declaration_json(json.dumps(bad_decl))
        self.assertFalse(res["verified"])
        self.assertIn("INVALID_IMPORTER_EORI_IN_JSON", res["reasons"])
        self.assertIn("INVALID_REPORTING_YEAR_IN_JSON", res["reasons"])
        self.assertIn("EMPTY_OR_INVALID_CONSIGNMENTS_IN_JSON", res["reasons"])

    def test_sec04_intermediate_symlink_dotdot_oversized_read_and_atomic_write(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            target = real_dir / "decl.xml"
            target.write_text("<ok/>", encoding="utf-8")
            sym_dir = root / "symdir"
            os.symlink(real_dir, sym_dir)

            # Intermediate symlink dir must be rejected even when anchor is None.
            with self.assertRaises(CbamExportValidationError) as ctx1:
                exporter._resolve_safe_path(str(sym_dir / "decl.xml"), None)
            self.assertIn("SYMLINK_REJECTED", str(ctx1.exception))

            # Dot-dot traversal through a symlink dir must be rejected before abspath collapses it.
            with self.assertRaises(CbamExportValidationError) as ctx2:
                exporter._resolve_safe_path(str(sym_dir / ".." / "real" / "decl.xml"), root)
            self.assertIn("SYMLINK_REJECTED", str(ctx2.exception))

            # Atomic write creates clean file without leftover temp files and rejects existing symlink.
            out_file = real_dir / "atomic.txt"
            exporter._write_text_nofollow(out_file, "hello-atomic")
            self.assertEqual(out_file.read_text(encoding="utf-8"), "hello-atomic")
            self.assertEqual([p.name for p in real_dir.glob(".*.tmp")], [])

            out_link = real_dir / "link_out.txt"
            os.symlink(out_file, out_link)
            with self.assertRaises(CbamExportValidationError) as ctx3:
                exporter._write_text_nofollow(out_link, "overwrite")
            self.assertIn("SYMLINK_REJECTED", str(ctx3.exception))

            # Oversized file (> MAX_IO_BYTES) rejected fail-closed.
            with mock.patch.object(exporter, "MAX_IO_BYTES", 16):
                big = real_dir / "big.txt"
                big.write_text("A" * 64, encoding="utf-8")
                with self.assertRaises(CbamExportValidationError) as ctx4:
                    exporter._read_text_nofollow(big)
                self.assertIn("FILE_TOO_LARGE", str(ctx4.exception))

    def test_sec05_pre_reporting_year_date_and_invalid_origin_country_rejected(self) -> None:
        req_date = _sample_request()
        req_date["reporting_date"] = "2025-12-31"
        with self.assertRaises(CbamExportValidationError) as ctx_d:
            exporter.build_cbam_declaration(**req_date)
        self.assertIn("REPORTING_DATE_BEFORE_DEFINITIVE_PERIOD_2026", str(ctx_d.exception))

        # Next-year Art. 6(1) filing date (2027-09-30 for 2026) remains valid.
        req_next = _sample_request()
        req_next["reporting_date"] = "2027-09-30"
        decl_next = exporter.build_cbam_declaration(**req_next)
        self.assertEqual(decl_next["header"]["reporting_date"], "2027-09-30")

        req_orig = _sample_request()
        req_orig["consignments"][0]["origin_country"] = "TR<script>"
        with self.assertRaises(CbamExportValidationError) as ctx_o:
            exporter.build_cbam_declaration(**req_orig)
        self.assertIn("INVALID_ORIGIN_COUNTRY", str(ctx_o.exception))

    def test_sec06_settlement_rejects_poisoned_extra_quarter_price_keys(self) -> None:
        req = _sample_request()
        with self.assertRaises(CbamExportValidationError) as ctx_k:
            settlement.compute_2026_cbam_settlement(
                importer_eori="DE123456789012345",
                declarant_name="Test GmbH",
                reporting_year=2026,
                quarterly_certificate_prices_eur={"Q1": "80.00", "Q99": "90.00"},
                eur_to_usd_rate="1.1000",
                quarterly_batches={"Q1": req["consignments"]},
                purchased_certificates_total=60,
            )
        self.assertIn("INVALID_QUARTER_PRICE_KEY:Q99", str(ctx_k.exception))

        with self.assertRaises(CbamExportValidationError) as ctx_v:
            settlement.compute_2026_cbam_settlement(
                importer_eori="DE123456789012345",
                declarant_name="Test GmbH",
                reporting_year=2026,
                quarterly_certificate_prices_eur={"Q1": "80.00", "Q4": "-500.00"},
                eur_to_usd_rate="1.1000",
                quarterly_batches={"Q1": req["consignments"]},
                purchased_certificates_total=60,
            )
        self.assertIn("NON_POSITIVE_DECIMAL", str(ctx_v.exception))

    def test_sec07_settlement_rejects_over_surrender_beyond_annual_required(self) -> None:
        req = _sample_request()
        with self.assertRaises(CbamExportValidationError) as ctx:
            settlement.compute_2026_cbam_settlement(
                importer_eori="DE123456789012345",
                declarant_name="Test GmbH",
                reporting_year=2026,
                quarterly_certificate_prices_eur={"Q1": "80.00"},
                eur_to_usd_rate="1.1000",
                quarterly_batches={"Q1": req["consignments"]},
                purchased_certificates_total=200,
                surrendered_certificates_by_sep30=150,
            )
        self.assertIn("SURRENDERED_EXCEEDS_ANNUAL_REQUIRED", str(ctx.exception))

    def test_sec08_cli_symlink_anchor_and_malformed_types_return_clean_json_exit_1(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_jail = root / "real_jail"
            real_jail.mkdir()
            sym_jail = root / "sym_jail"
            os.symlink(real_jail, sym_jail)
            bad_req = real_jail / "bad_types.json"
            bad_req.write_text(json.dumps({"consignments": [123]}), encoding="utf-8")
            out_xml = real_jail / "out.xml"

            buf1 = io.StringIO()
            with mock.patch("sys.stdout", buf1):
                rc1 = exporter.main(
                    [
                        "export",
                        "--input", str(bad_req),
                        "--out-xml", str(out_xml),
                        "--anchor", str(sym_jail),
                    ]
                )
            self.assertEqual(rc1, 1)
            obj1 = json.loads(buf1.getvalue())
            self.assertFalse(obj1["ok"])
            self.assertIn("SYMLINK_REJECTED", obj1["error"])

            # Malformed nested JSON type in settle-2026 must return clean JSON exit 1 (no traceback).
            bad_settle = real_jail / "bad_settle.json"
            bad_settle.write_text(
                json.dumps(
                    {
                        "importer_eori": "DE123456789012345",
                        "declarant_name": "T",
                        "reporting_year": 2026,
                        "quarterly_certificate_prices_eur": {"Q1": "80.00"},
                        "eur_to_usd_rate": "1.1000",
                        "quarterly_batches": {"Q1": [None]},
                        "purchased_certificates_total": 10,
                    }
                ),
                encoding="utf-8",
            )
            buf2 = io.StringIO()
            with mock.patch("sys.stdout", buf2):
                rc2 = exporter.main(
                    ["settle-2026", "--input", str(bad_settle), "--anchor", str(real_jail)]
                )
            self.assertEqual(rc2, 1)
            obj2 = json.loads(buf2.getvalue())
            self.assertFalse(obj2["ok"])

    def test_zero_chr36_hygiene(self) -> None:
        for p in (Path(__file__), SRC_DIR / "altech_cbam_xml_exporter.py", SRC_DIR / "altech_cbam_2026_settlement_engine.py", SRC_DIR / "altech_cbam_quarterly_rollup.py"):
            self.assertNotIn(chr(36), p.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main(verbosity=2)

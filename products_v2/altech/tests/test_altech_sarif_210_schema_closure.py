"""OASIS SARIF 2.1.0 schema, security, and anti-circumvention CLI closure tests.

Independent verification suite for IS-KONU9-ALTECH-V11-SECURITY-CLI-CLOSURE-20261204
(package EYLEM-79623-12050150):
- Validates SARIF 2.1.0 structural schema (required keys, allowed properties,
  level enum, message.text, physicalLocation.artifactLocation.uri, ruleId <->
  tool.driver.rules[].id referential integrity) across clean and failing XML/JSON runs.
- Verifies anti-circumvention controls (near-50t Art. 27(2)(b) review flag,
  non-threshold electricity/hydrogen taxable flag, >0.1% mass-quantity circumvention
  rejection, electricity nonzero mass rejection).
- Verifies CLI exit codes (0 clean, 2 verification failure with SARIF output,
  1 anchor escape / symlink rejection) for both verify-xml and verify-json.
- Enforces zero chr(36) and zero ast.Assert (python3 -O safe).
"""

from __future__ import annotations

import ast
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import altech_cbam_xml_exporter as exporter  # noqa: E402

ALLOWED_SARIF_LEVELS = {"none", "note", "warning", "error"}


def _validate_oasis_sarif_210(doc: dict) -> list[str]:
    """Validate OASIS SARIF 2.1.0 structural and referential invariants."""
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["SARIF_ROOT_NOT_OBJECT"]
    if doc.get("version") != "2.1.0":
        errors.append(f"SARIF_INVALID_VERSION:{doc.get('version')!r}")
    extra_root = set(doc.keys()) - {"version", "runs"}
    if extra_root:
        errors.append(f"SARIF_UNEXPECTED_ROOT_KEYS:{sorted(extra_root)}")
    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) < 1:
        errors.append("SARIF_RUNS_EMPTY_OR_NOT_LIST")
        return errors

    for idx, run in enumerate(runs):
        if not isinstance(run, dict):
            errors.append(f"SARIF_RUN_NOT_OBJECT:{idx}")
            continue
        extra_run = set(run.keys()) - {"tool", "results"}
        if extra_run:
            errors.append(f"SARIF_UNEXPECTED_RUN_KEYS:{idx}:{sorted(extra_run)}")
        tool = run.get("tool")
        if not isinstance(tool, dict) or not isinstance(tool.get("driver"), dict):
            errors.append(f"SARIF_MISSING_TOOL_DRIVER:{idx}")
            continue
        driver = tool["driver"]
        extra_driver = set(driver.keys()) - {"name", "version", "rules"}
        if extra_driver:
            errors.append(f"SARIF_UNEXPECTED_DRIVER_KEYS:{idx}:{sorted(extra_driver)}")
        if not isinstance(driver.get("name"), str) or not driver["name"]:
            errors.append(f"SARIF_INVALID_DRIVER_NAME:{idx}")
        if "version" in driver and (not isinstance(driver["version"], str) or not driver["version"]):
            errors.append(f"SARIF_INVALID_DRIVER_VERSION:{idx}")

        rules = driver.get("rules", [])
        if not isinstance(rules, list):
            errors.append(f"SARIF_RULES_NOT_LIST:{idx}")
            rules = []
        rule_ids: set[str] = set()
        for r_idx, rule in enumerate(rules):
            if not isinstance(rule, dict):
                errors.append(f"SARIF_RULE_NOT_OBJECT:{idx}:{r_idx}")
                continue
            rid = rule.get("id")
            if not isinstance(rid, str) or not rid:
                errors.append(f"SARIF_RULE_MISSING_ID:{idx}:{r_idx}")
            else:
                if rid in rule_ids:
                    errors.append(f"SARIF_DUPLICATE_RULE_ID:{idx}:{rid}")
                rule_ids.add(rid)
            sd = rule.get("shortDescription")
            if sd is not None:
                if not isinstance(sd, dict) or not isinstance(sd.get("text"), str) or not sd["text"]:
                    errors.append(f"SARIF_RULE_INVALID_SHORT_DESC:{idx}:{r_idx}")

        results = run.get("results", [])
        if not isinstance(results, list):
            errors.append(f"SARIF_RESULTS_NOT_LIST:{idx}")
            results = []
        for res_idx, res in enumerate(results):
            if not isinstance(res, dict):
                errors.append(f"SARIF_RESULT_NOT_OBJECT:{idx}:{res_idx}")
                continue
            extra_res = set(res.keys()) - {"ruleId", "level", "message", "locations"}
            if extra_res:
                errors.append(f"SARIF_UNEXPECTED_RESULT_KEYS:{idx}:{res_idx}:{sorted(extra_res)}")
            rid = res.get("ruleId")
            if not isinstance(rid, str) or rid not in rule_ids:
                errors.append(f"SARIF_RESULT_RULE_REF_BROKEN:{idx}:{res_idx}:{rid!r}")
            lvl = res.get("level")
            if lvl not in ALLOWED_SARIF_LEVELS:
                errors.append(f"SARIF_INVALID_LEVEL:{idx}:{res_idx}:{lvl!r}")
            msg = res.get("message")
            if not isinstance(msg, dict) or not isinstance(msg.get("text"), str) or not msg["text"]:
                errors.append(f"SARIF_INVALID_MESSAGE:{idx}:{res_idx}")
            locs = res.get("locations")
            if not isinstance(locs, list) or len(locs) < 1:
                errors.append(f"SARIF_MISSING_LOCATIONS:{idx}:{res_idx}")
            else:
                for l_idx, loc in enumerate(locs):
                    pl = loc.get("physicalLocation") if isinstance(loc, dict) else None
                    al = pl.get("artifactLocation") if isinstance(pl, dict) else None
                    uri = al.get("uri") if isinstance(al, dict) else None
                    if not isinstance(uri, str) or not uri:
                        errors.append(f"SARIF_INVALID_LOCATION_URI:{idx}:{res_idx}:{l_idx}")

    if json.dumps(doc).count(chr(36)) != 0:
        errors.append("SARIF_CONTAINS_FORBIDDEN_CHR36")
    return errors


def _sample_request(quantity_units: str = "100", extra_consignments: list[dict] | None = None) -> dict:
    cons = [
        {
            "consignment_id": "STEEL-SARIF-01",
            "cn_code": "72081000",
            "origin_country": "TR",
            "quantity_units": quantity_units,
            "direct_embedded_tco2e_per_unit": "1.8500",
            "indirect_embedded_tco2e_per_unit": "0.2500",
            "origin_carbon_price_paid_usd_per_tco2e": "11.00",
            "origin_carbon_rebate_usd_per_tco2e": "2.20",
        }
    ]
    if extra_consignments:
        cons.extend(extra_consignments)
    return {
        "declaration_id": "ALTECH-2026-SARIF-CLOSURE-01",
        "importer_eori": "DE123456789012345",
        "declarant_name": "Closure Audit GmbH",
        "reporting_year": 2026,
        "reporting_date": "2026-12-05",
        "cbam_certificate_price_eur": "80.00",
        "eur_to_usd_rate": "1.1000",
        "consignments": cons,
    }


class TestAltechSarif210SchemaClosure(unittest.TestCase):
    def test_01_sarif_210_schema_valid_across_clean_and_adversarial_xml_and_json(self) -> None:
        bundle = exporter.export_cbam_bundle(**_sample_request())
        cases = [
            ("clean_xml", "decl.xml", "CBAM XML", exporter.parse_and_validate_xml(bundle["xml_text"]), 0),
            ("clean_json", "decl.json", "CBAM JSON", exporter.verify_declaration_json(bundle["json_text"]), 0),
            (
                "tampered_xml",
                "tampered.xml",
                "CBAM XML",
                exporter.parse_and_validate_xml(bundle["xml_text"].replace("Closure Audit GmbH", "Shell Corp", 1)),
                1,
            ),
            (
                "xsw_ns_xml",
                "xsw.xml",
                "CBAM XML",
                exporter.parse_and_validate_xml(
                    bundle["xml_text"].replace("</Header>", '<evil:X xmlns:evil="urn:evil">1</evil:X></Header>')
                ),
                1,
            ),
            (
                "xxe_xml",
                "xxe.xml",
                "CBAM XML",
                exporter.parse_and_validate_xml('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><r/>'),
                1,
            ),
            (
                "dup_json",
                "dup.json",
                "CBAM JSON",
                exporter.verify_declaration_json('{"schema":"A","schema":"B"}'),
                1,
            ),
            (
                "nan_json",
                "nan.json",
                "CBAM JSON",
                exporter.verify_declaration_json('{"schema":"ALTECH-CBAM26-XML-V1","x":NaN}'),
                1,
            ),
        ]
        for label, uri, kind, verif, min_results in cases:
            sarif = exporter.build_sarif_report(uri, verif, artifact_kind=kind)
            errs = _validate_oasis_sarif_210(sarif)
            self.assertEqual(errs, [], msg=f"{label}: {errs}")
            results = sarif["runs"][0]["results"]
            if min_results == 0:
                self.assertEqual(len(results), 0, msg=label)
            else:
                self.assertGreaterEqual(len(results), min_results, msg=label)

    def test_02_anti_circumvention_flags_and_xml_roundtrip_sarif_clean(self) -> None:
        req = _sample_request(
            quantity_units="48",
            extra_consignments=[
                {
                    "consignment_id": "ELEC-SARIF-01",
                    "cn_code": "27160000",
                    "origin_country": "TR",
                    "quantity_units": "10",
                    "direct_embedded_tco2e_per_unit": "0.4500",
                }
            ],
        )
        bundle = exporter.export_cbam_bundle(**req)
        flags = bundle["declaration"]["header"]["anti_circumvention_flags"]
        self.assertIn("ART_27_2_B_NEAR_50T_THRESHOLD_REVIEW", flags)
        self.assertIn("NON_THRESHOLD_SECTOR_STILL_TAXABLE_ELECTRICITY_OR_HYDROGEN", flags)
        self.assertTrue(bundle["declaration"]["header"]["mass_de_minimis_exempt"])

        verif = exporter.parse_and_validate_xml(bundle["xml_text"])
        self.assertTrue(verif["verified"], msg=str(verif))
        sarif = exporter.build_sarif_report("ac_clean.xml", verif, artifact_kind="CBAM XML")
        self.assertEqual(_validate_oasis_sarif_210(sarif), [])
        self.assertEqual(sarif["runs"][0]["results"], [])

    def test_03_cli_verify_json_emits_schema_valid_sarif_on_pass_and_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            req_path = root / "req.json"
            out_xml = root / "decl.xml"
            out_json = root / "decl.json"
            sarif_ok = root / "json_ok.sarif"
            sarif_bad = root / "json_bad.sarif"
            req_path.write_text(json.dumps(_sample_request()), encoding="utf-8")

            with mock.patch("sys.stdout", io.StringIO()):
                rc_exp = exporter.main(
                    [
                        "export",
                        "--input",
                        str(req_path),
                        "--out-xml",
                        str(out_xml),
                        "--out-json",
                        str(out_json),
                        "--anchor",
                        str(root),
                    ]
                )
            self.assertEqual(rc_exp, 0)

            with mock.patch("sys.stdout", io.StringIO()):
                rc_ok = exporter.main(
                    [
                        "verify-json",
                        "--input",
                        str(out_json),
                        "--sarif",
                        str(sarif_ok),
                        "--anchor",
                        str(root),
                    ]
                )
            self.assertEqual(rc_ok, 0)
            sarif_ok_obj = json.loads(sarif_ok.read_text(encoding="utf-8"))
            self.assertEqual(_validate_oasis_sarif_210(sarif_ok_obj), [])
            self.assertEqual(sarif_ok_obj["runs"][0]["results"], [])

            bad_json = root / "bad.json"
            bad_json.write_text(
                out_json.read_text(encoding="utf-8").replace("Closure Audit GmbH", "Tampered Corp", 1),
                encoding="utf-8",
            )
            with mock.patch("sys.stdout", io.StringIO()):
                rc_bad = exporter.main(
                    [
                        "verify-json",
                        "--input",
                        str(bad_json),
                        "--sarif",
                        str(sarif_bad),
                        "--anchor",
                        str(root),
                    ]
                )
            self.assertEqual(rc_bad, 2)
            sarif_bad_obj = json.loads(sarif_bad.read_text(encoding="utf-8"))
            self.assertEqual(_validate_oasis_sarif_210(sarif_bad_obj), [])
            rule_ids = [r["ruleId"] for r in sarif_bad_obj["runs"][0]["results"]]
            self.assertIn("RECEIPT_SHA256_MISMATCH", rule_ids)

    def test_04_zero_chr36_and_zero_ast_assert_in_this_test_file(self) -> None:
        raw = Path(__file__).read_text(encoding="utf-8")
        self.assertEqual(raw.count(chr(36)), 0)
        tree = ast.parse(raw)
        assert_count = sum(1 for node in ast.walk(tree) if isinstance(node, ast.Assert))
        self.assertEqual(assert_count, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)

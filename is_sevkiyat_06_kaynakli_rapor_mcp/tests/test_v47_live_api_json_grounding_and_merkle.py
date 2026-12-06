"""v4.7 Verifier-First tests: application/json API grounding (Zenodo, Crossref, GitHub) and RFC 6962 Merkle proofs.

Zero external dependencies, zero ASCII-36 characters, zero ast.Assert statements.
Uses live HTTP 200 snapshots captured on 2026-12-06 from Zenodo, Crossref, and GitHub APIs.
"""

from __future__ import annotations

import ast
import json
import pathlib
import unittest
from typing import Any, Dict, Tuple

from is_sevkiyat_06_kaynakli_rapor_mcp.kaynakli_rapor_mcp_verifier import (
    fetch_and_verify_report_claims,
    generate_claim_inclusion_proof,
    verify_claim_inclusion_proof,
)
from is_sevkiyat_06_kaynakli_rapor_mcp.safe_url_fetcher import (
    fetch_safe_url,
    json_to_title_and_text,
)


ZENODO_24780738_SNAPSHOT = {
    "id": 24780738,
    "doi": "10.5281/zenodo.24780738",
    "title": "The value t(13) = 82 in Erdos Problem #272 and families with no common element",
    "metadata": {
        "title": "The value t(13) = 82 in Erdos Problem #272 and families with no common element",
        "publication_date": "2026-12-03",
        "version": "1.0",
    },
    "files": [
        {"key": "erdos272_t13_code_and_logs_v1_0.zip", "size": 767481},
        {"key": "Albayrak_2026_Erdos272_t13_v1_0.pdf", "size": 487107},
    ],
    "stats": {
        "downloads": 11,
        "unique_downloads": 11,
        "views": 24,
        "unique_views": 20,
    },
}

CROSSREF_PNAS_2013_SNAPSHOT = {
    "status": "ok",
    "message": {
        "DOI": "10.1073/pnas.1312486110",
        "title": ["Spectral redemption in clustering sparse networks"],
        "volume": "110",
        "issue": "52",
        "is-referenced-by-count": 459,
        "reference-count": 37,
    },
}

GITHUB_PROOFGATE_SNAPSHOT = {
    "id": 1470190490,
    "full_name": "alpalbayrak91-boop/proofgate",
    "size": 5942,
    "open_issues_count": 1,
}

GITHUB_ERDOS_SNAPSHOT = {
    "id": 1468235185,
    "full_name": "alpalbayrak91-boop/erdos-kucuk-degerler",
    "size": 11354,
    "open_issues_count": 3,
}

_SNAPSHOT_BY_TARGET: Dict[Tuple[str, str], bytes] = {
    ("zenodo.org", "/api/records/24780738"): json.dumps(ZENODO_24780738_SNAPSHOT).encode("utf-8"),
    ("api.crossref.org", "/works/10.1073/pnas.1312486110"): json.dumps(CROSSREF_PNAS_2013_SNAPSHOT).encode("utf-8"),
    ("api.github.com", "/repos/alpalbayrak91-boop/proofgate"): json.dumps(GITHUB_PROOFGATE_SNAPSHOT).encode("utf-8"),
    ("api.github.com", "/repos/alpalbayrak91-boop/erdos-kucuk-degerler"): json.dumps(GITHUB_ERDOS_SNAPSHOT).encode("utf-8"),
}


def _public_resolver(hostname: str, port: int) -> Tuple[str, ...]:
    return ("93.184.216.34",)


def _json_api_transport(
    scheme: str,
    host: str,
    resolved_ip: str,
    port: int,
    request_target: str,
    timeout_seconds: float,
    headers: Dict[str, str],
) -> Tuple[int, Dict[str, str], bytes]:
    if "application/json" not in headers.get("Accept", ""):
        return 406, {"content-type": "text/plain"}, b"Not Acceptable"
    body = _SNAPSHOT_BY_TARGET.get((host, request_target))
    if body is None:
        return 404, {"content-type": "application/json; charset=utf-8"}, b'{"error":"not found"}'
    return 200, {"content-type": "application/json; charset=utf-8"}, body


class TestV47LiveApiJsonGroundingAndMerkle(unittest.TestCase):
    def test_01_json_to_title_and_text_extracts_zenodo_crossref_github_titles(self) -> None:
        z_title, z_text = json_to_title_and_text(json.dumps(ZENODO_24780738_SNAPSHOT))
        self.assertEqual(
            z_title,
            "The value t(13) = 82 in Erdos Problem #272 and families with no common element",
        )
        self.assertIn("767481", z_text)
        self.assertIn("487107", z_text)

        c_title, c_text = json_to_title_and_text(json.dumps(CROSSREF_PNAS_2013_SNAPSHOT))
        self.assertEqual(c_title, "Spectral redemption in clustering sparse networks")
        self.assertIn("459", c_text)

        g_title, g_text = json_to_title_and_text(json.dumps(GITHUB_PROOFGATE_SNAPSHOT))
        self.assertEqual(g_title, "alpalbayrak91-boop/proofgate")
        self.assertIn("5942", g_text)

    def test_02_malformed_json_falls_back_cleanly(self) -> None:
        title, text = json_to_title_and_text("{broken json 12345")
        self.assertEqual(title, "")
        self.assertIn("12345", text)

    def test_03_fetch_safe_url_sends_json_accept_and_extracts_title(self) -> None:
        snap = fetch_safe_url(
            "https://zenodo.org/api/records/24780738",
            resolver=_public_resolver,
            transport=_json_api_transport,
        )
        self.assertEqual(snap["status_code"], 200)
        self.assertEqual(
            snap["title"],
            "The value t(13) = 82 in Erdos Problem #272 and families with no common element",
        )
        self.assertEqual(len(snap["snapshot_sha256"]), 64)

    def test_04_e2e_live_api_corpus_grounding_derived_sums_and_rfc6962_proofs(self) -> None:
        def _fetcher(url: str, timeout_seconds: float = 8.0) -> Dict[str, Any]:
            return fetch_safe_url(
                url,
                timeout_seconds=timeout_seconds,
                resolver=_public_resolver,
                transport=_json_api_transport,
            )

        report = (
            "Erdos 272 Zenodo record reached 11 downloads and 24 views, with PDF size 487107 "
            "and ZIP size 767481 (https://zenodo.org/api/records/24780738).\n"
            "Total Zenodo bundle size is 1254588 bytes.\n"
            "Krzakala et al. PNAS volume 110 has 459 citations and 37 references per "
            "https://api.crossref.org/works/10.1073/pnas.1312486110.\n"
            "ProofGate repo size is 5942 with 1 open issue "
            "(https://api.github.com/repos/alpalbayrak91-boop/proofgate), while "
            "erdos-kucuk-degerler size is 11354 with 3 open issues "
            "(https://api.github.com/repos/alpalbayrak91-boop/erdos-kucuk-degerler).\n"
            "Combined repository size is 17296."
        )
        derived = {
            "CLM-0006": ["sum", ["CLM-0004", "CLM-0005"]],
            "CLM-0014": ["sum", ["CLM-0010", "CLM-0012"]],
        }
        res = fetch_and_verify_report_claims(
            report_text=report,
            derived_formulas=derived,
            annotate=True,
            fetcher=_fetcher,
        )
        self.assertTrue(res["all_claims_grounded"])
        self.assertTrue(res["chr36_clean"])
        self.assertEqual(res["total_claims"], 14)
        self.assertEqual(res["status_counts"]["OLCUM"], 12)
        self.assertEqual(res["status_counts"]["HESAP"], 2)
        self.assertEqual(res["status_counts"]["KAYNAKSIZ"], 0)
        self.assertEqual(res["status_counts"]["CELISKILI"], 0)
        self.assertEqual(res["fetch_summary"]["fetched_count"], 4)
        self.assertEqual(res["fetch_summary"]["error_count"], 0)

        root_hex = res["merkle_transparency"]["root_sha256"]
        claims = res["claims"]
        for idx, claim in enumerate(claims):
            proof = generate_claim_inclusion_proof(claims, idx)
            self.assertTrue(
                verify_claim_inclusion_proof(
                    verdict=claim,
                    leaf_index=idx,
                    tree_size=len(claims),
                    audit_path=proof["audit_path"],
                    expected_root_hex=root_hex,
                )
            )
        # Tampered claim must fail Merkle inclusion verification
        tampered = dict(claims[0])
        tampered["normalized_value"] = "999"
        proof0 = generate_claim_inclusion_proof(claims, 0)
        self.assertFalse(
            verify_claim_inclusion_proof(
                verdict=tampered,
                leaf_index=0,
                tree_size=len(claims),
                audit_path=proof0["audit_path"],
                expected_root_hex=root_hex,
            )
        )

    def test_05_tampered_derived_sum_caught_as_celiskili(self) -> None:
        def _fetcher(url: str, timeout_seconds: float = 8.0) -> Dict[str, Any]:
            return fetch_safe_url(
                url,
                timeout_seconds=timeout_seconds,
                resolver=_public_resolver,
                transport=_json_api_transport,
            )

        report = (
            "PDF size is 487107 and ZIP size is 767481 (https://zenodo.org/api/records/24780738).\n"
            "Total bundle size is 1254589 bytes."
        )
        res = fetch_and_verify_report_claims(
            report_text=report,
            derived_formulas={"CLM-0003": ["sum", ["CLM-0001", "CLM-0002"]]},
            fetcher=_fetcher,
        )
        self.assertFalse(res["all_claims_grounded"])
        self.assertEqual(res["status_counts"]["CELISKILI"], 1)
        self.assertEqual(res["claims"][2]["status"], "CELISKILI")

    def test_06_zero_assert_and_zero_chr36_in_v47_files(self) -> None:
        for rel in (
            "is_sevkiyat_06_kaynakli_rapor_mcp/safe_url_fetcher.py",
            "is_sevkiyat_06_kaynakli_rapor_mcp/tests/test_v47_live_api_json_grounding_and_merkle.py",
        ):
            src = pathlib.Path(rel).read_text(encoding="utf-8")
            self.assertEqual(src.count(chr(36)), 0, f"chr(36) found in {rel}")
            tree = ast.parse(src)
            asserts = sum(1 for n in ast.walk(tree) if isinstance(n, ast.Assert))
            self.assertEqual(asserts, 0, f"ast.Assert found in {rel}")


if __name__ == "__main__":
    unittest.main()

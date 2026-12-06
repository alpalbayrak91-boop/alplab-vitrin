"""Regression & adversarial tests for URL punctuation stripping, ISO prefix-currency
parsing, and RFC 6962 Merkle transparency receipts/inclusion proofs.
"""

from __future__ import annotations

import hashlib
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from is_sevkiyat_06_kaynakli_rapor_mcp.kaynakli_rapor_mcp_verifier import (
    SourceDocument,
    annotate_report_text,
    compute_claims_merkle_root,
    extract_numeric_claims,
    generate_claim_inclusion_proof,
    handle_mcp_request,
    verify_claim_inclusion_proof,
    verify_report_claims,
)


class TestUrlPunctuationPrefixCurrencyAndRfc6962Merkle(unittest.TestCase):
    def test_01_trailing_punctuation_url_matches_clean_source(self) -> None:
        sources = [
            SourceDocument(
                url="https://nlnet.nl/propose/",
                title="NLnet",
                content="Grants range between 5,000 EUR and 50,000 EUR.",
            ),
            SourceDocument(
                url="https://www.renaissancephilanthropy.org/ai-for-math-fund",
                title="AI for Math",
                content="Awards up to 100,000 USD per project.",
            ),
        ]
        report = (
            "NLnet grants reach 50,000 EUR per https://nlnet.nl/propose/.\n"
            "Per https://www.renaissancephilanthropy.org/ai-for-math-fund, cap is 100,000 USD."
        )
        res = verify_report_claims(report, sources)
        self.assertTrue(res["all_claims_grounded"])
        self.assertEqual(res["status_counts"]["OLCUM"], 2)
        self.assertEqual(res["status_counts"]["KAYNAKSIZ"], 0)
        self.assertEqual(res["claims"][0]["matched_url"], "https://nlnet.nl/propose/")
        self.assertEqual(
            res["claims"][1]["matched_url"],
            "https://www.renaissancephilanthropy.org/ai-for-math-fund",
        )

    def test_02_iso_prefix_currency_matches_suffix_currency_both_directions(self) -> None:
        sources = [
            SourceDocument(
                url="https://example.org/eu-call",
                title="EU Call",
                content="Budget ceiling is EUR 50,000 and reserve is USD 100,000.",
            ),
        ]
        report = (
            "Call ceiling is 50,000 EUR and reserve is USD 100,000 (https://example.org/eu-call)."
        )
        res = verify_report_claims(report, sources)
        self.assertTrue(res["all_claims_grounded"])
        self.assertEqual(res["status_counts"]["OLCUM"], 2)
        self.assertEqual(res["claims"][0]["unit"], "EUR")
        self.assertEqual(res["claims"][1]["unit"], "USD")

    def test_03_prefix_currency_swap_flagged_celiskili(self) -> None:
        sources = [
            SourceDocument(
                url="https://example.org/eur-only",
                title="EUR Only",
                content="Grant is EUR 50,000.",
            ),
        ]
        report = "Grant is USD 50,000 (https://example.org/eur-only)."
        res = verify_report_claims(report, sources)
        self.assertFalse(res["all_claims_grounded"])
        self.assertEqual(res["status_counts"]["CELISKILI"], 1)
        self.assertIn("Currency mismatch", res["claims"][0]["reason"])

    def test_04_annotate_preserves_prefix_currency_alignment(self) -> None:
        sources = [
            SourceDocument(
                url="https://example.org/try",
                title="TRY Source",
                content="FX shield floor is TRY 11,500.",
            ),
        ]
        report = "FX shield floor is TRY 11,500; see https://example.org/try."
        out = annotate_report_text(report, sources)
        self.assertTrue(out["all_claims_grounded"])
        self.assertIn("TRY 11,500 [OLCUM]", out["annotated_markdown"])

    def test_05_bare_year_still_skipped_but_currency_year_amount_kept(self) -> None:
        claims = extract_numeric_claims("In 2026 the fee is USD 2026.")
        self.assertEqual(len(claims), 1)
        self.assertEqual(claims[0].normalized_value, "2026")
        self.assertEqual(claims[0].unit, "USD")

    def test_06_rfc6962_merkle_empty_and_single_and_multi_leaf_inclusion_proofs(self) -> None:
        empty_m = compute_claims_merkle_root([])
        self.assertEqual(empty_m["tree_size"], 0)
        self.assertEqual(empty_m["root_sha256"], hashlib.sha256(b"").hexdigest())

        sources = [
            SourceDocument(
                url="https://example.org/k9",
                title="K9",
                content="A is 100 USD, B is 200 USD, C is 300 USD, D is 400 USD, E is 500 USD.",
            ),
        ]
        report = (
            "Items: 100 USD, 200 USD, 300 USD, 400 USD, 500 USD (https://example.org/k9)."
        )
        res = verify_report_claims(report, sources)
        merkle = res["merkle_transparency"]
        self.assertEqual(merkle["standard"], "RFC6962-SHA256")
        self.assertEqual(merkle["tree_size"], 5)
        self.assertEqual(len(merkle["leaf_hashes"]), 5)
        self.assertEqual(len(merkle["root_sha256"]), 64)

        verdicts = res["claims"]
        for idx in range(5):
            proof = generate_claim_inclusion_proof(verdicts, idx)
            self.assertEqual(proof["root_sha256"], merkle["root_sha256"])
            self.assertEqual(proof["leaf_hash"], merkle["leaf_hashes"][idx])
            self.assertTrue(
                verify_claim_inclusion_proof(
                    verdict=verdicts[idx],
                    leaf_index=idx,
                    tree_size=proof["tree_size"],
                    audit_path=proof["audit_path"],
                    expected_root_hex=merkle["root_sha256"],
                )
            )

    def test_07_merkle_inclusion_proof_rejects_tampering_and_bad_inputs(self) -> None:
        sources = [
            SourceDocument(
                url="https://example.org/t",
                title="T",
                content="Fee is 10 USD and tax is 2 USD.",
            ),
        ]
        res = verify_report_claims("Fee 10 USD, tax 2 USD (https://example.org/t).", sources)
        verdicts = res["claims"]
        proof = generate_claim_inclusion_proof(verdicts, 0)
        root = res["merkle_transparency"]["root_sha256"]

        tampered = dict(verdicts[0])
        tampered["status"] = "CELISKILI"
        self.assertFalse(
            verify_claim_inclusion_proof(tampered, 0, 2, proof["audit_path"], root)
        )
        self.assertFalse(
            verify_claim_inclusion_proof(verdicts[0], True, 2, proof["audit_path"], root)  # type: ignore[arg-type]
        )
        self.assertFalse(
            verify_claim_inclusion_proof(verdicts[0], 0, 2, ["deadbeef"], root)
        )
        self.assertFalse(
            verify_claim_inclusion_proof(verdicts[0], 0, 2, proof["audit_path"], "0" * 64)
        )

    def test_08_mcp_jsonrpc_verify_claim_inclusion_proof_tool(self) -> None:
        list_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 10, "method": "tools/list"})
        names = [t["name"] for t in list_resp["result"]["tools"]]
        self.assertIn("verify_claim_inclusion_proof", names)

        sources = [SourceDocument(url="https://example.org/m", title="M", content="Cap 100 USD.")]
        res = verify_report_claims("Cap 100 USD (https://example.org/m).", sources)
        proof = generate_claim_inclusion_proof(res["claims"], 0)

        call_resp = handle_mcp_request(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "verify_claim_inclusion_proof",
                    "arguments": {
                        "verdict": res["claims"][0],
                        "leaf_index": 0,
                        "tree_size": proof["tree_size"],
                        "audit_path": proof["audit_path"],
                        "expected_root_hex": proof["root_sha256"],
                    },
                },
            }
        )
        self.assertFalse(call_resp["result"]["isError"])
        self.assertTrue(call_resp["result"]["structuredContent"]["valid"])


if __name__ == "__main__":
    unittest.main()

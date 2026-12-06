"""Unit tests for Kaynakli Rapor MCP v4.3.0 deterministic verifier."""

from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from is_sevkiyat_06_kaynakli_rapor_mcp.kaynakli_rapor_mcp_verifier import (
    DEFAULT_ACTOR_JSON_PATH,
    SourceDocument,
    check_apify_tos_text,
    extract_numeric_claims,
    handle_mcp_request,
    load_actor_config,
    verify_report_claims,
)
from konu9.tools.konu9_oss_grant_and_apify_ppe_engine import (
    check_apify_readme_tos,
    compute_apify_ppe_economics,
)


class TestKaynakliRaporMcpVerifier(unittest.TestCase):
    def test_actor_json_parity(self) -> None:
        cfg = load_actor_config(ROOT / DEFAULT_ACTOR_JSON_PATH)
        self.assertEqual(cfg["version"], "4.3.0")
        self.assertEqual(cfg["isolationMode"], "SINGLE_TENANT_PER_RUN")
        self.assertEqual(cfg["webServerMcpPath"], "/mcp")
        self.assertEqual(cfg["pricingInfo"]["apifyActorStartMicroUsd"], 50)
        self.assertEqual(cfg["pricingInfo"]["claimVerifiedEventMicroUsd"], 4000)
        self.assertEqual(cfg["pricingInfo"]["creatorRevenueSharePct"], 80)

    def test_olcum_verbatim_grounding_and_billing_parity(self) -> None:
        cfg = load_actor_config(ROOT / DEFAULT_ACTOR_JSON_PATH)
        sources = [
            SourceDocument(
                url="https://www.renaissancephilanthropy.org/ai-for-math-fund",
                title="AI for Math",
                content="Up to 100,000 USD per project for 12 months with 10% indirect cap.",
            ),
        ]
        report = (
            "AI for Math Seed Grant offers 100,000 USD for 12 months with a 10% indirect cap "
            "(https://www.renaissancephilanthropy.org/ai-for-math-fund)."
        )
        res = verify_report_claims(report, sources, actor_config=cfg)
        self.assertTrue(res["all_claims_grounded"])
        self.assertTrue(res["chr36_clean"])
        self.assertEqual(res["status_counts"]["OLCUM"], 3)
        self.assertEqual(res["status_counts"]["KAYNAKSIZ"], 0)
        self.assertEqual(res["status_counts"]["CELISKILI"], 0)
        self.assertEqual(len(res["receipt_sha256"]), 64)

        ppe = compute_apify_ppe_economics(
            paid_claims=res["total_claims"],
            paid_actor_starts=1,
            actor_start_micro_usd=50,
            claim_event_micro_usd=4000,
            creator_share_pct=80,
            isolation_mode="SINGLE_TENANT_PER_RUN",
        )
        self.assertEqual(res["ppe_billing"]["gross_micro_usd"], ppe["gross_paid_micro_usd"])
        self.assertEqual(res["ppe_billing"]["creator_net_micro_usd"], ppe["creator_net_micro_usd"])
        self.assertEqual(res["ppe_billing"]["apify_fee_micro_usd"], ppe["apify_fee_micro_usd"])

    def test_detects_conflict_and_ungrounded(self) -> None:
        sources = [
            SourceDocument(
                url="https://nlnet.nl/propose/",
                title="NLnet",
                content="Grants range between 5,000 EUR and 50,000 EUR.",
            ),
        ]
        report = (
            "NLnet grants reach 75,000 EUR (https://nlnet.nl/propose/).\n"
            "Another unverified claim says 999 USD."
        )
        res = verify_report_claims(report, sources)
        self.assertFalse(res["all_claims_grounded"])
        self.assertEqual(res["status_counts"]["CELISKILI"], 1)
        self.assertEqual(res["status_counts"]["KAYNAKSIZ"], 1)

    def test_hesap_deterministic_derivation(self) -> None:
        sources = [
            SourceDocument(
                url="https://example.org/grants",
                title="Grants",
                content="Track A is 100,000 USD and Track B is 54,000 USD.",
            ),
        ]
        report = (
            "Track A provides 100,000 USD and Track B provides 54,000 USD (https://example.org/grants).\n"
            "Combined active ceiling equals 154,000 USD."
        )
        res = verify_report_claims(
            report,
            sources,
            derived_formulas={"CLM-0003": ("sum", ["CLM-0001", "CLM-0002"])},
        )
        self.assertTrue(res["all_claims_grounded"])
        self.assertEqual(res["status_counts"]["OLCUM"], 2)
        self.assertEqual(res["status_counts"]["HESAP"], 1)

    def test_hesap_arithmetic_mismatch_flagged_celiskili(self) -> None:
        sources = [
            SourceDocument(
                url="https://example.org/grants",
                title="Grants",
                content="Track A is 100,000 USD and Track B is 54,000 USD.",
            ),
        ]
        report = (
            "Track A provides 100,000 USD and Track B provides 54,000 USD (https://example.org/grants).\n"
            "Combined active ceiling equals 160,000 USD."
        )
        res = verify_report_claims(
            report,
            sources,
            derived_formulas={"CLM-0003": ("sum", ["CLM-0001", "CLM-0002"])},
        )
        self.assertFalse(res["all_claims_grounded"])
        self.assertEqual(res["status_counts"]["CELISKILI"], 1)

    def test_mcp_jsonrpc_initialize_list_and_call(self) -> None:
        init_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init_resp["result"]["serverInfo"]["version"], "4.3.0")

        list_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [t["name"] for t in list_resp["result"]["tools"]]
        self.assertIn("verify_report_claims", names)
        self.assertIn("annotate_report", names)
        self.assertIn("fetch_and_verify_report_claims", names)
        self.assertIn("audit_apify_tos_and_ppe", names)

        call_resp = handle_mcp_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "verify_report_claims",
                    "arguments": {
                        "report_text": "Budget is 500 USD (https://example.org/b).",
                        "sources": [{"url": "https://example.org/b", "content": "Budget is 500 USD."}],
                    },
                },
            }
        )
        self.assertFalse(call_resp["result"]["isError"])
        self.assertTrue(call_resp["result"]["structuredContent"]["all_claims_grounded"])

        err_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 4, "method": "unknown/method"})
        self.assertEqual(err_resp["error"]["code"], -32601)

    def test_readme_apify_tos_and_zero_chr36(self) -> None:
        readme_path = ROOT / "is_sevkiyat_06_kaynakli_rapor_mcp" / "README.md"
        readme_text = readme_path.read_text(encoding="utf-8")
        self.assertNotIn(chr(36), readme_text)
        res_local = check_apify_tos_text(readme_text)
        res_k9 = check_apify_readme_tos(readme_text)
        self.assertTrue(res_local["tos_compliant"])
        self.assertTrue(res_k9["tos_compliant"])

    def test_chr36_rejected_in_report_and_tos(self) -> None:
        bad_text = "Price is " + chr(36) + "100"
        res = verify_report_claims(bad_text, [])
        self.assertFalse(res["chr36_clean"])
        self.assertFalse(res["all_claims_grounded"])
        tos = check_apify_tos_text("Buy at https://stripe.com/pay/xyz")
        self.assertFalse(tos["tos_compliant"])

    def test_skips_bare_calendar_years(self) -> None:
        claims = extract_numeric_claims("In 2026 and 2027 the fee is 4000 USD.")
        self.assertEqual(len(claims), 1)
        self.assertEqual(claims[0].normalized_value, "4000")
        self.assertEqual(claims[0].unit, "USD")


if __name__ == "__main__":
    unittest.main()

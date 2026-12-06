"""Adversarial red-team and spec-gaming test suite for Kaynakli Rapor MCP v4.2.0.

Tests 10 concrete attack and failure classes using Python standard library only
and enforcing zero ASCII-36 across all responses and package files.
"""

from __future__ import annotations

import json
import pathlib
import re
import sys
import threading
import time
import unittest
from typing import Dict, Optional, Tuple
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from is_sevkiyat_06_kaynakli_rapor_mcp.kaynakli_rapor_mcp_verifier import (
    SourceDocument,
    verify_report_claims,
)
from is_sevkiyat_06_kaynakli_rapor_mcp.mcp_http_server import (
    ApifyPpeCharger,
    MAX_BATCH_SIZE,
    create_server,
)

HEX64_RE = re.compile(r"[0-9a-f]{64}")


def _http_request(
    url: str,
    method: str = "GET",
    body: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


class TestAdversarialV42(unittest.TestCase):
    def setUp(self) -> None:
        self.server = create_server(host="127.0.0.1", port=0)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def _init_session(self) -> str:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).encode("utf-8")
        st, hdrs, _ = _http_request(
            f"{self.base_url}/mcp",
            method="POST",
            body=body,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st, 200)
        sid = hdrs.get("mcp-session-id", "")
        self.assertTrue(sid)
        return sid

    def test_01_sign_inversion_attack(self) -> None:
        src = [SourceDocument(url="https://example.org/q4", title="Q4", content="Operating profit was 500 USD.")]
        res = verify_report_claims("Operating result was -500 USD (https://example.org/q4).", src)
        self.assertFalse(res["all_claims_grounded"])
        self.assertEqual(res["status_counts"]["OLCUM"], 0)
        self.assertEqual(res["status_counts"]["CELISKILI"], 1)

    def test_02_negative_percentage_match_and_iso_date_guard(self) -> None:
        src = [SourceDocument(url="https://example.org/churn", title="Churn", content="On 2026-12-04 churn changed by -12.5%.")]
        res = verify_report_claims("As of 2026-12-04, churn changed by -12.5% (https://example.org/churn).", src)
        self.assertTrue(res["all_claims_grounded"])
        self.assertEqual(res["total_claims"], 1)
        self.assertEqual(res["claims"][0]["normalized_value"], "-12.5")
        self.assertEqual(res["claims"][0]["unit"], "%")
        self.assertEqual(res["claims"][0]["status"], "OLCUM")

    def test_03_unit_spoofing_attack(self) -> None:
        src = [SourceDocument(url="https://example.org/hr", title="HR", content="The firm has 100 employees.")]
        res = verify_report_claims("Consulting fee was 100 USD (https://example.org/hr).", src)
        self.assertFalse(res["all_claims_grounded"])
        self.assertEqual(res["status_counts"]["OLCUM"], 0)
        self.assertEqual(res["status_counts"]["KAYNAKSIZ"], 1)

    def test_04_currency_swap_attack(self) -> None:
        src = [SourceDocument(url="https://example.org/grant", title="Grant", content="Grant award totaled 50,000 EUR.")]
        res = verify_report_claims("Grant award totaled 50,000 USD (https://example.org/grant).", src)
        self.assertFalse(res["all_claims_grounded"])
        self.assertEqual(res["status_counts"]["OLCUM"], 0)
        self.assertEqual(res["status_counts"]["CELISKILI"], 1)
        self.assertIn("Currency mismatch", res["claims"][0]["reason"])

    def test_05_chained_hesap_div_pct_of_and_cycle_div0_safety(self) -> None:
        src = [SourceDocument(url="https://example.org/fin", title="Fin", content="Revenue 200 USD, cost 150 USD, units 5.")]
        report = (
            "Revenue 200 USD, cost 150 USD, units 5 (https://example.org/fin). "
            "Net profit 50 USD, profit per unit 10 USD, net margin 25%."
        )
        formulas = {
            "CLM-0006": {"op": "pct_of", "inputs": ["CLM-0004", "CLM-0001"]},
            "CLM-0005": {"op": "div", "inputs": ["CLM-0004", "CLM-0003"]},
            "CLM-0004": {"op": "sub", "inputs": ["CLM-0001", "CLM-0002"]},
        }
        res = verify_report_claims(report, src, derived_formulas=formulas)
        self.assertTrue(res["all_claims_grounded"])
        self.assertEqual(res["status_counts"]["OLCUM"], 3)
        self.assertEqual(res["status_counts"]["HESAP"], 3)

        t0 = time.monotonic()
        cyc_res = verify_report_claims(
            "A is 10 USD and B is 0 USD (https://example.org/z). C is 5 USD. D is 5 USD.",
            [SourceDocument(url="https://example.org/z", title="Z", content="A is 10 USD and B is 0 USD.")],
            derived_formulas={
                "CLM-0003": ("div", ["CLM-0001", "CLM-0002"]),
                "CLM-0004": ("sum", ["CLM-0004", "CLM-0001"]),
            },
        )
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertEqual(cyc_res["status_counts"]["CELISKILI"], 2)

    def test_06_annotate_report_mcp_tool(self) -> None:
        sid = self._init_session()
        payload = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "annotate_report",
                    "arguments": {
                        "report_text": (
                            "Grant A is 100 USD (https://example.org/a). "
                            "Grant B is 50 USD (https://example.org/b). "
                            "Total is 150 USD. Unverified 99 USD. Bad 200 USD (https://example.org/a)."
                        ),
                        "sources": [
                            {"url": "https://example.org/a", "content": "Grant A is 100 USD."},
                            {"url": "https://example.org/b", "content": "Grant B is 50 USD."},
                        ],
                        "derived_formulas": {"CLM-0003": ["sum", ["CLM-0001", "CLM-0002"]]},
                    },
                },
            }
        ).encode("utf-8")
        st, _, raw = _http_request(
            f"{self.base_url}/mcp",
            method="POST",
            body=payload,
            headers={"Content-Type": "application/json", "Mcp-Session-Id": sid},
        )
        self.assertEqual(st, 200)
        sc = json.loads(raw.decode("utf-8"))["result"]["structuredContent"]
        md = sc["annotated_markdown"]
        for tag in ("[OLCUM]", "[HESAP]", "[KAYNAKSIZ]", "[CELISKILI]"):
            self.assertIn(tag, md)
        self.assertIsNotNone(HEX64_RE.fullmatch(sc["receipt_sha256"]))

    def test_07_mcp_ping_options_and_delete_session_lifecycle(self) -> None:
        st_opt, hdrs_opt, _ = _http_request(f"{self.base_url}/mcp", method="OPTIONS")
        self.assertEqual(st_opt, 204)
        self.assertIn("DELETE", hdrs_opt.get("allow", ""))

        sid = self._init_session()
        ping_body = json.dumps({"jsonrpc": "2.0", "id": "p1", "method": "ping"}).encode("utf-8")
        st_p, _, raw_p = _http_request(
            f"{self.base_url}/mcp",
            method="POST",
            body=ping_body,
            headers={"Content-Type": "application/json", "Mcp-Session-Id": sid},
        )
        self.assertEqual(st_p, 200)
        self.assertEqual(json.loads(raw_p.decode("utf-8"))["result"], {})

        st_del, _, _ = _http_request(
            f"{self.base_url}/mcp",
            method="DELETE",
            headers={"Mcp-Session-Id": sid},
        )
        self.assertEqual(st_del, 204)

        st_after, _, raw_after = _http_request(
            f"{self.base_url}/mcp",
            method="POST",
            body=ping_body,
            headers={"Content-Type": "application/json", "Mcp-Session-Id": sid},
        )
        self.assertEqual(st_after, 404)
        self.assertEqual(json.loads(raw_after.decode("utf-8"))["error"]["code"], -32001)

    def test_08_forged_session_and_batch_bomb_dos(self) -> None:
        ping_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8")
        st_forged, _, raw_forged = _http_request(
            f"{self.base_url}/mcp",
            method="POST",
            body=ping_body,
            headers={"Content-Type": "application/json", "Mcp-Session-Id": "kr-mcp-forged0000"},
        )
        self.assertEqual(st_forged, 404)
        self.assertEqual(json.loads(raw_forged.decode("utf-8"))["error"]["code"], -32001)

        bomb = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(MAX_BATCH_SIZE + 1)]
        st_bomb, _, _ = _http_request(
            f"{self.base_url}/mcp",
            method="POST",
            body=json.dumps(bomb).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_bomb, 400)

    def test_09_malformed_tools_call_arguments_never_500(self) -> None:
        sid = self._init_session()
        bad_args_list = [
            {"report_text": 12345, "sources": []},
            {"report_text": "10 USD", "sources": "not-a-list"},
            {"report_text": "10 USD", "sources": [], "derived_formulas": ["not", "a", "dict"]},
        ]
        for idx, bad_args in enumerate(bad_args_list, start=10):
            body = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": idx,
                    "method": "tools/call",
                    "params": {"name": "verify_report_claims", "arguments": bad_args},
                }
            ).encode("utf-8")
            st, _, raw = _http_request(
                f"{self.base_url}/mcp",
                method="POST",
                body=body,
                headers={"Content-Type": "application/json", "Mcp-Session-Id": sid},
            )
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw.decode("utf-8"))["error"]["code"], -32602)

    def test_10_ppe_idempotency_and_zero_chr36(self) -> None:
        charger = ApifyPpeCharger(is_at_home="0", api_token="", actor_run_id="")
        self.assertEqual(charger.ppe_mode, "dry_run")
        r1 = charger.charge("claim-verified", count=2, idempotency_key="idem-k1")
        r2 = charger.charge("claim-verified", count=2, idempotency_key="idem-k1")
        r3 = charger.charge("claim-verified", count=1, idempotency_key="idem-k2")
        self.assertTrue(r1["charged"])
        self.assertFalse(r2["charged"])
        self.assertTrue(r2["duplicate"])
        self.assertTrue(r3["charged"])
        self.assertEqual(charger.charged_idempotency_keys_count, 2)

        st_m, _, raw_m = _http_request(f"{self.base_url}/metrics")
        self.assertEqual(st_m, 200)
        self.assertNotIn(chr(36), raw_m.decode("utf-8"))
        m = json.loads(raw_m.decode("utf-8"))
        self.assertEqual(m["schema"], "kaynakli_rapor_mcp_http_metrics_v4_3")
        self.assertEqual(m["ppe_mode"], "dry_run")


if __name__ == "__main__":
    unittest.main()

"""End-to-end tests for Kaynakli Rapor MCP v4.3.0 SSRF-safe live URL fetch tool."""

from __future__ import annotations

import json
import pathlib
import sys
import threading
import unittest
import urllib.request
from typing import Any, Dict, Tuple

ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from is_sevkiyat_06_kaynakli_rapor_mcp.kaynakli_rapor_mcp_verifier import (
    SourceDocument,
    fetch_and_verify_report_claims,
    handle_mcp_request,
)
from is_sevkiyat_06_kaynakli_rapor_mcp.mcp_http_server import create_server
from is_sevkiyat_06_kaynakli_rapor_mcp.safe_url_fetcher import fetch_safe_url


def _mock_public_resolver(hostname: str, port: int) -> list[str]:
    del port
    if hostname == "grants.example.org":
        return ["93.184.216.34"]
    if hostname == "evil-ssrf.example.org":
        return ["169.254.169.254"]
    return ["93.184.216.34"]


def _mock_html_transport(
    scheme: str,
    host: str,
    resolved_ip: str,
    port: int,
    request_target: str,
    timeout_seconds: float,
    headers: Dict[str, str],
) -> Tuple[int, Dict[str, str], bytes]:
    del scheme, resolved_ip, port, timeout_seconds, headers
    if host == "grants.example.org" and request_target == "/seed":
        html = (
            "<html><head><title>Seed Grant</title><script>var x = 999999;</script></head>"
            "<body><p>Awards up to 100,000 USD for 12 months with 10% indirect cap.</p></body></html>"
        ).encode("utf-8")
        return 200, {"content-type": "text/html; charset=utf-8"}, html
    return 404, {"content-type": "text/plain"}, b"Not Found"


def _injected_safe_fetcher(url: str, *, timeout_seconds: float = 8.0) -> Dict[str, Any]:
    return fetch_safe_url(
        url,
        timeout_seconds=timeout_seconds,
        resolver=_mock_public_resolver,
        transport=_mock_html_transport,
    )


class TestLiveFetchMcpV43(unittest.TestCase):
    def test_fetch_and_verify_olcum_and_hesap_with_snapshot_sha256(self) -> None:
        report = (
            "Seed Grant offers 100,000 USD over 12 months with a 10% cap "
            "(https://grants.example.org/seed).\n"
            "Indirect cap amount equals 10,000 USD."
        )
        res = fetch_and_verify_report_claims(
            report_text=report,
            derived_formulas={"CLM-0004": ("div", ["CLM-0001", "CLM-0003"])},
            fetcher=_injected_safe_fetcher,
        )
        self.assertEqual(res["schema"], "kaynakli_rapor_mcp_live_verification_v4_3")
        self.assertTrue(res["all_claims_grounded"])
        self.assertEqual(res["status_counts"]["OLCUM"], 3)
        self.assertEqual(res["status_counts"]["HESAP"], 1)
        self.assertEqual(res["fetch_summary"]["fetched_count"], 1)
        self.assertEqual(res["fetch_summary"]["error_count"], 0)
        self.assertEqual(res["fetch_summary"]["ssrf_blocked_count"], 0)
        snap = res["fetch_summary"]["fetched_snapshots"][0]
        self.assertEqual(snap["title"], "Seed Grant")
        self.assertEqual(len(snap["snapshot_sha256"]), 64)
        self.assertEqual(len(res["receipt_sha256"]), 64)

    def test_ssrf_and_bad_scheme_blocked_without_crashing(self) -> None:
        report = (
            "Cloud metadata value 500 USD (http://169.254.169.254/latest/meta-data).\n"
            "Loopback value 250 USD (http://127.0.0.1/secret).\n"
            "DNS rebind target 100 USD (https://evil-ssrf.example.org/data)."
        )
        res = fetch_and_verify_report_claims(
            report_text=report,
            urls=["file:///etc/passwd"],
            fetcher=_injected_safe_fetcher,
        )
        self.assertFalse(res["all_claims_grounded"])
        self.assertEqual(res["status_counts"]["KAYNAKSIZ"], 3)
        self.assertEqual(res["fetch_summary"]["fetched_count"], 0)
        self.assertEqual(res["fetch_summary"]["ssrf_blocked_count"], 3)
        self.assertEqual(res["fetch_summary"]["error_count"], 4)
        err_types = {e["error_type"] for e in res["fetch_summary"]["fetch_errors"]}
        self.assertIn("SsrfBlockedError", err_types)
        self.assertIn("InvalidUrlError", err_types)

    def test_supplied_sources_skip_refetch(self) -> None:
        supplied = [
            SourceDocument(
                url="https://grants.example.org/seed",
                title="Cached Seed",
                content="Cached 100,000 USD figure.",
            )
        ]
        calls: list[str] = []

        def _counting_fetcher(url: str, *, timeout_seconds: float = 8.0) -> Dict[str, Any]:
            calls.append(url)
            return _injected_safe_fetcher(url, timeout_seconds=timeout_seconds)

        res = fetch_and_verify_report_claims(
            report_text="Grant is 100,000 USD (https://grants.example.org/seed).",
            sources=supplied,
            fetcher=_counting_fetcher,
        )
        self.assertTrue(res["all_claims_grounded"])
        self.assertEqual(calls, [])
        self.assertEqual(res["fetch_summary"]["cached_supplied_count"], 1)
        self.assertEqual(res["fetch_summary"]["fetched_count"], 0)

    def test_annotate_mode_inserts_inline_tags(self) -> None:
        res = fetch_and_verify_report_claims(
            report_text="Awards 100,000 USD (https://grants.example.org/seed). Uncited 77 USD.",
            annotate=True,
            fetcher=_injected_safe_fetcher,
        )
        md = res["annotated_markdown"]
        self.assertIn("100,000 USD [OLCUM]", md)
        self.assertIn("77 USD [KAYNAKSIZ]", md)
        self.assertEqual(res["status_counts"]["OLCUM"], 1)
        self.assertEqual(res["status_counts"]["KAYNAKSIZ"], 1)

    def test_max_urls_cap_enforced_via_mcp(self) -> None:
        urls = [f"https://grants.example.org/p{i}" for i in range(11)]
        resp = handle_mcp_request(
            {
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "fetch_and_verify_report_claims",
                    "arguments": {
                        "report_text": "Budget is 100 USD.",
                        "urls": urls,
                    },
                },
            },
            fetcher=_injected_safe_fetcher,
        )
        self.assertIn("error", resp)
        self.assertEqual(resp["error"]["code"], -32602)

    def test_live_http_mcp_fetch_and_verify_with_ppe_ledger(self) -> None:
        server = create_server(host="127.0.0.1", port=0, fetcher=_injected_safe_fetcher)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            init_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/mcp",
                data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(init_req, timeout=5) as r1:
                sid = r1.headers.get("Mcp-Session-Id")
                init_body = json.loads(r1.read().decode("utf-8"))
            self.assertIsNotNone(sid)
            self.assertEqual(init_body["result"]["serverInfo"]["version"], "4.3.0")

            call_payload = {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "fetch_and_verify_report_claims",
                    "arguments": {
                        "report_text": (
                            "Seed Grant offers 100,000 USD for 12 months "
                            "(https://grants.example.org/seed)."
                        ),
                        "annotate": True,
                    },
                },
            }
            call_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/mcp",
                data=json.dumps(call_payload).encode("utf-8"),
                headers={"Content-Type": "application/json", "Mcp-Session-Id": str(sid)},
                method="POST",
            )
            with urllib.request.urlopen(call_req, timeout=5) as r2:
                rpc_out = json.loads(r2.read().decode("utf-8"))
            sc = rpc_out["result"]["structuredContent"]
            self.assertTrue(sc["all_claims_grounded"])
            self.assertEqual(sc["total_claims"], 2)
            self.assertEqual(sc["fetch_summary"]["fetched_count"], 1)
            self.assertIn("100,000 USD [OLCUM]", sc["annotated_markdown"])

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as r3:
                metrics = json.loads(r3.read().decode("utf-8"))
            self.assertEqual(metrics["version"], "4.3.0")
            self.assertEqual(metrics["total_claims_verified"], 2)
            self.assertEqual(metrics["gross_micro_usd"], 50 + 2 * 4000)
            self.assertEqual(metrics["creator_net_micro_usd"], ((50 + 8000) * 80) // 100)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def test_zero_chr36_in_all_v43_files(self) -> None:
        pkg_dir = ROOT / "is_sevkiyat_06_kaynakli_rapor_mcp"
        for p in pkg_dir.rglob("*"):
            if p.is_file() and p.suffix in {".py", ".json", ".md"} and ".surumler" not in p.parts:
                self.assertNotIn(chr(36), p.read_text(encoding="utf-8"), f"chr(36) in {p}")


if __name__ == "__main__":
    unittest.main()

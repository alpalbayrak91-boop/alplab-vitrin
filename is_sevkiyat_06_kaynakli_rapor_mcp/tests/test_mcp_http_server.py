"""End-to-end live HTTP tests for Kaynakli Rapor MCP Standby Server (v4.1.0)."""

from __future__ import annotations

import json
import pathlib
import threading
import unittest
from typing import Any, Dict, Optional, Tuple
import urllib.error
import urllib.request

from is_sevkiyat_06_kaynakli_rapor_mcp.mcp_http_server import create_server

ACTOR_DIR = pathlib.Path(__file__).resolve().parent.parent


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
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()), exc.read()


class TestKaynakliRaporMcpHttpServer(unittest.TestCase):
    def setUp(self) -> None:
        self.server = create_server(host="127.0.0.1", port=0, max_body_bytes=4096)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def test_standby_readiness_probes_and_health(self) -> None:
        status, _, raw = _http_request(f"{self.base_url}/health")
        self.assertEqual(status, 200)
        data = json.loads(raw.decode("utf-8"))
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["mcp_path"], "/mcp")
        self.assertEqual(data["isolation_mode"], "SINGLE_TENANT_PER_RUN")
        self.assertTrue(data["standby_ready"])

        # Apify Standby readiness probe on GET /mcp
        status_probe, _, raw_probe = _http_request(
            f"{self.base_url}/mcp",
            headers={"x-apify-container-server-readiness-probe": "1"},
        )
        self.assertEqual(status_probe, 200)
        probe_data = json.loads(raw_probe.decode("utf-8"))
        self.assertTrue(probe_data["standby_ready"])

        # Plain GET /mcp without readiness probe returns 405
        status_405, _, _ = _http_request(f"{self.base_url}/mcp")
        self.assertEqual(status_405, 405)

    def test_full_mcp_lifecycle_and_ppe_metrics(self) -> None:
        # 1. initialize
        init_payload = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
        ).encode("utf-8")
        status, hdrs, raw = _http_request(
            f"{self.base_url}/mcp",
            method="POST",
            body=init_payload,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        sid = hdrs.get("Mcp-Session-Id")
        self.assertIsNotNone(sid)
        init_resp = json.loads(raw.decode("utf-8"))
        self.assertEqual(init_resp["result"]["protocolVersion"], "2025-03-26")

        # 2. notifications/initialized -> 202 Accepted
        notif_payload = json.dumps(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}
        ).encode("utf-8")
        status_n, _, raw_n = _http_request(
            f"{self.base_url}/mcp",
            method="POST",
            body=notif_payload,
            headers={"Content-Type": "application/json", "Mcp-Session-Id": str(sid)},
        )
        self.assertEqual(status_n, 202)
        self.assertEqual(raw_n, b"")

        # 3. tools/call -> verify_report_claims
        call_payload = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "verify_report_claims",
                    "arguments": {
                        "report_text": (
                            "Grant A provides 100,000 USD (https://example.org/a). "
                            "Grant B provides 50,000 USD (https://example.org/b). "
                            "Combined funding is 150,000 USD."
                        ),
                        "sources": [
                            {
                                "url": "https://example.org/a",
                                "title": "Grant A",
                                "content": "Maximum award is 100,000 USD.",
                            },
                            {
                                "url": "https://example.org/b",
                                "title": "Grant B",
                                "content": "Maximum award is 50,000 USD.",
                            },
                        ],
                        "derived_formulas": {
                            "CLM-0003": ["sum", ["CLM-0001", "CLM-0002"]]
                        },
                    },
                },
            }
        ).encode("utf-8")
        status_c, _, raw_c = _http_request(
            f"{self.base_url}/mcp",
            method="POST",
            body=call_payload,
            headers={"Content-Type": "application/json", "Mcp-Session-Id": str(sid)},
        )
        self.assertEqual(status_c, 200)
        self.assertNotIn(chr(36), raw_c.decode("utf-8"))
        call_resp = json.loads(raw_c.decode("utf-8"))
        sc = call_resp["result"]["structuredContent"]
        self.assertTrue(sc["all_claims_grounded"])
        self.assertEqual(sc["status_counts"]["OLCUM"], 2)
        self.assertEqual(sc["status_counts"]["HESAP"], 1)
        self.assertEqual(len(sc["receipt_sha256"]), 64)

        # 4. GET /metrics checks integer micro_usd PPE accounting
        status_m, _, raw_m = _http_request(f"{self.base_url}/metrics")
        self.assertEqual(status_m, 200)
        metrics = json.loads(raw_m.decode("utf-8"))
        self.assertEqual(metrics["actor_starts_charged"], 1)
        self.assertEqual(metrics["total_claims_verified"], 3)
        # 50 + 3 * 4000 = 12050 micro_usd; 80% creator = 9640; apify fee = 2410
        self.assertEqual(metrics["gross_micro_usd"], 12050)
        self.assertEqual(metrics["creator_net_micro_usd"], 9640)
        self.assertEqual(metrics["apify_fee_micro_usd"], 2410)
        self.assertEqual(metrics["gross_usd"], "0.012050 USD")
        self.assertTrue(metrics["chr36_clean"])

    def test_batch_rpc_and_tos_audit(self) -> None:
        readme_text = (ACTOR_DIR / "README.md").read_text(encoding="utf-8")
        batch_payload = json.dumps(
            [
                {"jsonrpc": "2.0", "id": "b1", "method": "tools/list"},
                {
                    "jsonrpc": "2.0",
                    "id": "b2",
                    "method": "tools/call",
                    "params": {
                        "name": "audit_apify_tos_and_ppe",
                        "arguments": {"readme_text": readme_text},
                    },
                },
            ]
        ).encode("utf-8")
        status, _, raw = _http_request(
            f"{self.base_url}/mcp",
            method="POST",
            body=batch_payload,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        items = json.loads(raw.decode("utf-8"))
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["id"], "b1")
        self.assertTrue(items[1]["result"]["structuredContent"]["tos_compliant"])

    def test_error_gates_413_400_404(self) -> None:
        # Oversized body -> 413
        big_body = b"{" + b"a" * 5000 + b"}"
        status_413, _, _ = _http_request(
            f"{self.base_url}/mcp",
            method="POST",
            body=big_body,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status_413, 413)

        # Malformed JSON -> 400 + -32700
        status_400, _, raw_400 = _http_request(
            f"{self.base_url}/mcp",
            method="POST",
            body=b"{not-json",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status_400, 400)
        self.assertEqual(json.loads(raw_400.decode("utf-8"))["error"]["code"], -32700)

        # Unknown route -> 404
        status_404, _, _ = _http_request(f"{self.base_url}/nonexistent")
        self.assertEqual(status_404, 404)

    def test_package_files_structure_and_zero_chr36(self) -> None:
        dockerfile = (ACTOR_DIR / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("mcp_http_server.py", dockerfile)
        self.assertIn("USER actor", dockerfile)

        input_schema = json.loads(
            (ACTOR_DIR / ".actor" / "input_schema.json").read_text(encoding="utf-8")
        )
        self.assertEqual(input_schema["schemaVersion"], 1)
        self.assertIn("report_text", input_schema["properties"])
        self.assertIn("sources", input_schema["properties"])

        # Zero ASCII-36 across all package text files
        for p in ACTOR_DIR.rglob("*"):
            if p.is_file() and p.suffix in (".py", ".json", ".md", ""):
                if "__pycache__" in p.parts:
                    continue
                txt = p.read_text(encoding="utf-8")
                self.assertNotIn(chr(36), txt, f"Forbidden ASCII-36 in {p}")


if __name__ == "__main__":
    unittest.main()

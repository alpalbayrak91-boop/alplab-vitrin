"""Live HTTP E2E tests for PPE idempotency, DNS-rebinding Origin guard,
synthetic Apify auto-bill protection, bounded Standby memory, and RFC 6962
Merkle inclusion proof verification over /mcp.
"""

from __future__ import annotations

import io
import json
import pathlib
import sys
import threading
import time
import unittest
from typing import Any, Dict, List, Optional, Tuple
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from is_sevkiyat_06_kaynakli_rapor_mcp.kaynakli_rapor_mcp_verifier import (
    generate_claim_inclusion_proof,
)
from is_sevkiyat_06_kaynakli_rapor_mcp.mcp_http_server import (
    ApifyPpeCharger,
    create_server,
    is_origin_allowed,
    sanitize_idempotency_key,
)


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


class _FakeHttpResponse:
    def __init__(self, status: int = 201, body: bytes = b"{}") -> None:
        self.status = status
        self._buf = io.BytesIO(body)

    def read(self) -> bytes:
        return self._buf.read()

    def __enter__(self) -> "_FakeHttpResponse":
        return self

    def __exit__(self, *args: Any) -> None:
        return None


class TestHttpHardeningAndMerkleE2E(unittest.TestCase):
    def setUp(self) -> None:
        self.server = create_server(
            host="127.0.0.1",
            port=0,
            allowed_origins=["https://trusted.alplab.example"],
        )
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def _init_session(self, extra_headers: Optional[Dict[str, str]] = None) -> str:
        hdrs = {"Content-Type": "application/json"}
        if extra_headers:
            hdrs.update(extra_headers)
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).encode("utf-8")
        st, resp_hdrs, _ = _http_request(f"{self.base_url}/mcp", method="POST", body=body, headers=hdrs)
        self.assertEqual(st, 200)
        self.assertEqual(resp_hdrs.get("mcp-protocol-version"), "2025-03-26")
        sid = resp_hdrs.get("mcp-session-id", "")
        self.assertTrue(sid)
        return sid

    def _sample_verify_rpc(self, rpc_id: Any = 10) -> bytes:
        return json.dumps(
            {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": "tools/call",
                "params": {
                    "name": "verify_report_claims",
                    "arguments": {
                        "report_text": (
                            "Grant A is 100,000 USD (https://example.org/a). "
                            "Grant B is 50,000 USD (https://example.org/b)."
                        ),
                        "sources": [
                            {"url": "https://example.org/a", "content": "Award is 100,000 USD."},
                            {"url": "https://example.org/b", "content": "Award is 50,000 USD."},
                        ],
                    },
                },
            }
        ).encode("utf-8")

    def test_01_explicit_http_idempotency_key_prevents_double_billing(self) -> None:
        payload = self._sample_verify_rpc(rpc_id="req-1")
        hdrs = {"Content-Type": "application/json", "Idempotency-Key": "client-retry-key-001"}
        st1, _, _ = _http_request(f"{self.base_url}/mcp", method="POST", body=payload, headers=hdrs)
        st2, _, _ = _http_request(f"{self.base_url}/mcp", method="POST", body=payload, headers=hdrs)
        self.assertEqual(st1, 200)
        self.assertEqual(st2, 200)

        _, _, raw_m = _http_request(f"{self.base_url}/metrics")
        metrics = json.loads(raw_m.decode("utf-8"))
        self.assertEqual(metrics["total_claims_verified"], 2)
        self.assertEqual(metrics["duplicate_charges_prevented"], 1)
        self.assertEqual(metrics["gross_micro_usd"], 8000)

    def test_02_session_deterministic_retry_prevents_double_billing_without_header(self) -> None:
        sid = self._init_session()
        payload = self._sample_verify_rpc(rpc_id=42)
        hdrs = {"Content-Type": "application/json", "Mcp-Session-Id": sid}
        st1, _, _ = _http_request(f"{self.base_url}/mcp", method="POST", body=payload, headers=hdrs)
        st2, _, _ = _http_request(f"{self.base_url}/mcp", method="POST", body=payload, headers=hdrs)
        self.assertEqual(st1, 200)
        self.assertEqual(st2, 200)

        _, _, raw_m = _http_request(f"{self.base_url}/metrics")
        metrics = json.loads(raw_m.decode("utf-8"))
        self.assertEqual(metrics["actor_starts_charged"], 1)
        self.assertEqual(metrics["total_claims_verified"], 2)
        self.assertEqual(metrics["duplicate_charges_prevented"], 1)
        self.assertEqual(metrics["gross_micro_usd"], 8050)

    def test_03_batch_idempotency_key_charges_each_item_once_and_dedups_retry(self) -> None:
        batch = json.dumps(
            [
                json.loads(self._sample_verify_rpc(rpc_id="b1").decode("utf-8")),
                json.loads(self._sample_verify_rpc(rpc_id="b2").decode("utf-8")),
            ]
        ).encode("utf-8")
        hdrs = {"Content-Type": "application/json", "Idempotency-Key": "batch-key-77"}
        st1, _, _ = _http_request(f"{self.base_url}/mcp", method="POST", body=batch, headers=hdrs)
        st2, _, _ = _http_request(f"{self.base_url}/mcp", method="POST", body=batch, headers=hdrs)
        self.assertEqual(st1, 200)
        self.assertEqual(st2, 200)

        _, _, raw_m = _http_request(f"{self.base_url}/metrics")
        metrics = json.loads(raw_m.decode("utf-8"))
        self.assertEqual(metrics["total_claims_verified"], 4)
        self.assertEqual(metrics["duplicate_charges_prevented"], 2)

    def test_04_live_charger_skips_synthetic_apify_actor_start_post(self) -> None:
        sent_requests: List[urllib.request.Request] = []

        def fake_opener(req: urllib.request.Request, timeout: float = 5.0) -> _FakeHttpResponse:
            sent_requests.append(req)
            return _FakeHttpResponse(status=201)

        charger = ApifyPpeCharger(
            is_at_home="1",
            api_token="tok-test",
            actor_run_id="run-xyz",
            opener=fake_opener,
        )
        self.assertEqual(charger.ppe_mode, "live")
        r_start = charger.charge("apify-actor-start", count=1, idempotency_key="start:s1")
        self.assertTrue(r_start["charged"])
        self.assertTrue(r_start["synthetic_auto_billed"])
        self.assertEqual(len(sent_requests), 0)

        r_claim = charger.charge("claim-verified", count=3, idempotency_key="hdr:k99")
        self.assertTrue(r_claim["charged"])
        self.assertEqual(len(sent_requests), 1)
        self.assertEqual(sent_requests[0].get_header("Idempotency-key"), "hdr:k99")

        r_dup = charger.charge("claim-verified", count=3, idempotency_key="hdr:k99")
        self.assertFalse(r_dup["charged"])
        self.assertTrue(r_dup["duplicate"])
        self.assertEqual(len(sent_requests), 1)

    def test_05_dns_rebinding_origin_guard_rejects_untrusted_origins(self) -> None:
        bad_origins = [
            "https://evil.example",
            "http://apify.com.evil.example",
            "http://console.apify.com",
            "null",
            "javascript:alert(1)",
            "https://127.0.0.1/extra/path",
        ]
        for origin in bad_origins:
            self.assertFalse(is_origin_allowed(origin, ["https://trusted.alplab.example"]), origin)

        ping_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8")
        st_post, _, raw_post = _http_request(
            f"{self.base_url}/mcp",
            method="POST",
            body=ping_body,
            headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
        )
        self.assertEqual(st_post, 403)
        self.assertEqual(json.loads(raw_post.decode("utf-8"))["error"]["code"], -32003)

        st_opt, _, _ = _http_request(
            f"{self.base_url}/mcp",
            method="OPTIONS",
            headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(st_opt, 403)

        st_del, _, _ = _http_request(
            f"{self.base_url}/mcp",
            method="DELETE",
            headers={"Origin": "https://evil.example", "Mcp-Session-Id": "kr-mcp-x"},
        )
        self.assertEqual(st_del, 403)

        _, _, raw_m = _http_request(f"{self.base_url}/metrics")
        self.assertEqual(json.loads(raw_m.decode("utf-8"))["rejected_origin_requests"], 3)

    def test_06_dns_rebinding_origin_guard_allows_trusted_and_loopback_origins(self) -> None:
        good_origins = [
            "http://127.0.0.1:8080",
            "http://localhost:3000",
            "https://console.apify.com",
            "https://my-actor.apify.actor",
            "https://trusted.alplab.example",
        ]
        for origin in good_origins:
            self.assertTrue(is_origin_allowed(origin, ["https://trusted.alplab.example"]), origin)

        st_opt, hdrs_opt, _ = _http_request(
            f"{self.base_url}/mcp",
            method="OPTIONS",
            headers={"Origin": "https://console.apify.com"},
        )
        self.assertEqual(st_opt, 204)
        self.assertEqual(hdrs_opt.get("access-control-allow-origin"), "https://console.apify.com")
        self.assertIn("Idempotency-Key", hdrs_opt.get("access-control-allow-headers", ""))
        self.assertIn("MCP-Protocol-Version", hdrs_opt.get("access-control-allow-headers", ""))

    def test_07_standby_session_ttl_and_max_sessions_eviction(self) -> None:
        bounded_srv = create_server(
            host="127.0.0.1",
            port=0,
            max_sessions=2,
            session_ttl_seconds=0.12,
            max_charge_events=2,
        )
        b_port = bounded_srv.server_address[1]
        b_url = f"http://127.0.0.1:{b_port}"
        b_thread = threading.Thread(target=bounded_srv.serve_forever, daemon=True)
        b_thread.start()
        try:
            init_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).encode("utf-8")
            sids: List[str] = []
            for _ in range(3):
                st, hdrs, _ = _http_request(
                    f"{b_url}/mcp",
                    method="POST",
                    body=init_body,
                    headers={"Content-Type": "application/json"},
                )
                self.assertEqual(st, 200)
                sids.append(hdrs["mcp-session-id"])
                time.sleep(0.01)

            # max_sessions=2 -> oldest sids[0] evicted
            ping_body = json.dumps({"jsonrpc": "2.0", "id": 9, "method": "ping"}).encode("utf-8")
            st_old, _, raw_old = _http_request(
                f"{b_url}/mcp",
                method="POST",
                body=ping_body,
                headers={"Content-Type": "application/json", "Mcp-Session-Id": sids[0]},
            )
            self.assertEqual(st_old, 404)
            self.assertEqual(json.loads(raw_old.decode("utf-8"))["error"]["code"], -32001)

            # Wait past TTL -> remaining sessions evicted
            time.sleep(0.15)
            _, _, raw_m = _http_request(f"{b_url}/metrics")
            metrics = json.loads(raw_m.decode("utf-8"))
            self.assertEqual(metrics["active_sessions"], 0)
            self.assertEqual(metrics["evicted_sessions"], 3)
            self.assertEqual(metrics["charge_event_count"], 3)
            self.assertEqual(metrics["charge_events_buffered"], 2)
        finally:
            bounded_srv.shutdown()
            bounded_srv.server_close()
            b_thread.join(timeout=3)

    def test_08_http_e2e_rfc6962_merkle_inclusion_proof_valid_and_tampered(self) -> None:
        sid = self._init_session()
        st_v, _, raw_v = _http_request(
            f"{self.base_url}/mcp",
            method="POST",
            body=self._sample_verify_rpc(rpc_id=100),
            headers={"Content-Type": "application/json", "Mcp-Session-Id": sid},
        )
        self.assertEqual(st_v, 200)
        self.assertNotIn(chr(36), raw_v.decode("utf-8"))
        sc = json.loads(raw_v.decode("utf-8"))["result"]["structuredContent"]
        mt = sc["merkle_transparency"]
        self.assertEqual(mt["standard"], "RFC6962-SHA256")
        self.assertEqual(mt["tree_size"], 2)
        self.assertEqual(len(mt["root_sha256"]), 64)

        verdict0 = sc["claims"][0]
        proof = generate_claim_inclusion_proof(sc["claims"], 0)
        valid_proof_rpc = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 101,
                "method": "tools/call",
                "params": {
                    "name": "verify_claim_inclusion_proof",
                    "arguments": {
                        "verdict": verdict0,
                        "leaf_index": 0,
                        "tree_size": proof["tree_size"],
                        "audit_path": proof["audit_path"],
                        "expected_root_hex": mt["root_sha256"],
                    },
                },
            }
        ).encode("utf-8")
        st_ok, _, raw_ok = _http_request(
            f"{self.base_url}/mcp",
            method="POST",
            body=valid_proof_rpc,
            headers={"Content-Type": "application/json", "Mcp-Session-Id": sid},
        )
        self.assertEqual(st_ok, 200)
        ok_sc = json.loads(raw_ok.decode("utf-8"))["result"]["structuredContent"]
        self.assertTrue(ok_sc["valid"])

        tampered = dict(verdict0)
        tampered["status"] = "CELISKILI"
        tampered_proof_rpc = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 102,
                "method": "tools/call",
                "params": {
                    "name": "verify_claim_inclusion_proof",
                    "arguments": {
                        "verdict": tampered,
                        "leaf_index": 0,
                        "tree_size": proof["tree_size"],
                        "audit_path": proof["audit_path"],
                        "expected_root_hex": mt["root_sha256"],
                    },
                },
            }
        ).encode("utf-8")
        st_bad, _, raw_bad = _http_request(
            f"{self.base_url}/mcp",
            method="POST",
            body=tampered_proof_rpc,
            headers={"Content-Type": "application/json", "Mcp-Session-Id": sid},
        )
        self.assertEqual(st_bad, 200)
        bad_sc = json.loads(raw_bad.decode("utf-8"))["result"]["structuredContent"]
        self.assertFalse(bad_sc["valid"])

    def test_09_sanitize_idempotency_key_rejects_injection_and_oversize(self) -> None:
        self.assertEqual(sanitize_idempotency_key("  req_01-abc:2  "), "req_01-abc:2")
        self.assertIsNone(sanitize_idempotency_key(""))
        self.assertIsNone(sanitize_idempotency_key("bad\r\nX-Injected: 1"))
        self.assertIsNone(sanitize_idempotency_key("has spaces"))
        self.assertIsNone(sanitize_idempotency_key("a" * 129))


if __name__ == "__main__":
    unittest.main()

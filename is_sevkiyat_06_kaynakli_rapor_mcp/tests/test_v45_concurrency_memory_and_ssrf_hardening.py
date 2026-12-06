"""Regression and adversarial tests for v4.5 hardening:
- Bounded LRU eviction for ApifyPpeCharger._charged_keys (Standby OOM prevention)
- Concurrent in-flight single-flight deduplication on live Apify PPE charges
- Safe retry recovery after transient live-charge network error
- Fail-closed zero billing on errored tools/call responses (isError=True)
- IPv6 6to4 and Teredo embedded-IPv4 SSRF blocking
- Cumulative redirect-chain timeout deadline enforcement
- RFC 9110 Section 7.2 bracketed IPv6 Host header formatting
- Zero ASCII-36 (chr(36)) hygiene check
"""

from __future__ import annotations

import io
import json
import pathlib
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
import unittest
from unittest import mock
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from is_sevkiyat_06_kaynakli_rapor_mcp.mcp_http_server import (
    ApifyPpeCharger,
    create_server,
)
from is_sevkiyat_06_kaynakli_rapor_mcp.safe_url_fetcher import (
    FetchTimeoutError,
    SsrfBlockedError,
    fetch_safe_url,
    is_ip_blocked,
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


class TestV45ConcurrencyMemoryAndSsrfHardening(unittest.TestCase):
    def test_01_charged_keys_bounded_lru_eviction_and_metrics(self) -> None:
        srv = create_server(host="127.0.0.1", port=0, max_charged_keys=3)
        port = srv.server_address[1]
        base_url = f"http://127.0.0.1:{port}"
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            for idx in range(5):
                res = srv.ledger.charger.charge("claim-verified", count=1, idempotency_key=f"k-{idx}")
                self.assertTrue(res["charged"])
            # Most recent key k-4 must still deduplicate
            dup_recent = srv.ledger.charger.charge("claim-verified", count=1, idempotency_key="k-4")
            self.assertFalse(dup_recent["charged"])
            self.assertTrue(dup_recent["duplicate"])

            st, _, raw = _http_request(f"{base_url}/metrics")
            self.assertEqual(st, 200)
            metrics = json.loads(raw.decode("utf-8"))
            self.assertEqual(metrics["charged_idempotency_keys_count"], 3)
            self.assertEqual(metrics["evicted_charged_keys_count"], 2)
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=3)

    def test_02_concurrent_live_charge_same_idempotency_key_sends_single_http_post(self) -> None:
        sent_requests: List[urllib.request.Request] = []
        req_lock = threading.Lock()

        def slow_opener(req: urllib.request.Request, timeout: float = 5.0) -> _FakeHttpResponse:
            with req_lock:
                sent_requests.append(req)
            time.sleep(0.08)
            return _FakeHttpResponse(status=201)

        charger = ApifyPpeCharger(
            is_at_home="1",
            api_token="tok-race",
            actor_run_id="run-race",
            opener=slow_opener,
        )
        num_threads = 6
        barrier = threading.Barrier(num_threads)
        results: List[Dict[str, Any]] = []
        res_lock = threading.Lock()

        def worker() -> None:
            barrier.wait()
            out = charger.charge("claim-verified", count=2, idempotency_key="race-key-001")
            with res_lock:
                results.append(out)

        threads = [threading.Thread(target=worker) for _ in range(num_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)

        self.assertEqual(len(results), num_threads)
        self.assertEqual(len(sent_requests), 1)
        self.assertEqual(sum(1 for r in results if r["charged"]), 1)
        self.assertEqual(sum(1 for r in results if r["duplicate"]), num_threads - 1)

    def test_03_concurrent_live_charge_failure_allows_clean_retry(self) -> None:
        attempts = {"n": 0}
        att_lock = threading.Lock()

        def flaky_opener(req: urllib.request.Request, timeout: float = 5.0) -> _FakeHttpResponse:
            with att_lock:
                attempts["n"] += 1
                n = attempts["n"]
            if n == 1:
                time.sleep(0.04)
                raise urllib.error.URLError("transient network failure")
            return _FakeHttpResponse(status=201)

        charger = ApifyPpeCharger(
            is_at_home="1",
            api_token="tok-flaky",
            actor_run_id="run-flaky",
            opener=flaky_opener,
        )
        r1 = charger.charge("claim-verified", count=1, idempotency_key="flaky-key-1")
        self.assertFalse(r1["charged"])
        self.assertFalse(r1["duplicate"])
        self.assertEqual(charger.live_errors_count, 1)

        r2 = charger.charge("claim-verified", count=1, idempotency_key="flaky-key-1")
        self.assertTrue(r2["charged"])
        self.assertFalse(r2["duplicate"])
        self.assertEqual(attempts["n"], 2)

    def test_04_errored_tool_call_never_bills_claim_verified(self) -> None:
        srv = create_server(host="127.0.0.1", port=0)
        port = srv.server_address[1]
        base_url = f"http://127.0.0.1:{port}"
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            fake_err_resp = {
                "jsonrpc": "2.0",
                "id": 77,
                "result": {
                    "isError": True,
                    "content": [{"type": "text", "text": "Upstream error"}],
                    "structuredContent": {"total_claims": 5},
                },
            }
            body = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 77,
                    "method": "tools/call",
                    "params": {"name": "verify_report_claims", "arguments": {}},
                }
            ).encode("utf-8")
            with mock.patch(
                "is_sevkiyat_06_kaynakli_rapor_mcp.mcp_http_server.handle_mcp_request",
                return_value=fake_err_resp,
            ):
                st, _, _ = _http_request(
                    f"{base_url}/mcp",
                    method="POST",
                    body=body,
                    headers={"Content-Type": "application/json"},
                )
            self.assertEqual(st, 200)
            _, _, raw_m = _http_request(f"{base_url}/metrics")
            metrics = json.loads(raw_m.decode("utf-8"))
            self.assertEqual(metrics["total_claims_verified"], 0)
            self.assertEqual(metrics["gross_micro_usd"], 0)
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=3)

    def test_05_ipv6_6to4_and_teredo_embedded_private_ips_blocked(self) -> None:
        blocked_ips = [
            "2002:7f00:0001::1",  # 6to4 -> 127.0.0.1
            "2002:a9fe:a9fe::1",  # 6to4 -> 169.254.169.254
            "2002:0a00:0001::1",  # 6to4 -> 10.0.0.1
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",  # Teredo client 192.0.2.45 (reserved/doc)
            "2001:0000:0a00:0001:0000:0000:80ff:fffe",  # Teredo server 10.0.0.1 + client 127.0.0.1
        ]
        for ip_s in blocked_ips:
            blocked, _ = is_ip_blocked(ip_s)
            self.assertTrue(blocked, f"Expected SSRF block for {ip_s}")

        with self.assertRaises(SsrfBlockedError):
            fetch_safe_url(
                "https://example.org/test",
                resolver=lambda host, port: ["2002:a9fe:a9fe::1"],
            )

    def test_06_cumulative_redirect_deadline_enforced(self) -> None:
        observed_timeouts: List[float] = []

        def slow_redirect_transport(
            scheme: str,
            host: str,
            ip: str,
            port: int,
            target: str,
            timeout_s: float,
            headers: Dict[str, str],
        ) -> Tuple[int, Dict[str, str], bytes]:
            observed_timeouts.append(timeout_s)
            time.sleep(0.08)
            return 302, {"Location": f"https://example.org/hop{len(observed_timeouts)}"}, b""

        with self.assertRaises(FetchTimeoutError):
            fetch_safe_url(
                "https://example.org/start",
                timeout_seconds=0.14,
                max_redirects=3,
                resolver=lambda host, port: ["93.184.216.34"],
                transport=slow_redirect_transport,
            )
        self.assertGreaterEqual(len(observed_timeouts), 2)
        self.assertLess(observed_timeouts[1], observed_timeouts[0])

    def test_07_ipv6_global_literal_formats_rfc9110_bracketed_host_header(self) -> None:
        seen_hosts: List[str] = []

        def capture_transport(
            scheme: str,
            host: str,
            ip: str,
            port: int,
            target: str,
            timeout_s: float,
            headers: Dict[str, str],
        ) -> Tuple[int, Dict[str, str], bytes]:
            seen_hosts.append(headers["Host"])
            return 200, {"Content-Type": "text/plain"}, b"Grant is 5000 USD."

        fetch_safe_url(
            "https://[2606:4700:4700::1111]/doc",
            transport=capture_transport,
        )
        fetch_safe_url(
            "https://[2606:4700:4700::1111]:8443/doc",
            transport=capture_transport,
        )
        self.assertEqual(seen_hosts[0], "[2606:4700:4700::1111]")
        self.assertEqual(seen_hosts[1], "[2606:4700:4700::1111]:8443")

    def test_08_zero_chr36_hygiene_across_hardened_files(self) -> None:
        mcp_dir = ROOT / "is_sevkiyat_06_kaynakli_rapor_mcp"
        for rel in (
            "mcp_http_server.py",
            "safe_url_fetcher.py",
            "tests/test_v45_concurrency_memory_and_ssrf_hardening.py",
        ):
            text = (mcp_dir / rel).read_text(encoding="utf-8")
            self.assertEqual(text.count(chr(36)), 0, f"chr(36) found in {rel}")


if __name__ == "__main__":
    unittest.main()

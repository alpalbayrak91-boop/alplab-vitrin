"""Unit and adversarial SSRF tests for safe_url_fetcher.py."""

from __future__ import annotations

import pathlib
import unittest
from typing import Dict, List, Tuple

from is_sevkiyat_06_kaynakli_rapor_mcp.kaynakli_rapor_mcp_verifier import (
    handle_mcp_request,
    verify_report_claims,
)
from is_sevkiyat_06_kaynakli_rapor_mcp.safe_url_fetcher import (
    DEFAULT_TIMEOUT_SECONDS,
    MAX_BODY_BYTES,
    MAX_REDIRECTS,
    InvalidUrlError,
    ResponseTooLargeError,
    SafeFetchError,
    SsrfBlockedError,
    TooManyRedirectsError,
    compute_snapshot_sha256,
    fetch_safe_url,
    html_to_text,
    is_ip_blocked,
    to_source_document,
    validate_url_syntax,
)

PUBLIC_IP_V4 = "93.184.216.34"
PUBLIC_IP_V6 = "2606:2800:220:1:248:1893:25c8:1946"


class TestSafeUrlFetcherUnit(unittest.TestCase):
    def test_scheme_allowlist(self) -> None:
        for bad_url in [
            "file:///etc/passwd",
            "ftp://example.com/resource.txt",
            "gopher://example.com:70/1",
            "data:text/html,<h1>hi</h1>",
            "javascript:alert(1)",
            "",
            "   ",
            "http://user:pass@example.com/secret",
            "https://example.com/path\r\nInjected: 1",
        ]:
            with self.subTest(url=bad_url):
                with self.assertRaises(InvalidUrlError):
                    validate_url_syntax(bad_url)

    def test_ssrf_blocked_ip_ranges(self) -> None:
        blocked_ips = [
            "127.0.0.1",
            "127.255.255.254",
            "::1",
            "169.254.169.254",
            "169.254.170.2",
            "10.0.0.1",
            "10.255.255.255",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
            "192.168.1.100",
            "0.0.0.0",
            "0.1.2.3",
            "100.64.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "fd00::1",
            "fd00:ec2::254",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.5",
            "::ffff:192.168.1.1",
        ]
        for ip_str in blocked_ips:
            with self.subTest(ip=ip_str):
                blocked, _reason = is_ip_blocked(ip_str)
                self.assertTrue(blocked, f"Expected {ip_str} to be blocked")

    def test_public_ips_allowed(self) -> None:
        for ip_str in [PUBLIC_IP_V4, "1.1.1.1", "8.8.8.8", PUBLIC_IP_V6]:
            with self.subTest(ip=ip_str):
                blocked, reason = is_ip_blocked(ip_str)
                self.assertFalse(blocked, f"Expected {ip_str} to be allowed, got: {reason}")

    def test_ssrf_adversarial_hostnames_and_dns(self) -> None:
        for blocked_url in [
            "http://localhost/admin",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8080/metrics",
            "http://[::1]:8080/health",
            "http://[fd00::1]/secret",
            "http://0.0.0.0/",
            "http://10.0.0.5/internal",
            "http://172.16.5.4/internal",
            "http://192.168.1.1/router",
        ]:
            with self.subTest(url=blocked_url):
                with self.assertRaises(SsrfBlockedError):
                    fetch_safe_url(blocked_url)

    def test_dns_returns_mixed_public_and_private_ip_blocked(self) -> None:
        def fake_resolver(_host: str, _port: int) -> List[str]:
            return [PUBLIC_IP_V4, "10.0.0.2"]

        with self.assertRaises(SsrfBlockedError):
            fetch_safe_url("https://dual-dns.example.org/report", resolver=fake_resolver)

    def test_redirect_to_ssrf_target_is_blocked_at_hop(self) -> None:
        def fake_resolver(host: str, _port: int) -> List[str]:
            if host == "public.example.org":
                return [PUBLIC_IP_V4]
            if host == "internal.attacker.test":
                return ["169.254.169.254"]
            return [PUBLIC_IP_V4]

        def fake_transport(
            _scheme: str,
            host: str,
            _ip: str,
            _port: int,
            _target: str,
            _timeout: float,
            _headers: Dict[str, str],
        ) -> Tuple[int, Dict[str, str], bytes]:
            if host == "public.example.org":
                return (
                    302,
                    {"Location": "http://internal.attacker.test/latest/meta-data/"},
                    b"",
                )
            raise AssertionError("Transport must not be called for blocked redirect target")

        with self.assertRaises(SsrfBlockedError):
            fetch_safe_url(
                "https://public.example.org/start",
                resolver=fake_resolver,
                transport=fake_transport,
            )

    def test_redirect_to_file_scheme_is_blocked(self) -> None:
        def fake_resolver(_host: str, _port: int) -> List[str]:
            return [PUBLIC_IP_V4]

        def fake_transport(
            _scheme: str,
            _host: str,
            _ip: str,
            _port: int,
            _target: str,
            _timeout: float,
            _headers: Dict[str, str],
        ) -> Tuple[int, Dict[str, str], bytes]:
            return 301, {"Location": "file:///etc/passwd"}, b""

        with self.assertRaises(InvalidUrlError):
            fetch_safe_url(
                "https://public.example.org/jump",
                resolver=fake_resolver,
                transport=fake_transport,
            )

    def test_redirect_limit_max_3_succeeds_and_4th_fails(self) -> None:
        self.assertEqual(MAX_REDIRECTS, 3)

        def fake_resolver(_host: str, _port: int) -> List[str]:
            return [PUBLIC_IP_V4]

        def make_hop_transport(total_hops: int):
            def _transport(
                _scheme: str,
                _host: str,
                _ip: str,
                _port: int,
                target: str,
                _timeout: float,
                _headers: Dict[str, str],
            ) -> Tuple[int, Dict[str, str], bytes]:
                step = int(target.rsplit("/", 1)[-1])
                if step < total_hops:
                    return 302, {"Location": f"/hop/{step + 1}"}, b""
                return (
                    200,
                    {"Content-Type": "text/html; charset=utf-8"},
                    b"<html><head><title>Final</title></head><body><p>Award is 25,000 USD.</p></body></html>",
                )

            return _transport

        ok_res = fetch_safe_url(
            "https://example.org/hop/0",
            resolver=fake_resolver,
            transport=make_hop_transport(3),
        )
        self.assertEqual(ok_res["status_code"], 200)
        self.assertEqual(ok_res["url"], "https://example.org/hop/3")
        self.assertEqual(ok_res["title"], "Final")
        self.assertEqual(ok_res["content"], "Award is 25,000 USD.")

        with self.assertRaises(TooManyRedirectsError):
            fetch_safe_url(
                "https://example.org/hop/0",
                resolver=fake_resolver,
                transport=make_hop_transport(4),
            )

    def test_body_size_limit_512_kib(self) -> None:
        self.assertEqual(MAX_BODY_BYTES, 512 * 1024)

        def fake_resolver(_host: str, _port: int) -> List[str]:
            return [PUBLIC_IP_V4]

        def oversized_transport(
            _scheme: str,
            _host: str,
            _ip: str,
            _port: int,
            _target: str,
            _timeout: float,
            _headers: Dict[str, str],
        ) -> Tuple[int, Dict[str, str], bytes]:
            return 200, {"Content-Type": "text/plain"}, b"A" * (MAX_BODY_BYTES + 1)

        with self.assertRaises(ResponseTooLargeError):
            fetch_safe_url(
                "https://example.org/huge",
                resolver=fake_resolver,
                transport=oversized_transport,
            )

    def test_timeout_bounds_enforced(self) -> None:
        self.assertEqual(DEFAULT_TIMEOUT_SECONDS, 8.0)
        with self.assertRaises(ValueError):
            fetch_safe_url("https://example.org/", timeout_seconds=8.5)
        with self.assertRaises(ValueError):
            fetch_safe_url("https://example.org/", timeout_seconds=0)
        with self.assertRaises(ValueError):
            fetch_safe_url("https://example.org/", max_redirects=4)
        with self.assertRaises(ValueError):
            fetch_safe_url("https://example.org/", max_body_bytes=MAX_BODY_BYTES + 1)

    def test_html_to_text_strips_script_and_style(self) -> None:
        html_doc = (
            "<!doctype html><html><head>"
            "<title>  Grant   Summary  </title>"
            "<style>body { color: red; } .hidden { display: none; }</style>"
            "<script>var secret = 999999; console.log('bad');</script>"
            "</head><body>"
            "<h1>AI for Math Fund</h1>"
            "<p>Awards up to 100,000 USD for 12 months.</p>"
            "<noscript>Enable JS 777777</noscript>"
            "<script type='text/javascript'>alert('xss 888888');</script>"
            "<div>Indirect costs capped at 10%.</div>"
            "</body></html>"
        )
        title, content = html_to_text(html_doc)
        self.assertEqual(title, "Grant Summary")
        self.assertIn("AI for Math Fund", content)
        self.assertIn("Awards up to 100,000 USD for 12 months.", content)
        self.assertIn("Indirect costs capped at 10%.", content)
        self.assertNotIn("999999", content)
        self.assertNotIn("888888", content)
        self.assertNotIn("777777", content)
        self.assertNotIn("color: red", content)

    def test_snapshot_sha256_and_verify_report_claims_integration(self) -> None:
        html_bytes = (
            "<html><head><title>Seed Grant Page</title>"
            "<script>var ignored = 555555;</script></head>"
            "<body><p>Awards up to 100,000 USD for 12 months with 10% indirect cap.</p></body>"
            "</html>"
        ).encode("utf-8")

        def fake_resolver(_host: str, _port: int) -> List[str]:
            return [PUBLIC_IP_V4]

        def fake_transport(
            _scheme: str,
            _host: str,
            _ip: str,
            _port: int,
            _target: str,
            _timeout: float,
            _headers: Dict[str, str],
        ) -> Tuple[int, Dict[str, str], bytes]:
            return 200, {"Content-Type": "text/html; charset=utf-8"}, html_bytes

        snap = fetch_safe_url(
            "https://grants.example.org/seed",
            resolver=fake_resolver,
            transport=fake_transport,
        )
        self.assertEqual(
            set(snap.keys()),
            {"url", "title", "content", "snapshot_sha256", "status_code"},
        )
        self.assertEqual(snap["status_code"], 200)
        self.assertEqual(
            snap["snapshot_sha256"],
            compute_snapshot_sha256(
                url=snap["url"],
                title=snap["title"],
                content=snap["content"],
                status_code=snap["status_code"],
            ),
        )
        self.assertEqual(len(snap["snapshot_sha256"]), 64)

        report = (
            "The program offers 100,000 USD for 12 months with 10% overhead "
            "(https://grants.example.org/seed)."
        )
        verdict = verify_report_claims(report, [to_source_document(snap)])
        self.assertTrue(verdict["all_claims_grounded"])
        self.assertEqual(verdict["status_counts"]["OLCUM"], 3)
        self.assertEqual(verdict["status_counts"]["KAYNAKSIZ"], 0)
        self.assertEqual(verdict["status_counts"]["CELISKILI"], 0)

        rpc_resp = handle_mcp_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "verify_report_claims",
                    "arguments": {
                        "report_text": report,
                        "sources": [snap],
                    },
                },
            }
        )
        self.assertFalse(rpc_resp["result"]["isError"])
        self.assertTrue(rpc_resp["result"]["structuredContent"]["all_claims_grounded"])

    def test_zero_chr36_in_fetcher_and_test_files(self) -> None:
        root = pathlib.Path(__file__).resolve().parent.parent
        for rel in ["safe_url_fetcher.py", "tests/test_safe_url_fetcher.py"]:
            text = (root / rel).read_text(encoding="utf-8")
            self.assertNotIn(chr(36), text, f"Forbidden ASCII-36 found in {rel}")


if __name__ == "__main__":
    unittest.main()

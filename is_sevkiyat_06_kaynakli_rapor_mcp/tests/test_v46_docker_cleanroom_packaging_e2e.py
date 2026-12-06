"""Cleanroom Docker packaging, OpenAPI 403/header sync, and isolated container E2E tests (v4.6)."""

from __future__ import annotations

import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ACTOR_DIR = pathlib.Path(__file__).resolve().parent.parent
DOCKERFILE_PATH = ACTOR_DIR / "Dockerfile"
OPENAPI_PATH = ACTOR_DIR / ".actor" / "openapi.json"
README_PATH = ACTOR_DIR / "README.md"


def _parse_dockerfile_copy_directives(dockerfile_text: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for line in dockerfile_text.splitlines():
        m = re.fullmatch(r"\s*COPY\s+(?:--\S+\s+)*(\S+)\s+(\S+)\s*", line)
        if m:
            pairs.append((m.group(1), m.group(2)))
    return pairs


class TestV46DockerCleanroomPackagingE2E(unittest.TestCase):
    def test_01_dockerfile_copies_all_runtime_modules_and_has_healthcheck(self) -> None:
        text = DOCKERFILE_PATH.read_text(encoding="utf-8")
        self.assertNotIn(chr(36), text)
        copies = _parse_dockerfile_copy_directives(text)
        copied_srcs = {src for src, _ in copies}
        for required in (
            ".actor",
            "kaynakli_rapor_mcp_verifier.py",
            "safe_url_fetcher.py",
            "mcp_http_server.py",
            "README.md",
        ):
            self.assertIn(required, copied_srcs, f"Dockerfile missing COPY for {required}")
            self.assertTrue((ACTOR_DIR / required).exists(), f"Missing source on disk: {required}")
        self.assertIn("USER actor", text)
        self.assertIn("EXPOSE 8080", text)
        self.assertIn("HEALTHCHECK", text)
        self.assertIn('CMD ["python3", "mcp_http_server.py"]', text)

    def test_02_openapi_documents_403_origin_guard_and_headers(self) -> None:
        raw = OPENAPI_PATH.read_text(encoding="utf-8")
        self.assertNotIn(chr(36), raw)
        spec = json.loads(raw)
        post_mcp = spec["paths"]["/mcp"]["post"]
        self.assertIn("403", post_mcp["responses"])
        param_names = {p["name"] for p in post_mcp.get("parameters", [])}
        self.assertIn("Mcp-Session-Id", param_names)
        self.assertIn("Idempotency-Key", param_names)
        self.assertIn("MCP-Protocol-Version", param_names)
        tool_names = {t["name"] for t in spec.get("x-mcp-tools", [])}
        self.assertEqual(
            tool_names,
            {
                "verify_report_claims",
                "annotate_report",
                "fetch_and_verify_report_claims",
                "verify_claim_inclusion_proof",
                "audit_apify_tos_and_ppe",
            },
        )

    def test_03_readme_documents_all_five_tools_and_zero_chr36(self) -> None:
        text = README_PATH.read_text(encoding="utf-8")
        self.assertNotIn(chr(36), text)
        for tool_name in (
            "verify_report_claims",
            "annotate_report",
            "fetch_and_verify_report_claims",
            "verify_claim_inclusion_proof",
            "audit_apify_tos_and_ppe",
        ):
            self.assertIn(tool_name, text)
        self.assertIn("Idempotency-Key", text)
        self.assertIn("KR_MCP_ALLOWED_ORIGINS", text)

    def test_04_cleanroom_dockerfile_app_boot_and_ssrf_fetch_e2e(self) -> None:
        """Simulate Docker /app using ONLY Dockerfile COPY outputs in python3 -I isolated mode."""
        copies = _parse_dockerfile_copy_directives(DOCKERFILE_PATH.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as td:
            app_dir = pathlib.Path(td) / "app"
            app_dir.mkdir()
            for src, dst in copies:
                s = ACTOR_DIR / src
                rel_dst = pathlib.Path(dst).relative_to("/app")
                d = app_dir / rel_dst
                if s.is_dir():
                    shutil.copytree(s, d)
                else:
                    d.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(s, d)

            probe_script = """
import json, sys, threading, urllib.request
sys.path.insert(0, ".")
import mcp_http_server as srv

server = srv.create_server(host="127.0.0.1", port=0)
port = server.server_address[1]
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
try:
    # 1. Health & OpenAPI
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as r:
        assert r.status == 200
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/openapi.json", timeout=5) as r:
        spec = json.loads(r.read().decode("utf-8"))
        assert "403" in spec["paths"]["/mcp"]["post"]["responses"]

    def post_mcp(payload, session_id=None, headers=None):
        hdrs = {"Content-Type": "application/json"}
        if session_id:
            hdrs["Mcp-Session-Id"] = session_id
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/mcp",
            data=json.dumps(payload).encode("utf-8"),
            headers=hdrs,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers.items()), json.loads(resp.read().decode("utf-8"))

    # 2. Initialize
    st, hdrs, _ = post_mcp({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2025-03-26", "clientInfo": {"name": "cleanroom-test", "version": "1.0"}},
    })
    assert st == 200
    sid = hdrs.get("Mcp-Session-Id") or hdrs.get("mcp-session-id")
    assert sid

    # 3. tools/list has all 5 tools
    _, _, list_res = post_mcp({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, session_id=sid)
    names = {t["name"] for t in list_res["result"]["tools"]}
    assert len(names) == 5 and "fetch_and_verify_report_claims" in names

    # 4. Call fetch_and_verify_report_claims with loopback URL -> proves safe_url_fetcher is imported & blocks SSRF
    _, _, fetch_res = post_mcp({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "fetch_and_verify_report_claims",
            "arguments": {
                "report_text": "Revenue was 500 USD (http://127.0.0.1:8080/health).",
                "urls": ["http://127.0.0.1:8080/health"],
            },
        },
    }, session_id=sid)
    assert not fetch_res["result"].get("isError", False)
    parsed = json.loads(fetch_res["result"]["content"][0]["text"])
    fsum = parsed["fetch_summary"]
    assert fsum["ssrf_blocked_count"] == 1
    assert fsum["fetch_errors"][0]["error_type"] == "SsrfBlockedError"
    assert fsum["fetch_errors"][0]["ssrf_blocked"] is True

    # 5. Call verify_report_claims -> verify_claim_inclusion_proof
    _, _, ver_res = post_mcp({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "verify_report_claims",
            "arguments": {
                "report_text": "Revenue was 500 USD (https://example.org/q4).",
                "sources": [{"url": "https://example.org/q4", "title": "Q4", "content": "Total revenue was 500 USD."}],
            },
        },
    }, session_id=sid)
    vdata = json.loads(ver_res["result"]["content"][0]["text"])
    assert vdata["all_claims_grounded"] is True
    mt = vdata["merkle_transparency"]
    _, _, inc_res = post_mcp({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "verify_claim_inclusion_proof",
            "arguments": {
                "verdict": vdata["claims"][0],
                "expected_root_hex": mt["root_sha256"],
                "leaf_index": 0,
                "tree_size": mt["tree_size"],
                "audit_path": [],
            },
        },
    }, session_id=sid)
    idata = json.loads(inc_res["result"]["content"][0]["text"])
    assert idata["valid"] is True
    print("CLEANROOM_E2E_OK")
finally:
    server.shutdown()
    server.server_close()
    thread.join(timeout=3)
"""
            proc = subprocess.run(
                [sys.executable, "-I", "-c", probe_script],
                cwd=str(app_dir),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"Cleanroom Docker simulation failed (rc={proc.returncode}):\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}",
            )
            self.assertIn("CLEANROOM_E2E_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()

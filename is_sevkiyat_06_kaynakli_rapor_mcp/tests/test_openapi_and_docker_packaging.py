"""OpenAPI 3.0.3 webServerSchema and Actor packaging checks (v4.3.0)."""

from __future__ import annotations

import json
import pathlib
import threading
import unittest
import urllib.request

from is_sevkiyat_06_kaynakli_rapor_mcp.mcp_http_server import create_server

ACTOR_DIR = pathlib.Path(__file__).resolve().parent.parent
DOT_ACTOR_DIR = ACTOR_DIR / ".actor"


class TestOpenApiAndDockerPackaging(unittest.TestCase):
    def test_actor_json_references_resolve(self) -> None:
        cfg = json.loads((DOT_ACTOR_DIR / "actor.json").read_text(encoding="utf-8"))
        self.assertEqual(cfg["actorSpecification"], 1)
        self.assertTrue(cfg["usesStandbyMode"])
        self.assertEqual(cfg["webServerSchema"], "./openapi.json")
        self.assertEqual(cfg["webServerMcpPath"], "/mcp")
        self.assertEqual(cfg["input"], "./input_schema.json")
        self.assertEqual(cfg["dockerfile"], "../Dockerfile")
        self.assertEqual(cfg["readme"], "../README.md")

        for rel in (cfg["webServerSchema"], cfg["input"], cfg["dockerfile"], cfg["readme"]):
            resolved = (DOT_ACTOR_DIR / rel).resolve()
            self.assertTrue(resolved.exists(), f"Missing referenced file: {rel} -> {resolved}")

    def test_openapi_303_structure_and_zero_chr36(self) -> None:
        raw = (DOT_ACTOR_DIR / "openapi.json").read_text(encoding="utf-8")
        self.assertNotIn(chr(36), raw)
        spec = json.loads(raw)
        self.assertEqual(spec["openapi"], "3.0.3")
        self.assertEqual(spec["info"]["version"], "4.3.0")
        tool_names = [t["name"] for t in spec.get("x-mcp-tools", [])]
        self.assertIn("fetch_and_verify_report_claims", tool_names)

        expected_paths = {"/", "/health", "/openapi.json", "/mcp", "/metrics"}
        self.assertEqual(set(spec["paths"].keys()), expected_paths)
        for verb in ("get", "post", "delete", "options"):
            self.assertIn(verb, spec["paths"]["/mcp"])

        op_ids = set()
        for path, methods in spec["paths"].items():
            for method, op in methods.items():
                self.assertIn("operationId", op, f"Missing operationId on {method} {path}")
                self.assertIn("summary", op, f"Missing summary on {method} {path}")
                self.assertIn("responses", op, f"Missing responses on {method} {path}")
                self.assertNotIn(op["operationId"], op_ids, f"Duplicate operationId {op['operationId']}")
                op_ids.add(op["operationId"])

    def test_live_openapi_endpoint_matches_file(self) -> None:
        server = create_server(host="127.0.0.1", port=0)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/openapi.json", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                live_spec = json.loads(resp.read().decode("utf-8"))
            disk_spec = json.loads((DOT_ACTOR_DIR / "openapi.json").read_text(encoding="utf-8"))
            self.assertEqual(live_spec, disk_spec)

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as hresp:
                health = json.loads(hresp.read().decode("utf-8"))
            self.assertEqual(health["openapi_path"], "/openapi.json")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()

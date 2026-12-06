"""Verifier-First adversarial regression tests for Kiosk CLI hardening (KK-RT-13..15).

Targets:
- KK-RT-13: Duplicate JSON key smuggling in HACCP telemetry and CIP audit payloads
  (top-level and nested objects) must fail closed with ValueError.
- KK-RT-14: POSIX symlink traversal in _read_bounded_json_file / CLI --input /
  --audit-input must fail closed with ValueError (is_symlink + O_NOFOLLOW).
- KK-RT-15: Non-string type coercion for zone / cycle_id / cycle_type and NUL
  byte smuggling in JSON input must fail closed with ValueError, with zero
  ast.Assert and zero chr(36) under both python3 and python3 -O.
"""

from __future__ import annotations

import ast
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

SRC_DIR = pathlib.Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import kiosk_cli  # type: ignore


class TestKioskRt13Rt15Hardening(unittest.TestCase):
    def test_01_kk_rt_13_haccp_duplicate_json_keys_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p_dup_temp = pathlib.Path(td) / "dup_temp.json"
            p_dup_temp.write_text(
                '{"readings":[{"ts_min":0,"zone":"chilled","temp_c":"25.0","temp_c":"2.0"},'
                '{"ts_min":0,"zone":"frozen","temp_c":"-15.0"}],'
                '"inventory":{"TT-WAFFLE-VANILLA-01":10}}',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx1:
                kiosk_cli._read_bounded_json_file(p_dup_temp)
            self.assertIn("duplicate", str(ctx1.exception).lower())
            with self.assertRaises(ValueError):
                kiosk_cli.main(["haccp", "--input", str(p_dup_temp)])

            p_dup_inv = pathlib.Path(td) / "dup_inv.json"
            p_dup_inv.write_text(
                '{"readings":[{"ts_min":0,"zone":"chilled","temp_c":"2.0"}],'
                '"inventory":{"TT-WAFFLE-VANILLA-01":100,"TT-WAFFLE-VANILLA-01":0}}',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx2:
                kiosk_cli.main(["haccp", "--input", str(p_dup_inv)])
            self.assertIn("duplicate", str(ctx2.exception).lower())

    def test_02_kk_rt_13_cip_duplicate_json_keys_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p_dup_top = pathlib.Path(td) / "dup_cip_top.json"
            p_dup_top.write_text(
                '{"current_time_min":50000,"current_time_min":500,'
                '"heat_treatment_certified":false,"heat_treatment_certified":true,'
                '"records":[{"cycle_id":"FW-1","timestamp_min":0,"cycle_type":"full_wash",'
                '"peak_temp_c":"68.0","hold_minutes":35,"cooldown_end_temp_c":"3.5","cooldown_minutes":75}]}',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx1:
                kiosk_cli.main(["cip-tariff", "--audit-input", str(p_dup_top)])
            self.assertIn("duplicate", str(ctx1.exception).lower())

            p_dup_rec = pathlib.Path(td) / "dup_cip_rec.json"
            p_dup_rec.write_text(
                '{"current_time_min":500,"heat_treatment_certified":true,'
                '"records":[{"cycle_id":"FW-1","timestamp_min":0,"cycle_type":"full_wash",'
                '"peak_temp_c":"20.0","peak_temp_c":"68.0","hold_minutes":35,'
                '"cooldown_end_temp_c":"3.5","cooldown_minutes":75}]}',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx2:
                kiosk_cli.main(["cip-tariff", "--audit-input", str(p_dup_rec)])
            self.assertIn("duplicate", str(ctx2.exception).lower())

    def test_03_kk_rt_14_symlink_input_rejected_for_haccp_and_cip(self) -> None:
        if not hasattr(os, "symlink"):
            self.skipTest("os.symlink unavailable on this platform")
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            real_haccp = td_path / "real_haccp.json"
            real_haccp.write_text(
                '{"readings":[{"ts_min":0,"zone":"chilled","temp_c":"2.0"}],'
                '"inventory":{"TT-WAFFLE-VANILLA-01":5}}',
                encoding="utf-8",
            )
            sym_haccp = td_path / "sym_haccp.json"
            os.symlink(real_haccp, sym_haccp)
            with self.assertRaises(ValueError) as ctx1:
                kiosk_cli._read_bounded_json_file(sym_haccp)
            self.assertIn("symlink", str(ctx1.exception).lower())
            with self.assertRaises(ValueError):
                kiosk_cli.main(["haccp", "--input", str(sym_haccp)])

            real_cip = td_path / "real_cip.json"
            real_cip.write_text(
                '{"current_time_min":500,"heat_treatment_certified":true,'
                '"records":[{"cycle_id":"FW-1","timestamp_min":0,"cycle_type":"full_wash",'
                '"peak_temp_c":"68.0","hold_minutes":35,"cooldown_end_temp_c":"3.5","cooldown_minutes":75}]}',
                encoding="utf-8",
            )
            sym_cip = td_path / "sym_cip.json"
            os.symlink(real_cip, sym_cip)
            with self.assertRaises(ValueError) as ctx2:
                kiosk_cli.main(["cip-tariff", "--audit-input", str(sym_cip)])
            self.assertIn("symlink", str(ctx2.exception).lower())

    def test_04_kk_rt_15_strict_string_types_and_nul_byte_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)

            p_nul = td_path / "nul.json"
            p_nul.write_bytes(
                b'{"readings":[{"ts_min":0,"zone":"chilled","temp_c":"2.0"}],"inventory":{}}\\x00'
            )
            with self.assertRaises(ValueError):
                kiosk_cli._read_bounded_json_file(p_nul)

            p_bad_zone = td_path / "bad_zone.json"
            p_bad_zone.write_text(
                '{"readings":[{"ts_min":0,"zone":123,"temp_c":"2.0"}],"inventory":{}}',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx_z:
                kiosk_cli._load_telemetry_file(p_bad_zone)
            self.assertIn("zone", str(ctx_z.exception).lower())

            p_bad_ctype = td_path / "bad_ctype.json"
            p_bad_ctype.write_text(
                '{"current_time_min":500,"heat_treatment_certified":true,'
                '"records":[{"cycle_id":"FW-1","timestamp_min":0,"cycle_type":123,'
                '"peak_temp_c":"68.0","hold_minutes":35,"cooldown_end_temp_c":"3.5","cooldown_minutes":75}]}',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx_ct:
                kiosk_cli.main(["cip-tariff", "--audit-input", str(p_bad_ctype)])
            self.assertIn("cycle_type", str(ctx_ct.exception).lower())

            p_bad_cid = td_path / "bad_cid.json"
            p_bad_cid.write_text(
                '{"current_time_min":500,"heat_treatment_certified":true,'
                '"records":[{"cycle_id":999,"timestamp_min":0,"cycle_type":"full_wash",'
                '"peak_temp_c":"68.0","hold_minutes":35,"cooldown_end_temp_c":"3.5","cooldown_minutes":75}]}',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx_cid:
                kiosk_cli.main(["cip-tariff", "--audit-input", str(p_bad_cid)])
            self.assertIn("cycle_id", str(ctx_cid.exception).lower())

    def test_05_zero_ast_assert_zero_chr36_and_python_O_parity(self) -> None:
        cli_path = SRC_DIR / "kiosk_cli.py"
        src_text = cli_path.read_text(encoding="utf-8")
        self.assertNotIn(chr(36), src_text)
        tree = ast.parse(src_text)
        self.assertEqual([n for n in ast.walk(tree) if isinstance(n, ast.Assert)], [])

        proc = subprocess.run(
            [sys.executable, "-O", str(cli_path), "self-test"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn('"status": "PASS"', proc.stdout)
        self.assertNotIn(chr(36), proc.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)

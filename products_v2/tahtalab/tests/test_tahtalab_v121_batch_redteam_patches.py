#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Red-team regression suite for Tahta Lab EUDR Batch Auditor v1.2.1 (TL-BATCH-RT-01..05)."""

from __future__ import annotations

from decimal import Decimal
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SRC_DIR = Path(__file__).resolve().parent.parent / 'src'
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import tahtalab_eudr_batch_yield_overlap_auditor as mod

RING_A = (
    (Decimal('31.600000'), Decimal('40.730000')),
    (Decimal('31.603740'), Decimal('40.730000')),
    (Decimal('31.603740'), Decimal('40.732840')),
    (Decimal('31.600000'), Decimal('40.732840')),
    (Decimal('31.600000'), Decimal('40.730000')),
)

# Same polygon rotated & reversed
RING_A_ROT_REV = (
    (Decimal('31.603740'), Decimal('40.732840')),
    (Decimal('31.603740'), Decimal('40.730000')),
    (Decimal('31.600000'), Decimal('40.730000')),
    (Decimal('31.600000'), Decimal('40.732840')),
    (Decimal('31.603740'), Decimal('40.732840')),
)

# Slightly shifted (~10 ha) overlapping RING_A by ~90%
RING_A_PERTURBED = (
    (Decimal('31.600150'), Decimal('40.730100')),
    (Decimal('31.603890'), Decimal('40.730100')),
    (Decimal('31.603890'), Decimal('40.732940')),
    (Decimal('31.600150'), Decimal('40.732940')),
    (Decimal('31.600150'), Decimal('40.730100')),
)

# ~101 ha parcel touching RING_A at corner (31.603740, 40.732840)
RING_DILUTE_100HA = (
    (Decimal('31.603740'), Decimal('40.732840')),
    (Decimal('31.615740'), Decimal('40.732840')),
    (Decimal('31.615740'), Decimal('40.741840')),
    (Decimal('31.603740'), Decimal('40.741840')),
    (Decimal('31.603740'), Decimal('40.732840')),
)

# Clean adjacent non-overlapping parcel sharing east edge with RING_A
RING_ADJACENT_CLEAN = (
    (Decimal('31.603740'), Decimal('40.730000')),
    (Decimal('31.607480'), Decimal('40.730000')),
    (Decimal('31.607480'), Decimal('40.732840')),
    (Decimal('31.603740'), Decimal('40.732840')),
    (Decimal('31.603740'), Decimal('40.730000')),
)


class TestTahtaLabV121BatchRedteamPatches(unittest.TestCase):
    def test_01_rt01_connected_component_area_dilution_attack_blocked(self) -> None:
        # Two aliased lots claim 80+80=160 m3 on ~9.96 ha (~84.6 m3 cap) while touching a 101 ha dummy parcel
        lots = [
            mod.TimberLot('L1', 'PLOT-A', 2026, 'PINUS_NIGRA', Decimal('80.0000'), True, 'PHYSICAL_SEGREGATION', RING_A),
            mod.TimberLot('L2', 'PLOT-B', 2026, 'PINUS_NIGRA', Decimal('80.0000'), True, 'PHYSICAL_SEGREGATION', RING_A_ROT_REV),
            mod.TimberLot('L3', 'PLOT-DILUTE', 2026, 'PINUS_NIGRA', Decimal('0.0001'), True, 'PHYSICAL_SEGREGATION', RING_DILUTE_100HA),
        ]
        res = mod.audit_eudr_timber_batch(lots)
        self.assertTrue(res['batch_blocked'])
        self.assertIn('TAHTA-EUDR-BATCH-002', {v['rule_id'] for v in res['violations']})

    def test_02_rt01_perturbed_3way_split_with_100ha_diluter_blocked(self) -> None:
        # 3-way perturbed overclaim (40+40+40=120 m3 > ~87 m3 union cap) plus 101 ha touching diluter
        lots = [
            mod.TimberLot('L1', 'PLOT-A', 2026, 'PINUS_NIGRA', Decimal('40.0000'), True, 'PHYSICAL_SEGREGATION', RING_A),
            mod.TimberLot('L2', 'PLOT-B', 2026, 'PINUS_NIGRA', Decimal('40.0000'), True, 'PHYSICAL_SEGREGATION', RING_A_PERTURBED),
            mod.TimberLot('L3', 'PLOT-C', 2026, 'FAGUS_ORIENTALIS', Decimal('55.0000'), True, 'PHYSICAL_SEGREGATION', RING_A_ROT_REV),
            mod.TimberLot('L4', 'PLOT-DILUTE', 2026, 'PINUS_NIGRA', Decimal('0.0001'), True, 'PHYSICAL_SEGREGATION', RING_DILUTE_100HA),
        ]
        res = mod.audit_eudr_timber_batch(lots)
        self.assertTrue(res['batch_blocked'])
        self.assertIn('TAHTA-EUDR-BATCH-002', {v['rule_id'] for v in res['violations']})

    def test_03_rt01_legitimate_adjacent_parcels_zero_false_positive(self) -> None:
        # Two disjoint adjacent compliant ~10 ha parcels touching along an edge must NOT false-positive
        lots = [
            mod.TimberLot('L1', 'PLOT-W', 2026, 'PINUS_NIGRA', Decimal('80.0000'), True, 'PHYSICAL_SEGREGATION', RING_A),
            mod.TimberLot('L2', 'PLOT-E', 2026, 'FAGUS_ORIENTALIS', Decimal('100.0000'), True, 'PHYSICAL_SEGREGATION', RING_ADJACENT_CLEAN),
        ]
        res = mod.audit_eudr_timber_batch(lots)
        self.assertFalse(res['batch_blocked'])
        self.assertEqual(res['violation_count'], 0)

    def test_04_rt02_chr36_and_control_chars_fail_closed_without_crash(self) -> None:
        lots = [
            mod.TimberLot('L' + chr(36) + '1', 'PLOT-A', 2026, 'PINUS_NIGRA', Decimal('10.0'), True, 'PHYSICAL_SEGREGATION', RING_A),
            mod.TimberLot('L2', 'PLOT' + chr(36) + 'B', 2026, 'PINUS_NIGRA', Decimal('10.0'), True, 'PHYSICAL_SEGREGATION', RING_A),
            mod.TimberLot('L3', 'PLOT-C', 2026, 'PINUS\x07', Decimal('10.0'), True, 'PHYSICAL_SEGREGATION', RING_A),
        ]
        res = mod.audit_eudr_timber_batch(lots)
        self.assertTrue(res['batch_blocked'])
        self.assertEqual(res['violation_count'], 3)
        self.assertEqual(json.dumps(res, sort_keys=True).count(chr(36)), 0)
        sarif = mod.build_batch_sarif_report(res, artifact_uri='file://../../etc/passwd' + chr(36) + '\n')
        uri = sarif['runs'][0]['results'][0]['locations'][0]['physicalLocation']['artifactLocation']['uri']
        self.assertNotIn('..', uri)
        self.assertNotIn('file://', uri)
        self.assertEqual(json.dumps(sarif).count(chr(36)), 0)

    def test_05_rt03_whitespace_padded_duplicate_lot_id_and_plot_split_blocked(self) -> None:
        lots_dup = [
            mod.TimberLot('L-DUP', 'PLOT-A', 2026, 'PINUS_NIGRA', Decimal('30.0'), True, 'PHYSICAL_SEGREGATION', RING_A),
            mod.TimberLot('  L-DUP  ', 'PLOT-A', 2026, 'PINUS_NIGRA', Decimal('30.0'), True, 'PHYSICAL_SEGREGATION', RING_A),
        ]
        res_dup = mod.audit_eudr_timber_batch(lots_dup)
        self.assertTrue(res_dup['batch_blocked'])
        self.assertTrue(any('Duplicate lot_id' in v['message'] for v in res_dup['violations']))

        lots_plot_pad = [
            mod.TimberLot('L1', 'PLOT-A', 2026, 'PINUS_NIGRA', Decimal('50.0'), True, 'PHYSICAL_SEGREGATION', RING_A),
            mod.TimberLot('L2', ' PLOT-A ', 2026, 'PINUS_NIGRA', Decimal('50.0'), True, 'PHYSICAL_SEGREGATION', RING_A),
        ]
        res_pad = mod.audit_eudr_timber_batch(lots_plot_pad)
        self.assertTrue(res_pad['batch_blocked'])
        self.assertIn('TAHTA-EUDR-BATCH-002', {v['rule_id'] for v in res_pad['violations']})

    def test_06_rt04_posix_fifo_nonblocking_and_dos_caps(self) -> None:
        with self.assertRaises(ValueError):
            mod._parse_strict_decimal('1e1000000', 'vol')
        with self.assertRaises(ValueError):
            mod._parse_strict_decimal('10_0.5', 'vol')
        with self.assertRaises(ValueError):
            mod._parse_strict_decimal('\u0661\u0660.5', 'vol')
        huge_ring = tuple(RING_A[:4]) * 130 + (RING_A[0],)
        res_huge = mod.audit_eudr_timber_batch([
            mod.TimberLot('L-HUGE', 'PLOT-H', 2026, 'PINUS_NIGRA', Decimal('10.0'), True, 'PHYSICAL_SEGREGATION', huge_ring)
        ])
        self.assertTrue(res_huge['batch_blocked'])

        if hasattr(os, 'mkfifo'):
            script = SRC_DIR / 'tahtalab_eudr_batch_yield_overlap_auditor.py'
            with tempfile.TemporaryDirectory() as td:
                fifo = Path(td) / 'trap.json'
                os.mkfifo(fifo)
                proc = subprocess.run(
                    [sys.executable, str(script), '--input', str(fifo)],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn('INPUT_NOT_REGULAR_FILE', proc.stderr)

    def test_07_rt05_zero_chr36_source_and_test_hygiene(self) -> None:
        self.assertEqual(Path(mod.__file__).read_bytes().count(bytes([36])), 0)
        self.assertEqual(Path(__file__).read_bytes().count(bytes([36])), 0)


if __name__ == '__main__':
    unittest.main()

"""Muhur v0.7.3 C2SP tlog-checkpoint & k-of-n Witness Cosignature Quorum Verifier.

Implements C2SP-compatible transparency log checkpoints (https://c2sp.org/tlog-checkpoint
and https://c2sp.org/tlog-witness) with fail-closed split-view equivocation detection,
BFT liveness (3f < n), and k-of-n threshold witness cosignature verification:
  - MUHUR-QUORUM-001: Split-view equivocation (same origin & tree_size with
    divergent root_hash).
  - MUHUR-QUORUM-002: Duplicate witness cosignature (Sybil quorum inflation).
  - MUHUR-QUORUM-003: Unknown or untrusted witness identity.
  - MUHUR-QUORUM-004: Invalid/tampered cosignature, out-of-range uint64 timestamp,
    or invalid/empty trusted key secret.
  - MUHUR-QUORUM-005: Insufficient distinct valid witnesses (< k) or invalid threshold.

MASA-4 Remediation (v0.7.1 — NK-K9-MUHUR-V129-WITNESS-QUORUM-4CE-20261206):
  - CE-1: Adversarial chr(36)/control chars in witness_id sanitized before receipt/SARIF.
  - CE-2: BFT liveness preserved under n=4, f=1, k=3 (3 honest + 1 Byzantine).
  - CE-3: Empty/whitespace-only shared_secret in trusted_witness_keys fails closed.
  - CE-4: TlogCheckpoint.origin rejects CR, LF, ASCII control chars, and chr(36).

MASA-4 Remediation (v0.7.2 — NK-K9-MUHUR-V071-WITNESS-QUORUM-4NEWCE-20261206):
  - CE-5: Verified-witness set only records HMAC-verified witnesses; unauthenticated
    Byzantine front-running cannot lock out honest witnesses while Sybil duplicates
    of already-verified witnesses remain blocked (MUHUR-QUORUM-002).
  - CE-6: Invalid threshold_k values are sanitized before logging so chr(36) cannot
    trigger unhandled ValueError DoS in _canonical_sha256.
  - CE-7: _validate_hex64 enforces strict 64-char [0-9a-f] alphabet and 32-byte decode,
    rejecting ASCII spaces (0-byte root) and CR/LF-padded truncated roots.
  - CE-8: TlogCheckpoint.origin rejects C1 controls (U+0080..U+009F incl. U+0085 NEL),
    Unicode line/paragraph separators (U+2028, U+2029), and leading/trailing spaces.

MASA-4 Remediation (v0.7.3 — GRV-K9-MUHUR-V073-V1211-CE9-CE11-REMEDIATION-20261207):
  - CE-9: Enforces C2SP uint64 range [0, 2^64 - 1] on cosignature timestamp_unix in
    both sign_checkpoint_hmac and verify_witness_quorum (and guards oversized int
    threshold_k before repr), blocking Python 3.11+ 4300-digit ValueError DoS while
    preserving 3-of-4 BFT liveness.
  - CE-10: Enforces C2SP uint64 range [0, 2^64 - 1] on TlogCheckpoint.tree_size at
    construction, blocking oversized integer DoS in format_c2sp_checkpoint.

G1 Invariant: Pure Python 3.11+ stdlib only, zero ast.Assert nodes (python3 -O safe),
zero chr(36) bytes, deterministic SHA-256 receipts, OASIS SARIF 2.1.0 output.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

QUORUM_VERSION = '0.7.3'
QUORUM_SCHEMA = 'MUHUR-C2SP-QUORUM-V073'
C2SP_UINT64_MAX = (1 << 64) - 1
_HEX_LOWER = frozenset('0123456789abcdef')

QUORUM_RULES: Tuple[Dict[str, Any], ...] = (
    {
        'id': 'MUHUR-QUORUM-001',
        'name': 'SplitViewEquivocationDetected',
        'shortDescription': {'text': 'Two checkpoints share origin and tree_size with different Merkle roots.'},
        'defaultConfiguration': {'level': 'error'},
    },
    {
        'id': 'MUHUR-QUORUM-002',
        'name': 'DuplicateWitnessCosignature',
        'shortDescription': {'text': 'Same witness_id submitted multiple cosignatures (Sybil inflation blocked).'},
        'defaultConfiguration': {'level': 'error'},
    },
    {
        'id': 'MUHUR-QUORUM-003',
        'name': 'UntrustedWitnessIdentity',
        'shortDescription': {'text': 'Cosignature references a witness_id not in the trusted keyring.'},
        'defaultConfiguration': {'level': 'error'},
    },
    {
        'id': 'MUHUR-QUORUM-004',
        'name': 'InvalidWitnessCosignature',
        'shortDescription': {'text': 'Constant-time HMAC-SHA256 cosignature, uint64 timestamp, or keyring secret check failed.'},
        'defaultConfiguration': {'level': 'error'},
    },
    {
        'id': 'MUHUR-QUORUM-005',
        'name': 'QuorumThresholdNotMetOrInvalid',
        'shortDescription': {'text': 'Distinct valid witness count is below threshold_k or threshold_k is invalid.'},
        'defaultConfiguration': {'level': 'error'},
    },
)


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_valid_uint64(val: Any) -> bool:
    return _is_strict_int(val) and 0 <= val <= C2SP_UINT64_MAX


def _has_ctrl_or_chr36(val: str) -> bool:
    for ch in val:
        code = ord(ch)
        if (
            code < 32
            or code == 36
            or code == 127
            or (0x80 <= code <= 0x9F)
            or code in (0x2028, 0x2029)
        ):
            return True
    return False


def _sanitize_identifier(val: Any) -> str:
    if not isinstance(val, str):
        return '<INVALID_TYPE>'
    out_chars: List[str] = []
    for ch in val:
        code = ord(ch)
        if code == 36:
            out_chars.append('<ASCII36>')
        elif code < 32 or code == 127 or (0x80 <= code <= 0x9F) or code in (0x2028, 0x2029):
            out_chars.append('_')
        else:
            out_chars.append(ch)
    cleaned = ''.join(out_chars).strip()
    return cleaned if cleaned else '<EMPTY>'


def _safe_threshold_label(val: Any) -> str:
    if _is_strict_int(val):
        if val < 0 or val > C2SP_UINT64_MAX:
            return '<OUT_OF_UINT64_RANGE>'
        return str(val)
    return _sanitize_identifier(repr(val))


def _validate_hex64(val: str, field_name: str) -> str:
    if not isinstance(val, str) or len(val) != 64:
        raise ValueError(f'{field_name} must be a 64-char strict hex SHA-256 string')
    low = val.lower()
    if not all(ch in _HEX_LOWER for ch in low):
        raise ValueError(f'{field_name} contains non-hex or whitespace characters')
    raw = bytes.fromhex(low)
    if len(raw) != 32:
        raise ValueError(f'{field_name} must decode to exactly 32 bytes')
    return low


@dataclass(frozen=True)
class TlogCheckpoint:
    origin: str
    tree_size: int
    root_hash_hex: str

    def __post_init__(self) -> None:
        if (
            not isinstance(self.origin, str)
            or not self.origin.strip()
            or self.origin != self.origin.strip()
            or _has_ctrl_or_chr36(self.origin)
        ):
            raise ValueError(
                'origin must be a non-empty single-line string without leading/trailing whitespace, '
                'control/Unicode line-separator chars, or ASCII-36'
            )
        if not _is_valid_uint64(self.tree_size):
            raise ValueError('tree_size must be a non-bool integer in C2SP uint64 range [0, 2^64 - 1]')
        _validate_hex64(self.root_hash_hex, 'root_hash_hex')


@dataclass(frozen=True)
class WitnessCosignature:
    witness_id: str
    timestamp_unix: int
    signature_hex: str


def format_c2sp_checkpoint(checkpoint: TlogCheckpoint) -> str:
    """Render canonical 3-line C2SP tlog-checkpoint note body."""
    if not _is_valid_uint64(checkpoint.tree_size):
        raise ValueError('tree_size must be in C2SP uint64 range [0, 2^64 - 1]')
    root_low = _validate_hex64(checkpoint.root_hash_hex, 'root_hash_hex')
    root_b64 = base64.b64encode(bytes.fromhex(root_low)).decode('ascii')
    return f'{checkpoint.origin}\n{checkpoint.tree_size}\n{root_b64}\n'


def build_checkpoint_from_manifest(origin: str, manifest: Mapping[str, Any]) -> TlogCheckpoint:
    """Bridge a Muhur manifest dict into a C2SP TlogCheckpoint."""
    files = manifest.get('files')
    if not isinstance(files, list):
        raise ValueError('manifest.files must be a list')
    root_hex = manifest.get('merkle_root_sha256')
    if not isinstance(root_hex, str):
        raise ValueError('manifest.merkle_root_sha256 must be a 64-char hex string')
    return TlogCheckpoint(
        origin=origin,
        tree_size=len(files),
        root_hash_hex=root_hex.lower(),
    )


def _cosignature_envelope_bytes(checkpoint: TlogCheckpoint, timestamp_unix: int) -> bytes:
    if not _is_valid_uint64(timestamp_unix):
        raise ValueError('timestamp_unix must be in C2SP uint64 range [0, 2^64 - 1]')
    body = format_c2sp_checkpoint(checkpoint)
    return f'cosignature/v1\ntime {timestamp_unix}\n{body}'.encode('utf-8')


def sign_checkpoint_hmac(
    checkpoint: TlogCheckpoint,
    witness_id: str,
    shared_secret: str,
    timestamp_unix: int,
) -> WitnessCosignature:
    """Produce a domain-separated C2SP cosignature/v1 HMAC-SHA256 cosignature."""
    if (
        not isinstance(witness_id, str)
        or not witness_id.strip()
        or witness_id != witness_id.strip()
        or _has_ctrl_or_chr36(witness_id)
    ):
        raise ValueError('witness_id must be a non-empty string without outer whitespace, control chars, or ASCII-36')
    if not _is_valid_uint64(timestamp_unix):
        raise ValueError('timestamp_unix must be a non-bool integer in C2SP uint64 range [0, 2^64 - 1]')
    if not isinstance(shared_secret, str) or not shared_secret.strip():
        raise ValueError('shared_secret must be a non-empty non-whitespace string')
    msg = _cosignature_envelope_bytes(checkpoint, timestamp_unix)
    sig = hmac.new(shared_secret.encode('utf-8'), msg, hashlib.sha256).hexdigest()
    return WitnessCosignature(
        witness_id=witness_id,
        timestamp_unix=timestamp_unix,
        signature_hex=sig,
    )


def _canonical_sha256(obj: Mapping[str, Any]) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    if chr(36) in raw:
        raise ValueError('KURAL-3 violation: ASCII 36 found in canonical payload')
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()


def detect_split_view_equivocation(checkpoints: Sequence[TlogCheckpoint]) -> Dict[str, Any]:
    """Detect split-view equivocation across observed checkpoints."""
    seen: Dict[Tuple[str, int], str] = {}
    violations: List[Dict[str, Any]] = []
    for cp in checkpoints:
        norm_origin = cp.origin.strip()
        key = (norm_origin, cp.tree_size)
        root_low = _validate_hex64(cp.root_hash_hex, 'root_hash_hex')
        if key in seen and not hmac.compare_digest(seen[key], root_low):
            violations.append({
                'rule_id': 'MUHUR-QUORUM-001',
                'witness_id': 'LOG_ORIGIN',
                'message': (
                    f'Split-view equivocation for origin={norm_origin} tree_size={cp.tree_size}: '
                    f'{seen[key][:16]} != {root_low[:16]}'
                ),
            })
        else:
            seen[key] = root_low
    return {
        'schema': QUORUM_SCHEMA,
        'version': QUORUM_VERSION,
        'checkpoints_checked': len(checkpoints),
        'equivocation_detected': len(violations) > 0,
        'violation_count': len(violations),
        'violations': violations,
    }


def verify_witness_quorum(
    checkpoint: TlogCheckpoint,
    cosignatures: Sequence[WitnessCosignature],
    trusted_witness_keys: Mapping[str, str],
    threshold_k: int,
) -> Dict[str, Any]:
    """Fail-closed k-of-n witness cosignature quorum verifier with BFT liveness (3f < n)."""
    violations: List[Dict[str, Any]] = []
    verified_witness_set: set[str] = set()
    valid_witnesses: List[str] = []

    # CE-3: Validate trusted_witness_keys fail-closed (reject empty/whitespace secrets or malformed IDs)
    valid_trusted_keys: Dict[str, str] = {}
    keyring_valid = True
    for k_id, k_secret in trusted_witness_keys.items():
        safe_k_id = _sanitize_identifier(k_id)
        if (
            not isinstance(k_id, str)
            or not k_id.strip()
            or k_id != k_id.strip()
            or _has_ctrl_or_chr36(k_id)
        ):
            keyring_valid = False
            violations.append({
                'rule_id': 'MUHUR-QUORUM-004',
                'witness_id': safe_k_id,
                'message': f'Invalid witness_id in trusted keyring: {safe_k_id}.',
            })
            continue
        if not isinstance(k_secret, str) or not k_secret.strip():
            keyring_valid = False
            violations.append({
                'rule_id': 'MUHUR-QUORUM-004',
                'witness_id': safe_k_id,
                'message': f'Empty or whitespace shared_secret rejected for trusted witness_id={safe_k_id}.',
            })
            continue
        valid_trusted_keys[k_id] = k_secret

    threshold_valid = (
        _is_valid_uint64(threshold_k)
        and threshold_k >= 1
        and threshold_k <= len(valid_trusted_keys)
    )
    if not threshold_valid:
        safe_threshold = _safe_threshold_label(threshold_k)
        violations.append({
            'rule_id': 'MUHUR-QUORUM-005',
            'witness_id': 'THRESHOLD_POLICY',
            'message': (
                f'Invalid threshold_k={safe_threshold} for valid_trusted_witness_count={len(valid_trusted_keys)}'
            ),
        })

    for cosig in cosignatures:
        raw_wid = cosig.witness_id
        safe_wid = _sanitize_identifier(raw_wid)

        # CE-1: Reject adversarial witness_id containing chr(36) or control chars without crashing
        if (
            not isinstance(raw_wid, str)
            or not raw_wid.strip()
            or raw_wid != raw_wid.strip()
            or _has_ctrl_or_chr36(raw_wid)
        ):
            violations.append({
                'rule_id': 'MUHUR-QUORUM-003',
                'witness_id': safe_wid,
                'message': f'Malformed or forbidden characters in witness_id={safe_wid} rejected.',
            })
            continue

        # CE-5: Only reject duplicates after a witness has already supplied a valid cosignature
        if raw_wid in verified_witness_set:
            violations.append({
                'rule_id': 'MUHUR-QUORUM-002',
                'witness_id': safe_wid,
                'message': f'Duplicate cosignature from witness_id={safe_wid} rejected.',
            })
            continue

        if raw_wid not in valid_trusted_keys:
            violations.append({
                'rule_id': 'MUHUR-QUORUM-003',
                'witness_id': safe_wid,
                'message': f'Untrusted or invalid-key witness_id={safe_wid} not present in valid trusted keyring.',
            })
            continue

        # CE-9: Reject non-uint64 timestamps before decimal formatting to prevent 4300-digit ValueError DoS
        if not _is_valid_uint64(cosig.timestamp_unix):
            violations.append({
                'rule_id': 'MUHUR-QUORUM-004',
                'witness_id': safe_wid,
                'message': f'Invalid or out-of-uint64-range timestamp_unix for witness_id={safe_wid}.',
            })
            continue

        expected = hmac.new(
            valid_trusted_keys[raw_wid].encode('utf-8'),
            _cosignature_envelope_bytes(checkpoint, cosig.timestamp_unix),
            hashlib.sha256,
        ).hexdigest()
        sig_ok = (
            isinstance(cosig.signature_hex, str)
            and len(cosig.signature_hex) == 64
            and all(ch in _HEX_LOWER for ch in cosig.signature_hex.lower())
            and hmac.compare_digest(expected, cosig.signature_hex.lower())
        )
        if not sig_ok:
            violations.append({
                'rule_id': 'MUHUR-QUORUM-004',
                'witness_id': safe_wid,
                'message': f'HMAC-SHA256 cosignature mismatch for witness_id={safe_wid}.',
            })
            continue

        verified_witness_set.add(raw_wid)
        valid_witnesses.append(raw_wid)

    if threshold_valid and len(valid_witnesses) < threshold_k:
        violations.append({
            'rule_id': 'MUHUR-QUORUM-005',
            'witness_id': 'QUORUM_GATE',
            'message': (
                f'Quorum not met: valid_distinct_witnesses={len(valid_witnesses)} < threshold_k={threshold_k}'
            ),
        })

    # CE-2 & CE-5: BFT liveness — quorum succeeds iff policy & keyring are valid and >= k distinct valid witnesses signed
    quorum_satisfied = threshold_valid and keyring_valid and len(valid_witnesses) >= threshold_k
    cp_note = format_c2sp_checkpoint(checkpoint)
    core: Dict[str, Any] = {
        'schema': QUORUM_SCHEMA,
        'version': QUORUM_VERSION,
        'origin': checkpoint.origin,
        'tree_size': checkpoint.tree_size,
        'root_hash_hex': checkpoint.root_hash_hex.lower(),
        'checkpoint_sha256': hashlib.sha256(cp_note.encode('utf-8')).hexdigest(),
        'threshold_k': threshold_k if _is_valid_uint64(threshold_k) else -1,
        'trusted_witness_count': len(valid_trusted_keys),
        'keyring_valid': keyring_valid,
        'valid_distinct_witnesses': len(valid_witnesses),
        'valid_witness_ids': sorted(valid_witnesses),
        'quorum_satisfied': quorum_satisfied,
        'violation_count': len(violations),
        'violations': violations,
    }
    digest = _canonical_sha256(core)
    core['quorum_receipt_id'] = f'QUORUM-{digest[:16].upper()}'
    core['quorum_receipt_sha256'] = digest
    return core


def build_quorum_sarif_report(quorum_result: Mapping[str, Any]) -> Dict[str, Any]:
    """Emit OASIS SARIF 2.1.0 report (zero chr(36))."""
    results = []
    for v in quorum_result.get('violations', []):
        results.append({
            'ruleId': v['rule_id'],
            'level': 'error',
            'message': {'text': v['message']},
            'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'muhur_checkpoint.note'}}}],
            'properties': {'witness_id': v['witness_id']},
        })
    return {
        'version': '2.1.0',
        'schema': 'https://json.schemastore.org/sarif-2.1.0.json',
        'runs': [
            {
                'tool': {
                    'driver': {
                        'name': 'muhur-witness-quorum',
                        'version': QUORUM_VERSION,
                        'rules': list(QUORUM_RULES),
                    }
                },
                'results': results,
                'properties': {
                    'quorum_receipt_id': quorum_result['quorum_receipt_id'],
                    'quorum_satisfied': quorum_result['quorum_satisfied'],
                },
            }
        ],
    }


def _self_test() -> Dict[str, Any]:
    cp = TlogCheckpoint(origin='alplab.muhur/v0.7.3/self-test', tree_size=12, root_hash_hex='c' * 64)
    keys = {'w1': 'sec-1', 'w2': 'sec-2', 'w3': 'sec-3', 'w4': 'sec-4'}
    sigs = [
        WitnessCosignature(witness_id='w1', timestamp_unix=10 ** 5000, signature_hex='0' * 64),
        WitnessCosignature(witness_id='w1', timestamp_unix=1764980099, signature_hex='0' * 64),
        sign_checkpoint_hmac(cp, 'w1', keys['w1'], 1764980100),
        sign_checkpoint_hmac(cp, 'w2', keys['w2'], 1764980101),
        sign_checkpoint_hmac(cp, 'w3', keys['w3'], 1764980102),
        WitnessCosignature(witness_id='w4', timestamp_unix=1764980103, signature_hex='0' * 64),
    ]
    res = verify_witness_quorum(cp, sigs, keys, threshold_k=3)
    if not res['quorum_satisfied'] or res['violation_count'] != 3:
        raise RuntimeError('Self-test BFT quorum unexpectedly failed')
    return res


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description='Muhur v0.7.3 C2SP tlog-checkpoint & k-of-n Witness Quorum Verifier')
    parser.add_argument('--self-test', action='store_true', help='Run deterministic self-test')
    args = parser.parse_args(argv)
    if args.self_test:
        res = _self_test()
        out = json.dumps(res, indent=2, sort_keys=True, ensure_ascii=True)
        if chr(36) in out:
            raise RuntimeError('KURAL-3 chr(36) violation in stdout')
        print(out)
        return 0
    parser.print_help()
    return 1


if __name__ == '__main__':
    sys.exit(main())

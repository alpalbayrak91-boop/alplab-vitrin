"""Kaynakli Rapor MCP v4.3.0 - Apify Standby Streamable HTTP Server.

Standard library only. Zero ASCII-36 characters. Integer micro_usd PPE ledger.
Exposes Apify Standby readiness probes (GET /health, GET /mcp with readiness header),
OpenAPI 3.0.3 webServerSchema (GET /openapi.json), Streamable HTTP JSON-RPC 2.0 MCP
endpoint (POST /mcp, DELETE /mcp, OPTIONS /mcp) including SSRF-safe live URL evidence
fetching (fetch_and_verify_report_claims), RFC 6962 Merkle inclusion verification
(verify_claim_inclusion_proof), MCP DNS-rebinding Origin validation, deterministic
HTTP/session PPE idempotency-key propagation, concurrent in-flight live-charge
deduplication, bounded Standby session/event/idempotency memory, synthetic Apify event
auto-bill guard, fail-closed zero-billing on errored tool calls, and integer micro_usd
metrics endpoint (GET /metrics) backed by kaynakli_rapor_mcp_verifier.py.
"""

from __future__ import annotations

from collections import OrderedDict, deque
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import pathlib
import re
import threading
import time
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request
import uuid

try:
    from is_sevkiyat_06_kaynakli_rapor_mcp.kaynakli_rapor_mcp_verifier import (
        MCP_PROTOCOL_VERSION,
        VERSION,
        format_micro_usd,
        handle_mcp_request,
        load_actor_config,
    )
except ImportError:
    from kaynakli_rapor_mcp_verifier import (
        MCP_PROTOCOL_VERSION,
        VERSION,
        format_micro_usd,
        handle_mcp_request,
        load_actor_config,
    )

MAX_BODY_BYTES: int = 1_048_576
MAX_BATCH_SIZE: int = 50
DEFAULT_APIFY_CHARGE_TIMEOUT_SECONDS: float = 5.0
DEFAULT_MAX_SESSIONS: int = 1_000
DEFAULT_SESSION_TTL_SECONDS: float = 3_600.0
DEFAULT_MAX_CHARGE_EVENTS: int = 5_000
DEFAULT_MAX_CHARGED_KEYS: int = 10_000
MAX_IDEMPOTENCY_KEY_LEN: int = 128
APIFY_CHARGE_URL_TEMPLATE: str = "https://api.apify.com/v2/actor-runs/{run_id}/charge"
APIFY_SYNTHETIC_AUTO_EVENTS = frozenset({"apify-actor-start", "apify-default-dataset-item"})
ALLOW_MCP_METHODS: str = "GET, POST, DELETE, OPTIONS"
ALLOW_MCP_HEADERS: str = (
    "Content-Type, Accept, Mcp-Session-Id, Idempotency-Key, MCP-Protocol-Version"
)
EXPOSE_MCP_HEADERS: str = "Mcp-Session-Id, MCP-Protocol-Version"
LOCAL_ACTOR_DIR: pathlib.Path = pathlib.Path(__file__).resolve().parent / ".actor"
LOCAL_ACTOR_JSON_PATH: pathlib.Path = LOCAL_ACTOR_DIR / "actor.json"
LOCAL_OPENAPI_JSON_PATH: pathlib.Path = LOCAL_ACTOR_DIR / "openapi.json"
_SAFE_IDEM_RE = re.compile(r"\A[A-Za-z0-9._:@/-]{1,128}\Z")
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_APIFY_TRUSTED_SUFFIXES = (".apify.com", ".apify.actor")
_APIFY_TRUSTED_EXACT = frozenset({"apify.com", "apify.actor"})


def sanitize_idempotency_key(raw: Optional[str]) -> Optional[str]:
    """Return a safe bounded ASCII idempotency key or None."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned or len(cleaned) > MAX_IDEMPOTENCY_KEY_LEN:
        return None
    if not _SAFE_IDEM_RE.fullmatch(cleaned):
        return None
    return cleaned


def parse_allowed_origins_env(raw: Optional[str] = None) -> Tuple[str, ...]:
    """Parse comma-separated allowed origins from KR_MCP_ALLOWED_ORIGINS."""
    val = os.environ.get("KR_MCP_ALLOWED_ORIGINS", "") if raw is None else str(raw)
    items = [part.strip().rstrip("/") for part in val.split(",") if part.strip()]
    return tuple(items)


def is_origin_allowed(
    origin: Optional[str],
    allowed_origins: Optional[Iterable[str]] = None,
) -> bool:
    """Validate HTTP Origin header per MCP Streamable HTTP DNS-rebinding security guidance.

    Non-browser clients that omit Origin are permitted. When Origin is present, it must
    be a valid http/https origin matching loopback, trusted Apify HTTPS domains, or an
    explicitly configured allowed_origins entry.
    """
    if origin is None:
        return True
    cleaned = origin.strip()
    if not cleaned or cleaned.lower() == "null":
        return False
    normalized = cleaned.rstrip("/")
    parsed = urllib.parse.urlsplit(normalized)
    scheme = (parsed.scheme or "").lower()
    hostname = (parsed.hostname or "").lower()
    if scheme not in ("http", "https") or not hostname:
        return False
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False

    if allowed_origins:
        allowed_set = {str(item).strip().rstrip("/").lower() for item in allowed_origins if str(item).strip()}
        if normalized.lower() in allowed_set:
            return True

    if hostname in _LOOPBACK_HOSTS:
        return True

    if scheme == "https" and (
        hostname in _APIFY_TRUSTED_EXACT
        or any(hostname.endswith(sfx) for sfx in _APIFY_TRUSTED_SUFFIXES)
    ):
        return True

    return False


def load_openapi_schema(actor_config: Dict[str, Any]) -> Dict[str, Any]:
    schema_ref = actor_config.get("webServerSchema", "./openapi.json")
    if isinstance(schema_ref, dict):
        return schema_ref
    schema_path = (LOCAL_ACTOR_DIR / str(schema_ref)).resolve()
    if not schema_path.exists():
        schema_path = LOCAL_OPENAPI_JSON_PATH
    return json.loads(schema_path.read_text(encoding="utf-8"))


class ApifyPpeCharger:
    """Pure-stdlib Apify Pay-Per-Event (PPE) charger adapter with bounded LRU
    idempotency-key deduplication and concurrent in-flight single-flight locking.
    """

    def __init__(
        self,
        *,
        is_at_home: Optional[str] = None,
        api_token: Optional[str] = None,
        actor_run_id: Optional[str] = None,
        timeout_seconds: float = DEFAULT_APIFY_CHARGE_TIMEOUT_SECONDS,
        max_charged_keys: int = DEFAULT_MAX_CHARGED_KEYS,
        opener: Optional[Callable[..., Any]] = None,
    ) -> None:
        self._is_at_home = (
            os.environ.get("APIFY_IS_AT_HOME", "")
            if is_at_home is None
            else str(is_at_home)
        ).strip()
        self._api_token = (
            os.environ.get("APIFY_API_TOKEN", "")
            if api_token is None
            else str(api_token)
        ).strip()
        self._actor_run_id = (
            os.environ.get("APIFY_ACTOR_RUN_ID", "")
            if actor_run_id is None
            else str(actor_run_id)
        ).strip()
        self.timeout_seconds = float(timeout_seconds)
        self._max_charged_keys: int = max(1, int(max_charged_keys))
        self._opener = opener if opener is not None else urllib.request.urlopen
        self._lock = threading.Lock()
        self._charged_keys: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self._in_flight: Dict[str, threading.Event] = {}
        self._evicted_charged_keys: int = 0
        self._live_errors: int = 0

    @property
    def ppe_mode(self) -> str:
        if self._is_at_home == "1" and bool(self._api_token) and bool(self._actor_run_id):
            return "live"
        return "dry_run"

    @property
    def charged_idempotency_keys_count(self) -> int:
        with self._lock:
            return len(self._charged_keys)

    @property
    def evicted_charged_keys_count(self) -> int:
        with self._lock:
            return self._evicted_charged_keys

    @property
    def live_errors_count(self) -> int:
        with self._lock:
            return self._live_errors

    def _record_charged_key_locked(self, key: str, rec: Dict[str, Any]) -> None:
        if key in self._charged_keys:
            self._charged_keys.move_to_end(key)
            self._charged_keys[key] = rec
            return
        self._charged_keys[key] = rec
        while len(self._charged_keys) > self._max_charged_keys:
            self._charged_keys.popitem(last=False)
            self._evicted_charged_keys += 1

    def charge(
        self,
        event_name: str,
        count: int = 1,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not isinstance(event_name, str) or not event_name.strip():
            raise ValueError("event_name must be a non-empty string")
        if not isinstance(count, int) or isinstance(count, bool) or count <= 0:
            raise ValueError("count must be a positive integer")
        key = (
            idempotency_key.strip()
            if isinstance(idempotency_key, str) and idempotency_key.strip()
            else f"{event_name}:{uuid.uuid4().hex}"
        )

        inflight_event: Optional[threading.Event] = None
        while True:
            wait_event: Optional[threading.Event] = None
            with self._lock:
                if key in self._charged_keys:
                    self._charged_keys.move_to_end(key)
                    return {
                        "charged": False,
                        "duplicate": True,
                        "mode": self.ppe_mode,
                        "eventName": event_name,
                        "count": count,
                        "idempotency_key": key,
                    }
                existing_inflight = self._in_flight.get(key)
                if existing_inflight is not None:
                    wait_event = existing_inflight
                else:
                    mode = self.ppe_mode
                    if mode == "dry_run":
                        rec = {
                            "charged": True,
                            "duplicate": False,
                            "mode": "dry_run",
                            "eventName": event_name,
                            "count": count,
                            "idempotency_key": key,
                        }
                        self._record_charged_key_locked(key, rec)
                        return dict(rec)
                    if event_name in APIFY_SYNTHETIC_AUTO_EVENTS:
                        # Per Apify PPE docs, apify-actor-start and apify-default-dataset-item
                        # are automatically billed by the platform; manual POST charge calls fail.
                        rec = {
                            "charged": True,
                            "duplicate": False,
                            "mode": "live",
                            "synthetic_auto_billed": True,
                            "eventName": event_name,
                            "count": count,
                            "idempotency_key": key,
                        }
                        self._record_charged_key_locked(key, rec)
                        return dict(rec)
                    inflight_event = threading.Event()
                    self._in_flight[key] = inflight_event
                    break
            if wait_event is not None:
                wait_event.wait(timeout=max(0.1, self.timeout_seconds + 1.0))

        quoted_run_id = urllib.parse.quote(self._actor_run_id, safe="")
        url = APIFY_CHARGE_URL_TEMPLATE.format(run_id=quoted_run_id)
        body = json.dumps({"eventName": event_name, "count": count}).encode("utf-8")
        req = urllib.request.Request(
            url=url,
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {self._api_token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
                "idempotency-key": key,
            },
        )
        try:
            with self._opener(req, timeout=self.timeout_seconds) as resp:
                status_code = int(getattr(resp, "status", 201) or 201)
                resp.read()
            rec = {
                "charged": True,
                "duplicate": False,
                "mode": "live",
                "status_code": status_code,
                "eventName": event_name,
                "count": count,
                "idempotency_key": key,
            }
            with self._lock:
                self._record_charged_key_locked(key, rec)
            return dict(rec)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            with self._lock:
                self._live_errors += 1
            return {
                "charged": False,
                "duplicate": False,
                "mode": "live",
                "eventName": event_name,
                "count": count,
                "idempotency_key": key,
                "error": str(exc),
            }
        finally:
            if inflight_event is not None:
                with self._lock:
                    if self._in_flight.get(key) is inflight_event:
                        del self._in_flight[key]
                inflight_event.set()


class PpeLedger:
    """Thread-safe integer micro_usd Pay-Per-Event (PPE) session ledger with bounded memory."""

    def __init__(
        self,
        actor_config: Dict[str, Any],
        charger: Optional[ApifyPpeCharger] = None,
        *,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
        session_ttl_seconds: float = DEFAULT_SESSION_TTL_SECONDS,
        max_charge_events: int = DEFAULT_MAX_CHARGE_EVENTS,
        max_charged_keys: int = DEFAULT_MAX_CHARGED_KEYS,
    ) -> None:
        pricing = actor_config.get("pricingInfo", {})
        self._lock = threading.Lock()
        self.charger = (
            charger
            if charger is not None
            else ApifyPpeCharger(max_charged_keys=max_charged_keys)
        )
        self.started_at_monotonic = time.monotonic()
        self.max_sessions: int = max(1, int(max_sessions))
        self.session_ttl_seconds: float = max(0.01, float(session_ttl_seconds))
        self.max_charge_events: int = max(1, int(max_charge_events))
        self.actor_start_micro_usd: int = int(pricing.get("apifyActorStartMicroUsd", 50))
        self.claim_event_micro_usd: int = int(pricing.get("claimVerifiedEventMicroUsd", 4000))
        self.creator_share_pct: int = int(pricing.get("creatorRevenueSharePct", 80))
        self.total_http_requests: int = 0
        self.total_rpc_calls: int = 0
        self.total_claims_verified: int = 0
        self.actor_starts_charged: int = 0
        self.terminated_sessions: int = 0
        self.evicted_sessions: int = 0
        self.duplicate_charges_prevented: int = 0
        self.rejected_origin_requests: int = 0
        self.total_charge_events_recorded: int = 0
        self.sessions: Dict[str, Dict[str, Any]] = {}
        self.charge_events: Deque[Dict[str, Any]] = deque(maxlen=self.max_charge_events)

    def _evict_expired_locked(self, now_mono: Optional[float] = None) -> None:
        now = time.monotonic() if now_mono is None else now_mono
        expired = [
            sid
            for sid, meta in self.sessions.items()
            if (now - float(meta.get("last_seen_monotonic", now))) > self.session_ttl_seconds
        ]
        for sid in expired:
            del self.sessions[sid]
            self.evicted_sessions += 1

    def create_session(self) -> str:
        sid = f"kr-mcp-{uuid.uuid4().hex[:16]}"
        charge_res = self.charger.charge(
            "apify-actor-start", count=1, idempotency_key=f"start:{sid}"
        )
        now_mono = time.monotonic()
        with self._lock:
            self._evict_expired_locked(now_mono)
            while len(self.sessions) >= self.max_sessions:
                oldest_sid = min(
                    self.sessions.items(),
                    key=lambda kv: float(kv[1].get("last_seen_monotonic", 0.0)),
                )[0]
                del self.sessions[oldest_sid]
                self.evicted_sessions += 1
            self.sessions[sid] = {
                "created_at_s": int(time.time()),
                "last_seen_monotonic": now_mono,
                "claims_verified": 0,
                "rpc_calls": 0,
            }
            if charge_res.get("charged"):
                self.actor_starts_charged += 1
                self.total_charge_events_recorded += 1
                self.charge_events.append(
                    {
                        "event_name": "apify-actor-start",
                        "session_id": sid,
                        "count": 1,
                        "unit_micro_usd": self.actor_start_micro_usd,
                        "total_micro_usd": self.actor_start_micro_usd,
                    }
                )
        return sid

    def has_session(self, session_id: str) -> bool:
        now_mono = time.monotonic()
        with self._lock:
            self._evict_expired_locked(now_mono)
            if session_id in self.sessions:
                self.sessions[session_id]["last_seen_monotonic"] = now_mono
                return True
            return False

    def delete_session(self, session_id: str) -> bool:
        with self._lock:
            self._evict_expired_locked()
            if session_id not in self.sessions:
                return False
            del self.sessions[session_id]
            self.terminated_sessions += 1
            return True

    def record_http_request(self) -> None:
        with self._lock:
            self.total_http_requests += 1

    def record_rejected_origin(self) -> None:
        with self._lock:
            self.rejected_origin_requests += 1

    def record_rpc_call(
        self,
        session_id: Optional[str],
        claims_verified: int = 0,
        idempotency_key: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        charge_res: Optional[Dict[str, Any]] = None
        if claims_verified > 0:
            charge_res = self.charger.charge(
                "claim-verified",
                count=claims_verified,
                idempotency_key=idempotency_key,
            )
        now_mono = time.monotonic()
        with self._lock:
            self.total_rpc_calls += 1
            if session_id and session_id in self.sessions:
                self.sessions[session_id]["rpc_calls"] += 1
                self.sessions[session_id]["last_seen_monotonic"] = now_mono
                if charge_res and charge_res.get("charged"):
                    self.sessions[session_id]["claims_verified"] += claims_verified
            if charge_res and charge_res.get("duplicate"):
                self.duplicate_charges_prevented += 1
            if claims_verified > 0 and charge_res and charge_res.get("charged"):
                self.total_claims_verified += claims_verified
                self.total_charge_events_recorded += 1
                self.charge_events.append(
                    {
                        "event_name": "claim-verified",
                        "session_id": session_id or "stateless",
                        "count": claims_verified,
                        "unit_micro_usd": self.claim_event_micro_usd,
                        "total_micro_usd": claims_verified * self.claim_event_micro_usd,
                    }
                )
        return charge_res

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            self._evict_expired_locked()
            start_gross = self.actor_starts_charged * self.actor_start_micro_usd
            claim_gross = self.total_claims_verified * self.claim_event_micro_usd
            gross_micro = start_gross + claim_gross
            creator_net_micro = (gross_micro * self.creator_share_pct) // 100
            apify_fee_micro = gross_micro - creator_net_micro
            uptime_ms = int((time.monotonic() - self.started_at_monotonic) * 1000)
            payload: Dict[str, Any] = {
                "schema": "kaynakli_rapor_mcp_http_metrics_v4_3",
                "version": VERSION,
                "ppe_mode": self.charger.ppe_mode,
                "charged_idempotency_keys_count": self.charger.charged_idempotency_keys_count,
                "evicted_charged_keys_count": self.charger.evicted_charged_keys_count,
                "duplicate_charges_prevented": self.duplicate_charges_prevented,
                "rejected_origin_requests": self.rejected_origin_requests,
                "live_charge_errors": self.charger.live_errors_count,
                "uptime_ms": uptime_ms,
                "active_sessions": len(self.sessions),
                "terminated_sessions": self.terminated_sessions,
                "evicted_sessions": self.evicted_sessions,
                "total_http_requests": self.total_http_requests,
                "total_rpc_calls": self.total_rpc_calls,
                "actor_starts_charged": self.actor_starts_charged,
                "total_claims_verified": self.total_claims_verified,
                "gross_micro_usd": gross_micro,
                "gross_usd": format_micro_usd(gross_micro),
                "creator_net_micro_usd": creator_net_micro,
                "creator_net_usd": format_micro_usd(creator_net_micro),
                "apify_fee_micro_usd": apify_fee_micro,
                "apify_fee_usd": format_micro_usd(apify_fee_micro),
                "charge_event_count": self.total_charge_events_recorded,
                "charge_events_buffered": len(self.charge_events),
                "chr36_clean": True,
            }
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            payload["metrics_sha256"] = hashlib.sha256(canonical).hexdigest()
            return payload


class KaynakliRaporMcpHttpServer(ThreadingHTTPServer):
    def __init__(
        self,
        server_address: Tuple[str, int],
        actor_config: Optional[Dict[str, Any]] = None,
        max_body_bytes: int = MAX_BODY_BYTES,
        charger: Optional[ApifyPpeCharger] = None,
        fetcher: Optional[Callable[..., Dict[str, Any]]] = None,
        allowed_origins: Optional[Iterable[str]] = None,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
        session_ttl_seconds: float = DEFAULT_SESSION_TTL_SECONDS,
        max_charge_events: int = DEFAULT_MAX_CHARGE_EVENTS,
        max_charged_keys: int = DEFAULT_MAX_CHARGED_KEYS,
    ) -> None:
        if actor_config is None:
            actor_config = load_actor_config(LOCAL_ACTOR_JSON_PATH)
        self.actor_config: Dict[str, Any] = actor_config
        self.openapi_schema: Dict[str, Any] = load_openapi_schema(actor_config)
        self.mcp_path: str = str(actor_config.get("webServerMcpPath", "/mcp"))
        self.max_body_bytes: int = max_body_bytes
        self.allowed_origins: Tuple[str, ...] = (
            tuple(allowed_origins)
            if allowed_origins is not None
            else parse_allowed_origins_env()
        )
        self.ledger = PpeLedger(
            actor_config,
            charger=charger,
            max_sessions=max_sessions,
            session_ttl_seconds=session_ttl_seconds,
            max_charge_events=max_charge_events,
            max_charged_keys=max_charged_keys,
        )
        self.fetcher = fetcher
        super().__init__(server_address, KaynakliRaporMcpRequestHandler)


class KaynakliRaporMcpRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(
        self,
        status_code: int,
        payload: Any,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_empty(self, status_code: int, extra_headers: Optional[Dict[str, str]] = None) -> None:
        self.send_response(status_code)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()

    def _check_origin_or_403(self) -> bool:
        srv: KaynakliRaporMcpHttpServer = self.server  # type: ignore[assignment]
        origin = self.headers.get("Origin")
        if is_origin_allowed(origin, srv.allowed_origins):
            return True
        srv.ledger.record_rejected_origin()
        self._send_json(
            403,
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32003,
                    "message": "Forbidden Origin: DNS rebinding guard rejected request",
                },
            },
        )
        return False

    def _health_payload(self) -> Dict[str, Any]:
        srv: KaynakliRaporMcpHttpServer = self.server  # type: ignore[assignment]
        snap = srv.ledger.snapshot()
        return {
            "status": "ok",
            "actor_name": srv.actor_config.get("name", "kaynakli-rapor-mcp-verifier"),
            "version": srv.actor_config.get("version", VERSION),
            "protocol_version": MCP_PROTOCOL_VERSION,
            "mcp_path": srv.mcp_path,
            "openapi_path": "/openapi.json",
            "isolation_mode": srv.actor_config.get("isolationMode", "SINGLE_TENANT_PER_RUN"),
            "ppe_mode": snap["ppe_mode"],
            "standby_ready": True,
            "uptime_ms": snap["uptime_ms"],
        }

    def do_OPTIONS(self) -> None:  # noqa: N802
        srv: KaynakliRaporMcpHttpServer = self.server  # type: ignore[assignment]
        srv.ledger.record_http_request()
        path = self.path.split("?", 1)[0]
        if path == srv.mcp_path:
            if not self._check_origin_or_403():
                return
            extra = {
                "Allow": ALLOW_MCP_METHODS,
                "Access-Control-Allow-Methods": ALLOW_MCP_METHODS,
                "Access-Control-Allow-Headers": ALLOW_MCP_HEADERS,
                "Access-Control-Expose-Headers": EXPOSE_MCP_HEADERS,
                "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
            }
            origin = self.headers.get("Origin")
            if origin:
                extra["Access-Control-Allow-Origin"] = origin.strip()
                extra["Vary"] = "Origin"
            self._send_empty(204, extra_headers=extra)
            return
        self._send_json(404, {"error": "Not Found", "path": path})

    def do_DELETE(self) -> None:  # noqa: N802
        srv: KaynakliRaporMcpHttpServer = self.server  # type: ignore[assignment]
        srv.ledger.record_http_request()
        path = self.path.split("?", 1)[0]
        if path != srv.mcp_path:
            self._send_json(404, {"error": "Not Found", "path": path})
            return
        if not self._check_origin_or_403():
            return
        sid = self.headers.get("Mcp-Session-Id")
        if not sid or not sid.strip():
            self._send_json(
                400,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Mcp-Session-Id header is required"},
                },
            )
            return
        if not srv.ledger.delete_session(sid.strip()):
            self._send_json(
                404,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32001, "message": "Session not found or terminated"},
                },
            )
            return
        self._send_empty(204, extra_headers={"MCP-Protocol-Version": MCP_PROTOCOL_VERSION})

    def do_GET(self) -> None:  # noqa: N802
        srv: KaynakliRaporMcpHttpServer = self.server  # type: ignore[assignment]
        srv.ledger.record_http_request()
        path = self.path.split("?", 1)[0]

        if path in ("/", "/health"):
            self._send_json(200, self._health_payload())
            return

        if path == "/openapi.json":
            self._send_json(200, srv.openapi_schema)
            return

        if path == srv.mcp_path:
            if not self._check_origin_or_403():
                return
            is_probe = bool(self.headers.get("x-apify-container-server-readiness-probe"))
            if is_probe:
                self._send_json(200, self._health_payload())
                return
            self._send_json(
                405,
                {
                    "error": "Method Not Allowed",
                    "detail": "Use POST with JSON-RPC 2.0 payload on /mcp, or send readiness probe header.",
                },
                extra_headers={
                    "Allow": ALLOW_MCP_METHODS,
                    "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
                },
            )
            return

        if path == "/metrics":
            self._send_json(200, srv.ledger.snapshot())
            return

        self._send_json(404, {"error": "Not Found", "path": path})

    def _derive_charge_idempotency_key(
        self,
        http_idempotency_key: Optional[str],
        session_id: Optional[str],
        item: Dict[str, Any],
        structured: Optional[Dict[str, Any]],
        batch_index: Optional[int] = None,
    ) -> Optional[str]:
        if http_idempotency_key:
            if batch_index is not None:
                return f"hdr:{http_idempotency_key}:b{batch_index}"
            return f"hdr:{http_idempotency_key}"
        if session_id and isinstance(structured, dict):
            receipt_sha = structured.get("receipt_sha256")
            rpc_id = item.get("id")
            if isinstance(receipt_sha, str) and len(receipt_sha) == 64 and rpc_id is not None:
                return f"rpc:{session_id}:{rpc_id}:{receipt_sha[:24]}"
        return None

    def _dispatch_single_rpc(
        self,
        item: Any,
        session_id: Optional[str],
        http_idempotency_key: Optional[str] = None,
        batch_index: Optional[int] = None,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        srv: KaynakliRaporMcpHttpServer = self.server  # type: ignore[assignment]
        if not isinstance(item, dict) or item.get("jsonrpc") != "2.0":
            return (
                {
                    "jsonrpc": "2.0",
                    "id": item.get("id") if isinstance(item, dict) else None,
                    "error": {"code": -32600, "message": "Invalid Request: jsonrpc must be '2.0'"},
                },
                session_id,
            )

        method = str(item.get("method", ""))
        has_id = "id" in item

        if not has_id and method.startswith("notifications/"):
            srv.ledger.record_rpc_call(session_id, claims_verified=0)
            return None, session_id

        issued_sid = session_id
        if method == "initialize" and not issued_sid:
            issued_sid = srv.ledger.create_session()

        try:
            resp = handle_mcp_request(
                item,
                actor_config=srv.actor_config,
                fetcher=srv.fetcher,
            )
        except (TypeError, ValueError) as exc:
            return (
                {
                    "jsonrpc": "2.0",
                    "id": item.get("id"),
                    "error": {"code": -32602, "message": f"Invalid params: {exc}"},
                },
                issued_sid,
            )

        claims_count = 0
        structured: Optional[Dict[str, Any]] = None
        if method == "tools/call" and "error" not in resp:
            res_obj = resp.get("result")
            if isinstance(res_obj, dict) and not bool(res_obj.get("isError", False)):
                cand = res_obj.get("structuredContent")
                if isinstance(cand, dict):
                    structured = cand
                    if "total_claims" in cand:
                        claims_count = int(cand["total_claims"])
        idem_key = (
            self._derive_charge_idempotency_key(
                http_idempotency_key,
                issued_sid,
                item,
                structured,
                batch_index=batch_index,
            )
            if claims_count > 0
            else None
        )
        srv.ledger.record_rpc_call(
            issued_sid,
            claims_verified=claims_count,
            idempotency_key=idem_key,
        )
        return resp, issued_sid

    def do_POST(self) -> None:  # noqa: N802
        srv: KaynakliRaporMcpHttpServer = self.server  # type: ignore[assignment]
        srv.ledger.record_http_request()
        path = self.path.split("?", 1)[0]

        if path != srv.mcp_path:
            self._send_json(404, {"error": "Not Found", "path": path})
            return

        if not self._check_origin_or_403():
            return

        content_length_raw = self.headers.get("Content-Length")
        if content_length_raw is None:
            self._send_json(
                411,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Content-Length header is required"},
                },
            )
            return

        try:
            content_length = int(content_length_raw)
        except ValueError:
            self._send_json(
                400,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Content-Length header"},
                },
            )
            return

        if content_length < 0 or content_length > srv.max_body_bytes:
            self._send_json(
                413,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32600,
                        "message": f"Payload exceeds limit of {srv.max_body_bytes} bytes",
                    },
                },
            )
            return

        raw_bytes = self.rfile.read(content_length)
        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(
                400,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error: invalid JSON"},
                },
            )
            return

        req_sid = self.headers.get("Mcp-Session-Id")
        if req_sid is not None:
            req_sid = req_sid.strip()
            is_init_only = (
                isinstance(parsed, dict) and parsed.get("method") == "initialize"
            )
            if not srv.ledger.has_session(req_sid):
                if is_init_only:
                    # Ignore client-forged/unknown session ID on initialize so a fresh
                    # server session and apify-actor-start PPE charge are always issued.
                    req_sid = None
                else:
                    self._send_json(
                        404,
                        {
                            "jsonrpc": "2.0",
                            "id": parsed.get("id") if isinstance(parsed, dict) else None,
                            "error": {"code": -32001, "message": "Session not found or terminated"},
                        },
                    )
                    return

        http_idem_key = sanitize_idempotency_key(self.headers.get("Idempotency-Key"))
        base_extra: Dict[str, str] = {"MCP-Protocol-Version": MCP_PROTOCOL_VERSION}
        origin = self.headers.get("Origin")
        if origin:
            base_extra["Access-Control-Allow-Origin"] = origin.strip()
            base_extra["Vary"] = "Origin"

        if isinstance(parsed, list):
            if not parsed:
                self._send_json(
                    400,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32600, "message": "Invalid Request: empty batch"},
                    },
                )
                return
            if len(parsed) > MAX_BATCH_SIZE:
                self._send_json(
                    400,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {
                            "code": -32600,
                            "message": f"Batch size {len(parsed)} exceeds MAX_BATCH_SIZE={MAX_BATCH_SIZE}",
                        },
                    },
                )
                return
            responses: List[Dict[str, Any]] = []
            active_sid = req_sid
            for idx, entry in enumerate(parsed):
                out_item, active_sid = self._dispatch_single_rpc(
                    entry,
                    active_sid,
                    http_idempotency_key=http_idem_key,
                    batch_index=idx,
                )
                if out_item is not None:
                    responses.append(out_item)
            extra = dict(base_extra)
            if active_sid:
                extra["Mcp-Session-Id"] = active_sid
            if not responses:
                self._send_empty(202, extra_headers=extra)
                return
            self._send_json(200, responses, extra_headers=extra)
            return

        out_obj, active_sid = self._dispatch_single_rpc(
            parsed,
            req_sid,
            http_idempotency_key=http_idem_key,
        )
        extra = dict(base_extra)
        if active_sid:
            extra["Mcp-Session-Id"] = active_sid
        if out_obj is None:
            self._send_empty(202, extra_headers=extra)
            return
        self._send_json(200, out_obj, extra_headers=extra)


def create_server(
    host: str = "0.0.0.0",
    port: int = 8080,
    actor_config: Optional[Dict[str, Any]] = None,
    max_body_bytes: int = MAX_BODY_BYTES,
    charger: Optional[ApifyPpeCharger] = None,
    fetcher: Optional[Callable[..., Dict[str, Any]]] = None,
    allowed_origins: Optional[Iterable[str]] = None,
    max_sessions: int = DEFAULT_MAX_SESSIONS,
    session_ttl_seconds: float = DEFAULT_SESSION_TTL_SECONDS,
    max_charge_events: int = DEFAULT_MAX_CHARGE_EVENTS,
    max_charged_keys: int = DEFAULT_MAX_CHARGED_KEYS,
) -> KaynakliRaporMcpHttpServer:
    return KaynakliRaporMcpHttpServer(
        (host, port),
        actor_config=actor_config,
        max_body_bytes=max_body_bytes,
        charger=charger,
        fetcher=fetcher,
        allowed_origins=allowed_origins,
        max_sessions=max_sessions,
        session_ttl_seconds=session_ttl_seconds,
        max_charge_events=max_charge_events,
        max_charged_keys=max_charged_keys,
    )


def main() -> None:
    host = os.environ.get("APIFY_CONTAINER_HOST", "0.0.0.0")
    port = int(os.environ.get("APIFY_CONTAINER_PORT", "8080"))
    server = create_server(host=host, port=port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

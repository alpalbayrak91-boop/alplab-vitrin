"""Kaynakli Rapor MCP - SSRF-Safe Live URL Evidence Fetcher & HTML/JSON-to-Text Extractor.

Standard library only. Zero ASCII-36 characters.
Enforces:
  1. Strict http/https scheme allowlist (blocks file, ftp, gopher, data, etc.).
  2. Post-DNS IPv4/IPv6 validation blocking loopback, private, link-local,
     multicast, reserved, unspecified, and cloud metadata addresses
     (169.254.169.254, fd00::/8, ::1, 127.0.0.0/8, 10.0.0.0/8,
     172.16.0.0/12, 192.168.0.0/16, 0.0.0.0/8, plus IPv4-mapped IPv6,
     6to4 2002::/16, and Teredo 2001:0000::/32 embedded IPv4 addresses).
  3. IP-pinned HTTP/HTTPS connections to prevent DNS rebinding TOCTOU,
     with RFC 9110 Section 7.2 bracketed IPv6 Host headers.
  4. Max 3 redirects (re-validating scheme, DNS, and IP at every hop),
     max 512 KiB response body, and cumulative redirect-chain deadline
     bounded by timeout_seconds (max 8.0s).
  5. HTMLParser-based script/style stripping, application/json API title
     extraction (Zenodo, Crossref, GitHub, OpenAlex), canonical
     snapshot_sha256 digest, and verify_report_claims compatibility.
"""

from __future__ import annotations

import hashlib
from html.parser import HTMLParser
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union
import urllib.parse

try:
    from is_sevkiyat_06_kaynakli_rapor_mcp.kaynakli_rapor_mcp_verifier import (
        SourceDocument,
    )
except ImportError:
    from kaynakli_rapor_mcp_verifier import SourceDocument

ALLOWED_SCHEMES = frozenset({"http", "https"})
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
MAX_REDIRECTS: int = 3
MAX_BODY_BYTES: int = 512 * 1024  # 512 KiB (524,288 bytes)
DEFAULT_TIMEOUT_SECONDS: float = 8.0
MAX_TIMEOUT_SECONDS: float = 8.0
READ_CHUNK_BYTES: int = 16 * 1024
DEFAULT_USER_AGENT: str = "KaynakliRaporMCP-SafeFetcher/4.3 (+https://github.com/alpalbayrak91-boop)"

_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)

_BLOCKED_NETWORKS: Tuple[Union[ipaddress.IPv4Network, ipaddress.IPv6Network], ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fd00::/8"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)

_CHARSET_RE = re.compile(r"charset\s*=\s*['\"]?([A-Za-z0-9._-]+)['\"]?", re.IGNORECASE)


class SafeFetchError(Exception):
    """Base error for SSRF-safe URL fetching."""


class InvalidUrlError(SafeFetchError):
    """Raised when a URL fails syntax, scheme, or host validation."""


class SsrfBlockedError(SafeFetchError):
    """Raised when a hostname or resolved IP address is blocked by SSRF policy."""


class TooManyRedirectsError(SafeFetchError):
    """Raised when HTTP redirect hops exceed max_redirects."""


class ResponseTooLargeError(SafeFetchError):
    """Raised when response body exceeds max_body_bytes."""


class FetchTimeoutError(SafeFetchError):
    """Raised when a network request exceeds timeout_seconds."""


ResolverFunc = Callable[[str, int], Sequence[str]]
TransportFunc = Callable[
    [str, str, str, int, str, float, Dict[str, str]],
    Tuple[int, Dict[str, str], bytes],
]


def is_ip_blocked(ip_str: str) -> Tuple[bool, str]:
    """Return (blocked, reason) for an IPv4 or IPv6 address string."""
    cleaned = ip_str.strip()
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return True, f"unparseable IP address: {ip_str}"

    candidates: List[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]] = [ip_obj]
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            candidates.append(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None:
            candidates.append(ip_obj.sixtofour)
        if ip_obj.teredo is not None:
            candidates.extend(ip_obj.teredo)

    for cand in candidates:
        if cand.is_loopback:
            return True, f"loopback address blocked: {cand}"
        if cand.is_private:
            return True, f"private address blocked: {cand}"
        if cand.is_link_local:
            return True, f"link-local/metadata address blocked: {cand}"
        if cand.is_multicast:
            return True, f"multicast address blocked: {cand}"
        if cand.is_reserved:
            return True, f"reserved address blocked: {cand}"
        if cand.is_unspecified:
            return True, f"unspecified address blocked: {cand}"
        if not cand.is_global:
            return True, f"non-global address blocked: {cand}"
        for net in _BLOCKED_NETWORKS:
            if cand.version == net.version and cand in net:
                return True, f"address {cand} in blocked range {net}"

    return False, "allowed"


def validate_url_syntax(url: str) -> Tuple[str, str, int, str]:
    """Validate URL scheme, host, port, and return (scheme, host, port, request_target)."""
    if not isinstance(url, str) or not url.strip():
        raise InvalidUrlError("URL must be a non-empty string")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise InvalidUrlError("URL contains forbidden control characters")

    parsed = urllib.parse.urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise InvalidUrlError(f"Unsupported URL scheme: {scheme or '<empty>'}")
    if parsed.username is not None or parsed.password is not None:
        raise InvalidUrlError("Embedded URL credentials are not allowed")

    host = parsed.hostname
    if not host:
        raise InvalidUrlError("URL is missing a hostname")
    host_norm = host.strip().lower().rstrip(".")
    if not host_norm:
        raise InvalidUrlError("URL hostname is empty")
    if host_norm in _BLOCKED_HOSTNAMES or host_norm.endswith(".localhost") or host_norm.endswith(".internal"):
        raise SsrfBlockedError(f"Blocked internal or metadata hostname: {host_norm}")

    try:
        port = parsed.port
    except ValueError as exc:
        raise InvalidUrlError(f"Invalid URL port: {exc}") from exc
    if port is None:
        port = 443 if scheme == "https" else 80
    if port < 1 or port > 65535:
        raise InvalidUrlError(f"Port out of range: {port}")

    path = parsed.path or "/"
    request_target = f"{path}?{parsed.query}" if parsed.query else path
    return scheme, host_norm, port, request_target


def default_dns_resolver(hostname: str, port: int) -> List[str]:
    """Resolve hostname to a deduplicated list of IPv4/IPv6 address strings."""
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SafeFetchError(f"DNS resolution failed for {hostname}: {exc}") from exc
    ips: List[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr:
            ip_str = str(sockaddr[0])
            if ip_str not in ips:
                ips.append(ip_str)
    return ips


def resolve_and_validate_ips(
    hostname: str,
    port: int,
    resolver: Optional[ResolverFunc] = None,
) -> List[str]:
    """Resolve hostname and ensure every returned IP passes SSRF checks."""
    try:
        direct_ip = ipaddress.ip_address(hostname.split("%", 1)[0])
        blocked, reason = is_ip_blocked(str(direct_ip))
        if blocked:
            raise SsrfBlockedError(reason)
        return [str(direct_ip)]
    except ValueError:
        pass

    resolve_fn = resolver if resolver is not None else default_dns_resolver
    resolved_ips = list(resolve_fn(hostname, port))
    if not resolved_ips:
        raise SafeFetchError(f"No IP addresses resolved for {hostname}")

    validated: List[str] = []
    for ip_str in resolved_ips:
        blocked, reason = is_ip_blocked(ip_str)
        if blocked:
            raise SsrfBlockedError(f"DNS for {hostname} resolved to blocked IP ({reason})")
        validated.append(ip_str)
    return validated


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection pinned to a pre-validated IP address."""

    def __init__(
        self,
        host: str,
        port: int,
        *,  # keyword-only
        resolved_ip: str,
        timeout: float,
    ) -> None:
        super().__init__(host=host, port=port, timeout=timeout)
        self._resolved_ip = resolved_ip

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._resolved_ip, self.port),
            self.timeout,
            self.source_address,
        )
        if self._tunnel_host:
            self._tunnel()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to a pre-validated IP with SNI/cert verification on host."""

    def __init__(
        self,
        host: str,
        port: int,
        *,  # keyword-only
        resolved_ip: str,
        timeout: float,
        context: Optional[ssl.SSLContext] = None,
    ) -> None:
        ssl_ctx = context if context is not None else ssl.create_default_context()
        super().__init__(host=host, port=port, timeout=timeout, context=ssl_ctx)
        self._resolved_ip = resolved_ip

    def connect(self) -> None:
        raw_sock = socket.create_connection(
            (self._resolved_ip, self.port),
            self.timeout,
            self.source_address,
        )
        if self._tunnel_host:
            self.sock = raw_sock
            self._tunnel()
            server_hostname = self._tunnel_host
        else:
            server_hostname = self.host
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=server_hostname)


def _read_bounded_body(
    response: http.client.HTTPResponse,
    max_body_bytes: int,
) -> bytes:
    content_length_hdr = response.getheader("Content-Length")
    if content_length_hdr is not None:
        try:
            declared_len = int(content_length_hdr.strip())
        except ValueError:
            declared_len = -1
        if declared_len > max_body_bytes:
            raise ResponseTooLargeError(
                f"Declared Content-Length {declared_len} exceeds limit of {max_body_bytes} bytes"
            )

    chunks: List[bytes] = []
    total = 0
    while True:
        chunk = response.read(READ_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > max_body_bytes:
            raise ResponseTooLargeError(
                f"Response body exceeded limit of {max_body_bytes} bytes"
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _default_pinned_transport(
    scheme: str,
    host: str,
    resolved_ip: str,
    port: int,
    request_target: str,
    timeout_seconds: float,
    headers: Dict[str, str],
    max_body_bytes: int = MAX_BODY_BYTES,
) -> Tuple[int, Dict[str, str], bytes]:
    conn: http.client.HTTPConnection
    if scheme == "https":
        conn = _PinnedHTTPSConnection(
            host,
            port,
            resolved_ip=resolved_ip,
            timeout=timeout_seconds,
        )
    else:
        conn = _PinnedHTTPConnection(
            host,
            port,
            resolved_ip=resolved_ip,
            timeout=timeout_seconds,
        )
    try:
        conn.request("GET", request_target, headers=headers)
        resp = conn.getresponse()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        status_code = int(resp.status)
        if status_code in REDIRECT_STATUS_CODES:
            body = b""
        else:
            body = _read_bounded_body(resp, max_body_bytes=max_body_bytes)
        return status_code, resp_headers, body
    except (socket.timeout, TimeoutError) as exc:
        raise FetchTimeoutError(f"Request to {host} timed out after {timeout_seconds}s") from exc
    except SafeFetchError:
        raise
    except (http.client.HTTPException, ssl.SSLError, OSError) as exc:
        raise SafeFetchError(f"Network error fetching {host}: {exc}") from exc
    finally:
        conn.close()


class _SafeTextHTMLParser(HTMLParser):
    """Pure-stdlib HTMLParser that strips script/style and extracts title and plain text."""

    _SKIP_TAGS = frozenset({"script", "style", "noscript", "template", "svg"})
    _BLOCK_TAGS = frozenset(
        {
            "address",
            "article",
            "aside",
            "blockquote",
            "br",
            "dd",
            "div",
            "dl",
            "dt",
            "figcaption",
            "figure",
            "footer",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "header",
            "hr",
            "li",
            "main",
            "nav",
            "ol",
            "p",
            "pre",
            "section",
            "table",
            "td",
            "th",
            "tr",
            "ul",
        }
    )

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth: int = 0
        self._in_title: bool = False
        self._title_parts: List[str] = []
        self._text_parts: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS:
            self._skip_depth += 1
            return
        if t == "title" and self._skip_depth == 0:
            self._in_title = True
            return
        if self._skip_depth == 0 and t in self._BLOCK_TAGS:
            self._text_parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if t == "title":
            self._in_title = False
            return
        if self._skip_depth == 0 and t in self._BLOCK_TAGS:
            self._text_parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_title:
            self._title_parts.append(data)
        else:
            self._text_parts.append(data)

    @property
    def title(self) -> str:
        raw = "".join(self._title_parts)
        return re.sub(r"\s+", " ", raw).strip()

    @property
    def content(self) -> str:
        return normalize_plain_text("".join(self._text_parts))


def normalize_plain_text(text: str) -> str:
    """Normalize line breaks and horizontal whitespace deterministically."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [re.sub(r"[ \t\f\v]+", " ", ln).strip() for ln in normalized.splitlines()]
    cleaned_lines = [ln for ln in lines if ln]
    return "\n".join(cleaned_lines)


def html_to_text(html_str: str) -> Tuple[str, str]:
    """Strip script/style tags from HTML and return (title, plain_text)."""
    parser = _SafeTextHTMLParser()
    parser.feed(html_str)
    parser.close()
    return parser.title, parser.content


def _extract_json_title(obj: Any) -> str:
    if not isinstance(obj, dict):
        return ""
    candidates: List[Any] = [
        obj.get("title"),
        obj.get("full_name"),
        obj.get("name"),
    ]
    meta = obj.get("metadata")
    if isinstance(meta, dict):
        candidates.append(meta.get("title"))
    msg = obj.get("message")
    if isinstance(msg, dict):
        candidates.append(msg.get("title"))
    for cand in candidates:
        if isinstance(cand, str) and cand.strip():
            return re.sub(r"\s+", " ", cand).strip()
        if isinstance(cand, list) and cand and isinstance(cand[0], str) and cand[0].strip():
            return re.sub(r"\s+", " ", cand[0]).strip()
    return ""


def json_to_title_and_text(json_str: str) -> Tuple[str, str]:
    """Extract a structured API title from JSON while preserving normalized text."""
    normalized = normalize_plain_text(json_str)
    try:
        parsed = json.loads(json_str)
    except (json.JSONDecodeError, ValueError, TypeError):
        return "", normalized
    return _extract_json_title(parsed), normalized


def _decode_body(raw_bytes: bytes, content_type: str) -> str:
    charset = "utf-8"
    m = _CHARSET_RE.search(content_type or "")
    if m:
        charset = m.group(1).strip()
    try:
        return raw_bytes.decode(charset, errors="replace")
    except LookupError:
        return raw_bytes.decode("utf-8", errors="replace")


def compute_snapshot_sha256(
    *,  # keyword-only
    url: str,
    title: str,
    content: str,
    status_code: int,
) -> str:
    """Compute deterministic canonical SHA-256 hex digest of the fetched snapshot."""
    payload = {
        "url": url,
        "title": title,
        "content": content,
        "status_code": int(status_code),
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def fetch_safe_url(
    url: str,
    *,  # keyword-only
    max_redirects: int = MAX_REDIRECTS,
    max_body_bytes: int = MAX_BODY_BYTES,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    user_agent: str = DEFAULT_USER_AGENT,
    resolver: Optional[ResolverFunc] = None,
    transport: Optional[TransportFunc] = None,
) -> Dict[str, Any]:
    """Fetch a URL safely with SSRF protection and return a verifier-compatible dict.

    Returns:
        {
            "url": str,
            "title": str,
            "content": str,
            "snapshot_sha256": str,
            "status_code": int,
        }
    """
    if not isinstance(max_redirects, int) or isinstance(max_redirects, bool) or max_redirects < 0 or max_redirects > MAX_REDIRECTS:
        raise ValueError(f"max_redirects must be an integer between 0 and {MAX_REDIRECTS}")
    if not isinstance(max_body_bytes, int) or isinstance(max_body_bytes, bool) or max_body_bytes <= 0 or max_body_bytes > MAX_BODY_BYTES:
        raise ValueError(f"max_body_bytes must be an integer between 1 and {MAX_BODY_BYTES}")
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0 or timeout_seconds > MAX_TIMEOUT_SECONDS:
        raise ValueError(f"timeout_seconds must be in (0, {MAX_TIMEOUT_SECONDS}]")

    current_url = url.strip() if isinstance(url, str) else ""
    redirects_followed = 0
    deadline = time.monotonic() + float(timeout_seconds)

    while True:
        remaining_timeout = deadline - time.monotonic()
        if remaining_timeout <= 0.0:
            raise FetchTimeoutError(
                f"Cumulative redirect timeout exceeded {timeout_seconds}s"
            )
        scheme, host, port, request_target = validate_url_syntax(current_url)
        validated_ips = resolve_and_validate_ips(host, port, resolver=resolver)
        pinned_ip = validated_ips[0]

        default_port = 443 if scheme == "https" else 80
        host_for_hdr = f"[{host}]" if ":" in host and not host.startswith("[") else host
        host_header = host_for_hdr if port == default_port else f"{host_for_hdr}:{port}"
        req_headers = {
            "Host": host_header,
            "User-Agent": user_agent,
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,text/plain;q=0.9,*/*;q=0.1",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }

        if transport is not None:
            status_code, raw_headers, body = transport(
                scheme,
                host,
                pinned_ip,
                port,
                request_target,
                remaining_timeout,
                req_headers,
            )
            resp_headers = {str(k).lower(): str(v) for k, v in raw_headers.items()}
            if len(body) > max_body_bytes:
                raise ResponseTooLargeError(
                    f"Response body size {len(body)} exceeds limit of {max_body_bytes} bytes"
                )
        else:
            status_code, resp_headers, body = _default_pinned_transport(
                scheme,
                host,
                pinned_ip,
                port,
                request_target,
                remaining_timeout,
                req_headers,
                max_body_bytes=max_body_bytes,
            )

        if status_code in REDIRECT_STATUS_CODES:
            location = resp_headers.get("location", "").strip()
            if not location:
                raise SafeFetchError(f"Redirect status {status_code} missing Location header")
            if redirects_followed >= max_redirects:
                raise TooManyRedirectsError(
                    f"Exceeded maximum redirect limit of {max_redirects}"
                )
            current_url = urllib.parse.urljoin(current_url, location)
            redirects_followed += 1
            continue

        content_type = resp_headers.get("content-type", "")
        decoded = _decode_body(body, content_type)
        ct_lower = content_type.lower()
        is_html = "html" in ct_lower or (not ct_lower and "<html" in decoded[:512].lower())
        is_json = "json" in ct_lower
        if is_html:
            title, content = html_to_text(decoded)
        elif is_json:
            title, content = json_to_title_and_text(decoded)
        else:
            title = ""
            content = normalize_plain_text(decoded)

        snapshot_sha256 = compute_snapshot_sha256(
            url=current_url,
            title=title,
            content=content,
            status_code=status_code,
        )
        return {
            "url": current_url,
            "title": title,
            "content": content,
            "snapshot_sha256": snapshot_sha256,
            "status_code": int(status_code),
        }


def to_source_document(snapshot: Dict[str, Any]) -> SourceDocument:
    """Convert a fetch_safe_url result dict into a SourceDocument for verify_report_claims."""
    return SourceDocument(
        url=str(snapshot["url"]),
        title=str(snapshot.get("title", "")),
        content=str(snapshot.get("content", "")),
    )

# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Hybrid Tiered HTTP Fetcher (Python 3.14+):
- Tier 1 (fast): httpx[http2] AsyncClient per-event-loop untuk kecepatan tinggi & HTTP/2 multiplexing.
- Tier 2 (stealth): curl_cffi>=0.10 AsyncSession (TLS/JA3/JA4 impersonation) untuk menembus WAF/Cloudflare.
- Auto-eskalasi otomatis dari httpx -> curl_cffi saat terkena status blokir atau error TLS/socket.
- SSRF guard per-hop, DNS pinning (CURLOPT_RESOLVE & sni_hostname), partial-stream recovery, & circuit breaker.
"""

from __future__ import annotations

import asyncio
import importlib.util
import ipaddress
import socket
import threading
import time
import urllib.parse
import weakref
from collections import OrderedDict
from collections.abc import Mapping

import curl_cffi.requests as _curl_requests
import httpx
from curl_cffi import CurlError, CurlOpt
from curl_cffi.requests import AsyncSession

from ..config_loader import WhaleScopeConfig
from ..core.models import Deadline, FetchResponse
from ..text_utils import normalize_url
from .preflight import is_private_or_reserved_ip
from .ua_manager import UAManager, UAProfile

_HAS_H2: bool = importlib.util.find_spec("h2") is not None


def _discover_curl_exceptions() -> tuple[type[Exception], ...]:
    """Kumpulkan CurlError dan seluruh subclass Exception di curl_cffi.requests lintas versi."""
    found: list[type[Exception]] = [CurlError]
    modules = [_curl_requests]
    for attr in ("exceptions", "errors"):
        sub = getattr(_curl_requests, attr, None)
        if sub is not None:
            modules.append(sub)
    for mod in modules:
        for obj in vars(mod).values():
            if (
                isinstance(obj, type)
                and issubclass(obj, Exception)
                and obj not in found
            ):
                found.append(obj)
    return tuple(found)


_CURL_EXC: tuple[type[Exception], ...] = _discover_curl_exceptions()

_CURLE_COULDNT_RESOLVE_HOST = 6
_CURLE_COULDNT_CONNECT = 7
_CURLE_OPERATION_TIMEDOUT = 28
_CURLE_SSL_CONNECT_ERROR = 35
_CURLE_TOO_MANY_REDIRECTS = 47
_CURLE_PEER_FAILED_VERIFICATION = 51

_NON_SSL_CURLE = frozenset(
    {
        _CURLE_COULDNT_RESOLVE_HOST,
        _CURLE_COULDNT_CONNECT,
        _CURLE_OPERATION_TIMEDOUT,
        _CURLE_TOO_MANY_REDIRECTS,
    }
)

_BINARY_MIME_PREFIXES = ("image/", "video/", "audio/", "font/")
_BINARY_MIME_EXACT = frozenset(
    {
        "application/pdf",
        "application/zip",
        "application/gzip",
        "application/x-gzip",
        "application/x-rar-compressed",
        "application/vnd.android.package-archive",
    }
)
_BINARY_MAGIC_BYTES = (
    b"\x89PNG",
    b"%PDF",
    b"PK\x03\x04",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"\x1f\x8b",
    b"Rar!",
    b"\x00\x00\x01\x00",
)


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _fmt_ip_for_resolve(ip: str) -> str:
    return f"[{ip}]" if ":" in ip else ip


def _extract_charset(ct_raw: str) -> str:
    for part in ct_raw.split(";")[1:]:
        k, sep, v = part.partition("=")
        if sep and k.strip().lower() == "charset":
            val = v.strip().strip("\"'").strip()
            if val:
                return val
    return "utf-8"


def _is_ssl_error(exc: BaseException) -> bool:
    code = getattr(exc, "code", None)
    if code in _NON_SSL_CURLE:
        return False
    if code in (_CURLE_SSL_CONNECT_ERROR, _CURLE_PEER_FAILED_VERIFICATION):
        return True
    msg = str(exc).lower()
    return any(tok in msg for tok in ("ssl", "tls", "certificate", "handshake"))


def _build_pinned_httpx_target(
    parsed: urllib.parse.ParseResult,
    host: str,
    port: int,
    pinned_ip: str,
    headers: Mapping[str, str],
) -> tuple[str, dict[str, str], dict[str, str]]:
    """Bangun URL berbasis IP tervalidasi + header Host + SNI hostname untuk httpx."""
    ip_host = _fmt_ip_for_resolve(pinned_ip)
    default_port = 443 if parsed.scheme == "https" else 80
    netloc = f"{ip_host}:{port}" if port != default_port else ip_host
    pinned_url = urllib.parse.urlunparse(
        (parsed.scheme, netloc, parsed.path or "/", parsed.params, parsed.query, "")
    )
    req_headers: dict[str, str] = {
        "Host": f"{host}:{port}" if port != default_port else host
    }
    req_headers.update(headers)
    extensions = {"sni_hostname": host} if parsed.scheme == "https" else {}
    return pinned_url, req_headers, extensions


class _DnsCache:
    """LRU + TTL cache DNS bersama untuk validasi SSRF dan IP pinning (cegah TOCTOU)."""

    def __init__(self, max_size: int = 2000, ttl: float = 60.0) -> None:
        self._max = max(64, max_size)
        self._ttl = max(1.0, ttl)
        self._lock = threading.Lock()
        self._data: OrderedDict[str, tuple[float, list[str]]] = OrderedDict()

    def resolve(self, host: str) -> list[str]:
        now = time.monotonic()
        with self._lock:
            entry = self._data.get(host)
            if entry and (now - entry[0]) < self._ttl:
                self._data.move_to_end(host)
                return entry[1]

        ips: list[str] = []
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
            for info in infos[:8]:
                addr = info[4][0]
                if addr not in ips:
                    ips.append(addr)
        except OSError:
            ips = []

        ips.sort(key=lambda x: ":" in x)

        with self._lock:
            self._data[host] = (now, ips)
            self._data.move_to_end(host)
            while len(self._data) > self._max:
                self._data.popitem(last=False)
        return ips


class HybridFetcher:
    """Klien HTTP hybrid (httpx[http2] + curl_cffi>=0.10) dengan SSRF guard & auto-eskalasi."""

    def __init__(
        self,
        cfg: WhaleScopeConfig,
        ua_manager: UAManager | None = None,
        *,
        dry: bool = False,
    ) -> None:
        self.cfg = cfg
        self.ua = ua_manager or UAManager(cfg)
        self.dry = dry

        self._lock = threading.Lock()
        self._dns = _DnsCache(
            max_size=int(cfg.ssrf.get("dns_cache_max", 2000)),
            ttl=float(cfg.ssrf.get("dns_cache_ttl_sec", 60.0)),
        )
        self._host_fails: dict[str, int] = {}
        self._tripped: set[str] = set()

        self._async_clients: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop, httpx.AsyncClient
        ] = weakref.WeakKeyDictionary()
        self._insecure_clients: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop, httpx.AsyncClient
        ] = weakref.WeakKeyDictionary()
        self._global_sems: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop, asyncio.Semaphore
        ] = weakref.WeakKeyDictionary()
        self._host_sems: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop, dict[str, asyncio.Semaphore]
        ] = weakref.WeakKeyDictionary()

        self.escalate_statuses: set[int] = {
            int(s)
            for s in (cfg.http.get("escalate_statuses") or [401, 403, 406, 429, 451, 503])
        }
        self.stats: dict[str, int] = {
            "ssrf_blocked": 0,
            "tls_fallback": 0,
            "size_guard": 0,
            "content_skip": 0,
            "timeout_empty": 0,
            "partial_recovered": 0,
            "httpx_ok": 0,
            "curl_escalated": 0,
        }

    def is_tripped(self, host: str) -> bool:
        with self._lock:
            return host.lower() in self._tripped

    def _record_host(self, host: str, ok: bool) -> None:
        h = host.lower()
        trip_after = int(
            self.cfg.breaker.get(
                "trip_after_n_err", self.cfg.http.get("disable_after_n_err", 3)
            )
        )
        reset_thresh = int(self.cfg.breaker.get("reset_threshold", 500))
        with self._lock:
            if ok:
                self._host_fails[h] = 0
                return
            self._host_fails[h] = self._host_fails.get(h, 0) + 1
            if self._host_fails[h] >= trip_after:
                self._tripped.add(h)
            if len(self._tripped) > reset_thresh:
                self._tripped.clear()
            if len(self._host_fails) > reset_thresh:
                self._host_fails = {k: v for k, v in self._host_fails.items() if v > 0}

    def _bump(self, key: str, n: int = 1) -> None:
        with self._lock:
            self.stats[key] = self.stats.get(key, 0) + n

    def _get_loop_semaphores(self, host: str) -> tuple[asyncio.Semaphore, asyncio.Semaphore]:
        loop = asyncio.get_running_loop()
        g_limit = max(1, int(self.cfg.http.get("async_concurrency", 24)))
        h_limit = max(1, int(self.cfg.http.get("per_host_concurrency", 2)))
        with self._lock:
            g_sem = self._global_sems.get(loop)
            if g_sem is None:
                g_sem = asyncio.Semaphore(g_limit)
                self._global_sems[loop] = g_sem

            h_map = self._host_sems.get(loop)
            if h_map is None:
                h_map = {}
                self._host_sems[loop] = h_map
            h_sem = h_map.get(host)
            if h_sem is None:
                h_sem = asyncio.Semaphore(h_limit)
                h_map[host] = h_sem
        return g_sem, h_sem

    def _get_httpx_client(self, *, verify_ssl: bool = True) -> httpx.AsyncClient:
        loop = asyncio.get_running_loop()
        store = self._async_clients if verify_ssl else self._insecure_clients
        with self._lock:
            client = store.get(loop)
            if client is None or client.is_closed:
                client = httpx.AsyncClient(
                    http2=_HAS_H2,
                    verify=verify_ssl,
                    follow_redirects=False,
                    trust_env=False,
                    limits=httpx.Limits(
                        max_connections=max(
                            32, int(self.cfg.http.get("async_concurrency", 24)) * 3
                        ),
                        max_keepalive_connections=32,
                        keepalive_expiry=20.0,
                    ),
                )
                store[loop] = client
            return client

    async def aclose(self) -> None:
        """Tutup seluruh pool httpx.AsyncClient yang masih aktif."""
        with self._lock:
            clients = list(self._async_clients.values()) + list(
                self._insecure_clients.values()
            )
            self._async_clients.clear()
            self._insecure_clients.clear()
        for client in clients:
            if not client.is_closed:
                try:
                    await client.aclose()
                except Exception:
                    pass

    def validate_and_resolve(
        self, raw_url: str
    ) -> tuple[FetchResponse | None, urllib.parse.ParseResult | None, str, int, list[str]]:
        """Validasi skema URL, resolusi DNS, IP sinkhole, serta proteksi SSRF."""
        safe_url = normalize_url(raw_url)
        try:
            parsed = urllib.parse.urlparse(safe_url)
        except ValueError:
            return FetchResponse(False, "ssrf", 0, raw_url, ""), None, "", 0, []

        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            self._bump("ssrf_blocked")
            return FetchResponse(False, "ssrf", 0, safe_url, ""), None, "", 0, []

        host = parsed.hostname.rstrip(".").lower()
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        if self.is_tripped(host):
            return (
                FetchResponse(False, "skipped", 0, safe_url, ""),
                None,
                host,
                port,
                [],
            )

        block_private = bool(self.cfg.ssrf.get("block_private_ips", True))
        if _is_ip_literal(host):
            if block_private and is_private_or_reserved_ip(host):
                self._bump("ssrf_blocked")
                return (
                    FetchResponse(False, "ssrf", 0, safe_url, ""),
                    None,
                    host,
                    port,
                    [],
                )
            return None, parsed, host, port, [host]

        ips = self._dns.resolve(host)
        if not ips:
            self._record_host(host, False)
            return FetchResponse(False, "gone", 0, safe_url, ""), None, host, port, []

        if {ip.lower() for ip in ips} & self.cfg.sinkhole_ips:
            return FetchResponse(False, "gone", 0, safe_url, ""), None, host, port, ips

        if block_private and any(is_private_or_reserved_ip(ip) for ip in ips):
            self._bump("ssrf_blocked")
            return FetchResponse(False, "ssrf", 0, safe_url, ""), None, host, port, ips

        return None, parsed, host, port, ips

    def _check_headers_guard(
        self,
        status_code: int,
        url: str,
        headers: dict[str, str],
        max_bytes: int,
        *,
        engine: str,
        ua_profile: str,
    ) -> FetchResponse | None:
        ct_raw = headers.get("content-type", "")
        content_encoding = headers.get("content-encoding", "")
        content_length = headers.get("content-length", "")

        if not content_encoding and content_length:
            try:
                cl = int(content_length)
            except (ValueError, TypeError):
                cl = 0
            if cl > max_bytes * 15:
                self._bump("size_guard")
                return FetchResponse(
                    False,
                    "skipped",
                    status_code,
                    url,
                    "",
                    headers=headers,
                    engine=engine,
                    ua_profile=ua_profile,
                )

        ct = ct_raw.lower().split(";", 1)[0].strip()
        if ct and (
            any(ct.startswith(p) for p in _BINARY_MIME_PREFIXES)
            or ct in _BINARY_MIME_EXACT
        ):
            self._bump("content_skip")
            return FetchResponse(
                False,
                "skipped",
                status_code,
                url,
                "",
                headers=headers,
                engine=engine,
                ua_profile=ua_profile,
            )
        return None

    @staticmethod
    def _parse_retry_after(headers: dict[str, str]) -> float:
        raw_ra = headers.get("retry-after", "")
        if not raw_ra:
            return 0.0
        try:
            return min(max(0.0, float(raw_ra)), 30.0)
        except ValueError:
            return 0.0

    def _classify_status(self, status: int) -> str:
        if 200 <= status < 400:
            return "ok"
        if status in (404, 410):
            return "gone"
        if status in self.escalate_statuses or status in (401, 403, 429, 451):
            return "blocked"
        if status >= 500 or status in (408, 425):
            return "transient"
        return "blocked"

    async def _read_stream_chunks(
        self,
        chunk_iter,
        ct: str,
        max_bytes: int,
        deadline: Deadline,
        stream_exc_types: tuple[type[Exception], ...],
    ) -> tuple[list[bytes], bool, bool, bool]:
        """Baca stream HTTP bertahap hingga max_bytes dan selamatkan partial body jika koneksi diputus."""
        chunks: list[bytes] = []
        total = 0
        binary_sniff = False
        timed_out_empty = False
        partial_saved = False

        try:
            async for chunk in chunk_iter:
                if not chunk:
                    continue
                if deadline.expired(0.05):
                    if total == 0:
                        timed_out_empty = True
                    break
                if ct in ("", "application/octet-stream") and total == 0:
                    head = chunk[:512]
                    if b"\x00" in head or any(
                        head.startswith(m) for m in _BINARY_MAGIC_BYTES
                    ):
                        binary_sniff = True
                        break
                allowed = max_bytes - total
                if allowed <= 0:
                    break
                piece = chunk[:allowed]
                chunks.append(piece)
                total += len(piece)
                if total >= max_bytes:
                    break
        except stream_exc_types:
            if total > 0:
                partial_saved = True
                self._bump("partial_recovered")
            else:
                timed_out_empty = True

        return chunks, binary_sniff, timed_out_empty, partial_saved

    def _assemble_response(
        self,
        *,
        status: int,
        url: str,
        headers: dict[str, str],
        chunks: list[bytes],
        binary_sniff: bool,
        timed_out_empty: bool,
        engine: str,
        ua_profile: str,
        allow_error_body: bool,
    ) -> FetchResponse:
        if binary_sniff:
            self._bump("content_skip")
            return FetchResponse(
                False,
                "skipped",
                status,
                url,
                "",
                headers=headers,
                engine=engine,
                ua_profile=ua_profile,
            )

        kind = self._classify_status(status)
        if timed_out_empty and kind == "ok" and not (300 <= status < 400):
            self._bump("timeout_empty")
            return FetchResponse(
                False,
                "transient",
                status,
                url,
                "",
                headers=headers,
                engine=engine,
                ua_profile=ua_profile,
            )

        raw = b"".join(chunks)
        charset = _extract_charset(headers.get("content-type", ""))
        try:
            text = raw.decode(charset, errors="ignore")
        except LookupError:
            text = raw.decode("utf-8", errors="ignore")

        is_ok = kind == "ok" or (allow_error_body and bool(text.strip()))
        return FetchResponse(
            ok=is_ok,
            kind=kind,
            status=status,
            url=url,
            text=text,
            headers=headers,
            engine=engine,
            ua_profile=ua_profile,
            retry_after=self._parse_retry_after(headers),
        )

    async def _fetch_httpx_once(
        self,
        url: str,
        parsed: urllib.parse.ParseResult,
        host: str,
        port: int,
        ips: list[str],
        *,
        timeout: float,
        max_bytes: int,
        deadline: Deadline,
        headers: dict[str, str],
        ua_profile: str,
        verify_ssl: bool,
        allow_error_body: bool,
        record_breaker: bool,
    ) -> FetchResponse:
        client = self._get_httpx_client(verify_ssl=verify_ssl)
        rem = max(0.5, min(timeout, deadline.left()))
        connect_t = min(5.0, rem)
        pinned_url, req_headers, ext = _build_pinned_httpx_target(
            parsed, host, port, ips[0], headers
        )

        try:
            async with client.stream(
                "GET",
                pinned_url,
                headers=req_headers,
                extensions=ext,
                timeout=httpx.Timeout(rem, connect=connect_t),
            ) as resp:
                status = resp.status_code
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}

                if 300 <= status < 400:
                    if record_breaker:
                        self._record_host(host, True)
                    return FetchResponse(
                        ok=True,
                        kind="ok",
                        status=status,
                        url=url,
                        text="",
                        headers=resp_headers,
                        engine="httpx",
                        ua_profile=ua_profile,
                    )

                guard = self._check_headers_guard(
                    status,
                    url,
                    resp_headers,
                    max_bytes,
                    engine="httpx",
                    ua_profile=ua_profile,
                )
                if guard is not None:
                    return guard

                ct = resp_headers.get("content-type", "").lower().split(";", 1)[0].strip()
                chunks, binary_sniff, timed_out_empty, _ = await self._read_stream_chunks(
                    resp.aiter_bytes(32768),
                    ct,
                    max_bytes,
                    deadline,
                    (httpx.ReadError, httpx.RemoteProtocolError, httpx.StreamError),
                )
                out = self._assemble_response(
                    status=status,
                    url=url,
                    headers=resp_headers,
                    chunks=chunks,
                    binary_sniff=binary_sniff,
                    timed_out_empty=timed_out_empty,
                    engine="httpx",
                    ua_profile=ua_profile,
                    allow_error_body=allow_error_body,
                )
                if out.ok:
                    self._bump("httpx_ok")
                    if record_breaker:
                        self._record_host(host, True)
                elif record_breaker and out.kind != "gone":
                    self._record_host(host, False)
                return out
        except httpx.TimeoutException:
            if record_breaker:
                self._record_host(host, False)
            return FetchResponse(
                False, "transient", 0, url, "", engine="httpx", ua_profile=ua_profile
            )
        except httpx.HTTPError:
            if record_breaker:
                self._record_host(host, False)
            return FetchResponse(
                False, "transient", 0, url, "", engine="httpx", ua_profile=ua_profile
            )

    async def _fetch_curl_once(
        self,
        url: str,
        host: str,
        port: int,
        ips: list[str],
        *,
        timeout: float,
        max_bytes: int,
        deadline: Deadline,
        headers: dict[str, str],
        profile: UAProfile,
        verify_ssl: bool,
        allow_error_body: bool,
        record_breaker: bool,
    ) -> FetchResponse:
        rem = max(0.5, min(timeout, deadline.left()))
        connect_t = min(5.0, rem)

        if _is_ip_literal(host):
            resolve_opt: dict = {}
        else:
            pinned_ips = ",".join(_fmt_ip_for_resolve(ip) for ip in ips)
            resolve_opt = {CurlOpt.RESOLVE: [f"{host}:{port}:{pinned_ips}"]}

        async with AsyncSession(
            impersonate=profile.impersonate,
            verify=verify_ssl,
            trust_env=False,
            curl_options=resolve_opt,
        ) as session:
            try:
                resp = await session.get(
                    url,
                    headers=headers,
                    allow_redirects=False,
                    stream=True,
                    timeout=(connect_t, rem),
                )
            except _CURL_EXC as exc:
                if verify_ssl and _is_ssl_error(exc) and not deadline.expired(1.0):
                    self._bump("tls_fallback")
                    return await self._fetch_curl_once(
                        url,
                        host,
                        port,
                        ips,
                        timeout=timeout,
                        max_bytes=max_bytes,
                        deadline=deadline,
                        headers=headers,
                        profile=profile,
                        verify_ssl=False,
                        allow_error_body=allow_error_body,
                        record_breaker=record_breaker,
                    )
                if record_breaker:
                    self._record_host(host, False)
                code = getattr(exc, "code", None)
                kind = "gone" if code == _CURLE_COULDNT_RESOLVE_HOST else "transient"
                return FetchResponse(
                    False,
                    kind,
                    0,
                    url,
                    "",
                    engine="curl_cffi",
                    ua_profile=profile.name,
                )

            try:
                status = int(resp.status_code)
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}

                if 300 <= status < 400:
                    if record_breaker:
                        self._record_host(host, True)
                    return FetchResponse(
                        ok=True,
                        kind="ok",
                        status=status,
                        url=url,
                        text="",
                        headers=resp_headers,
                        engine="curl_cffi",
                        ua_profile=profile.name,
                    )

                guard = self._check_headers_guard(
                    status,
                    url,
                    resp_headers,
                    max_bytes,
                    engine="curl_cffi",
                    ua_profile=profile.name,
                )
                if guard is not None:
                    return guard

                ct = resp_headers.get("content-type", "").lower().split(";", 1)[0].strip()
                chunks, binary_sniff, timed_out_empty, _ = await self._read_stream_chunks(
                    resp.aiter_content(chunk_size=32768),
                    ct,
                    max_bytes,
                    deadline,
                    _CURL_EXC,
                )
                out = self._assemble_response(
                    status=status,
                    url=url,
                    headers=resp_headers,
                    chunks=chunks,
                    binary_sniff=binary_sniff,
                    timed_out_empty=timed_out_empty,
                    engine="curl_cffi",
                    ua_profile=profile.name,
                    allow_error_body=allow_error_body,
                )
                if record_breaker:
                    if out.ok:
                        self._record_host(host, True)
                    elif out.kind != "gone":
                        self._record_host(host, False)
                return out
            finally:
                try:
                    await resp.aclose()
                except Exception:
                    pass

    async def fetch_once(
        self,
        url: str,
        *,
        stage: str = "deep_probe",
        sticky_key: str | None = None,
        referer: str = "",
        hl: str | None = None,
        gl: str | None = None,
        timeout: float | None = None,
        max_bytes: int | None = None,
        deadline: Deadline | None = None,
        verify_ssl: bool = True,
        allow_error_body: bool = False,
        tier: str | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> FetchResponse:
        """Satu kali pengambilan HTTP tanpa mengikuti redirect, dilengkapi auto-eskalasi WAF."""
        eff_timeout = float(
            timeout if timeout is not None else self.cfg.http.get("timeout_sec", 8.0)
        )
        eff_max_bytes = int(
            max_bytes if max_bytes is not None else self.cfg.http.get("max_bytes", 250_000)
        )
        dl = deadline or Deadline(eff_timeout + 4.0)
        if dl.expired(0.2):
            return FetchResponse(False, "skipped", 0, url, "")

        err_resp, parsed, host, port, ips = await asyncio.to_thread(
            self.validate_and_resolve, url
        )
        if err_resp is not None or parsed is None:
            return err_resp or FetchResponse(False, "ssrf", 0, url, "")

        safe_url = urllib.parse.urlunparse(parsed)
        profile, stage_tier = self.ua.select_profile(stage, sticky_key=sticky_key)
        eff_tier = (tier or stage_tier or str(self.cfg.http.get("engine_mode", "auto"))).lower()
        headers = self.ua.build_headers(
            profile,
            referer=referer,
            hl=hl,
            gl=gl,
            extra_headers=extra_headers,
        )

        g_sem, h_sem = self._get_loop_semaphores(host)
        async with g_sem, h_sem:
            if eff_tier == "stealth":
                return await self._fetch_curl_once(
                    safe_url,
                    host,
                    port,
                    ips,
                    timeout=eff_timeout,
                    max_bytes=eff_max_bytes,
                    deadline=dl,
                    headers=headers,
                    profile=profile,
                    verify_ssl=verify_ssl,
                    allow_error_body=allow_error_body,
                    record_breaker=True,
                )

            can_escalate = eff_tier == "auto"
            res = await self._fetch_httpx_once(
                safe_url,
                parsed,
                host,
                port,
                ips,
                timeout=eff_timeout,
                max_bytes=eff_max_bytes,
                deadline=dl,
                headers=headers,
                ua_profile=profile.name,
                verify_ssl=verify_ssl,
                allow_error_body=allow_error_body,
                record_breaker=not can_escalate,
            )

            should_escalate = (
                can_escalate
                and not dl.expired(1.0)
                and (
                    res.status in self.escalate_statuses
                    or (not res.ok and res.kind in ("blocked", "transient"))
                )
            )
            if should_escalate:
                self._bump("curl_escalated")
                stealth_profile, _ = self.ua.select_profile(
                    "stealth_waf",
                    sticky_key=sticky_key,
                    impersonate_hint=profile.impersonate,
                )
                stealth_headers = self.ua.build_headers(
                    stealth_profile,
                    referer=referer,
                    hl=hl,
                    gl=gl,
                    extra_headers=extra_headers,
                )
                escalated = await self._fetch_curl_once(
                    safe_url,
                    host,
                    port,
                    ips,
                    timeout=eff_timeout,
                    max_bytes=eff_max_bytes,
                    deadline=dl,
                    headers=stealth_headers,
                    profile=stealth_profile,
                    verify_ssl=verify_ssl,
                    allow_error_body=allow_error_body,
                    record_breaker=True,
                )
                return escalated

            return res

    async def get(
        self,
        url: str,
        *,
        stage: str = "deep_probe",
        sticky_key: str | None = None,
        referer: str = "",
        hl: str | None = None,
        gl: str | None = None,
        timeout: float | None = None,
        retries: int | None = None,
        max_bytes: int | None = None,
        deadline: Deadline | None = None,
        verify_ssl: bool = True,
        allow_error_body: bool = False,
        tier: str | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> FetchResponse:
        """Pengambilan HTTP dengan retry + exponential backoff jitter sesuai [HTTP] TOML."""
        max_retries = int(
            retries if retries is not None else self.cfg.http.get("retry_max", 2)
        )
        eff_timeout = float(
            timeout if timeout is not None else self.cfg.http.get("timeout_sec", 8.0)
        )
        dl = deadline or Deadline(eff_timeout * (max_retries + 1) + 5.0)

        last = FetchResponse(False, "skipped", 0, url, "")
        for attempt in range(max_retries + 1):
            if dl.expired(0.3):
                return last
            resp = await self.fetch_once(
                url,
                stage=stage,
                sticky_key=sticky_key,
                referer=referer,
                hl=hl,
                gl=gl,
                timeout=eff_timeout,
                max_bytes=max_bytes,
                deadline=dl,
                verify_ssl=verify_ssl,
                allow_error_body=allow_error_body,
                tier=tier,
                extra_headers=extra_headers,
            )
            if resp.ok or resp.kind in ("gone", "ssrf", "skipped"):
                return resp
            last = resp
            if resp.kind == "blocked" and resp.status != 429:
                break
            if attempt < max_retries:
                wait = self.ua.compute_backoff_jitter(
                    attempt, retry_after=resp.retry_after
                )
                if dl.left() < wait + 0.5:
                    break
                await asyncio.sleep(wait)
        return last

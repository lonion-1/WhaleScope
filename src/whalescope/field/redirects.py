# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Pengejar Rantai Redirect Penuh (Python 3.14+):
- Menelusuri HTTP 30x + header Refresh + <meta http-equiv="refresh"> (via selectolax.lexbor -> beautifulsoup4)
  + JavaScript location / atob() / hex URL.
- Mendukung cloaker non-200 (403/404/503 yang menyisipkan meta/JS redirect) & menjaga konsistensi UA + Referer.
- Menyediakan async_trace() asinkron dan trace() sinkron yang kompatibel dengan suite pengujian.
"""

from __future__ import annotations

import asyncio
import base64
import html
import re
import threading
import urllib.parse

from bs4 import BeautifulSoup
from selectolax.lexbor import LexborHTMLParser

from ..config_loader import WhaleScopeConfig, load_config
from ..core.models import Chain, Deadline, FetchResponse, Hop
from ..text_utils import safe_urljoin
from .fetcher import HybridFetcher
from .ua_manager import UAManager

REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
NON_HTTP_SCHEMES = ("#", "javascript:", "mailto:", "data:", "tel:", "blob:")

RE_HEADER_REFRESH = re.compile(
    r'^\s*\d*\s*;\s*url\s*=\s*["\']?([^"\'>\s]+)', re.IGNORECASE
)
RE_JS_LOCATION = re.compile(
    r'(?:window\.|document\.|top\.|self\.)?location(?:\.href)?\s*=\s*["\']([^"\']+)["\']'
    r'|location\.(?:replace|assign)\(\s*["\']([^"\']+)["\']\s*\)',
    re.IGNORECASE,
)
RE_JS_ATOB = re.compile(
    r'(?:window\.|document\.|top\.|self\.)?location(?:\.href)?\s*=\s*atob\(\s*["\']([A-Za-z0-9+/=]+)["\']\s*\)'
    r'|location\.(?:replace|assign)\(\s*atob\(\s*["\']([A-Za-z0-9+/=]+)["\']\s*\)\s*\)',
    re.IGNORECASE,
)
RE_JS_HEX_LOC = re.compile(
    r'(?:window\.|document\.|top\.|self\.)?location(?:\.href|\.(?:replace|assign))?\s*(?:=|\()\s*["\']((?:\\x[0-9a-fA-F]{2}){10,})["\']',
    re.IGNORECASE,
)


def _parse_refresh_content(content: str) -> str:
    m = RE_HEADER_REFRESH.match(content or "")
    if not m:
        return ""
    return html.unescape(m.group(1)).strip("\"' ")


def _extract_meta_refresh_dom(body: str) -> str:
    """Ekstrak URL dari <meta http-equiv="refresh"> menggunakan selectolax.lexbor (fallback bs4).
    Otomatis mengabaikan komentar HTML decoy dan kebal terhadap urutan atribut dibalik.
    """
    if not body:
        return ""
    try:
        tree = LexborHTMLParser(body)
        for mnode in tree.css("meta"):
            attrs = mnode.attributes
            heq = (attrs.get("http-equiv") or "").strip().lower()
            if heq == "refresh":
                target = _parse_refresh_content(attrs.get("content") or "")
                if target:
                    return target
    except Exception:
        soup = BeautifulSoup(body, "html.parser")
        for tag in soup.find_all("meta"):
            heq = str(tag.get("http-equiv") or "").strip().lower()
            if heq == "refresh":
                target = _parse_refresh_content(str(tag.get("content") or ""))
                if target:
                    return target
    return ""


def _extract_js_redirect(body: str) -> str:
    """Ekstrak pengalihan berbasis JavaScript (location, atob Base64, dan hex string)."""
    if not body:
        return ""

    # Hapus komentar HTML agar script umpan di dalam komentar tidak tertangkap
    clean_body = re.sub(r"<!--.*?-->", "", body, flags=re.DOTALL)

    m_atob = RE_JS_ATOB.search(clean_body)
    if m_atob:
        b64_val = m_atob.group(1) or m_atob.group(2)
        try:
            decoded = base64.b64decode(b64_val).decode("utf-8", "ignore").strip()
            if decoded:
                return html.unescape(decoded)
        except Exception:
            pass

    m_hex = RE_JS_HEX_LOC.search(clean_body)
    if m_hex:
        try:
            decoded = bytes.fromhex(m_hex.group(1).replace(r"\x", "")).decode(
                "utf-8", "ignore"
            ).strip()
            if decoded:
                return html.unescape(decoded)
        except ValueError:
            pass

    m_js = RE_JS_LOCATION.search(clean_body)
    if m_js:
        target = m_js.group(1) or m_js.group(2)
        if target:
            return html.unescape(target).strip()

    return ""


def extract_client_redirect(body: str) -> tuple[str | None, str]:
    """Deteksi pengalihan sisi klien dari HTML/JS → (url_tujuan, via)."""
    meta_target = _extract_meta_refresh_dom(body)
    if meta_target:
        return meta_target, "meta"

    js_target = _extract_js_redirect(body)
    if js_target:
        return js_target, "js"

    return None, ""


class RedirectTracer:
    """Pelacak rantai redirect penuh berbasis HybridFetcher dan UAManager."""

    def __init__(
        self,
        cfg: WhaleScopeConfig,
        fetcher: HybridFetcher | None = None,
        ua_manager: UAManager | None = None,
    ) -> None:
        self.cfg = cfg
        self.ua = ua_manager or UAManager(cfg)
        self.fetcher = fetcher or HybridFetcher(cfg, self.ua)

    async def async_trace(
        self,
        url: str,
        *,
        max_hops: int | None = None,
        timeout: float | None = None,
        verify_ssl: bool = True,
        block_private_ips: bool | None = None,
        hl: str | None = None,
        gl: str | None = None,
        deadline: Deadline | None = None,
    ) -> Chain:
        """Telusuri rantai redirect dari URL awal hingga halaman akhir secara asinkron."""
        eff_max_hops = int(
            max_hops if max_hops is not None else self.cfg.chaser.get("max_hops", 8)
        )
        eff_timeout = float(
            timeout if timeout is not None else self.cfg.http.get("timeout_sec", 8.0)
        )
        inspect_limit = int(self.cfg.http.get("max_inspect_bytes", 32_768))
        full_limit = int(self.cfg.http.get("max_bytes", 250_000))
        enforce_ssrf = bool(
            block_private_ips
            if block_private_ips is not None
            else self.cfg.ssrf.get("block_private_ips", True)
        )
        dl = deadline or Deadline(eff_timeout * (eff_max_hops + 1) + 5.0)

        chain = Chain()
        seen: set[str] = set()
        cur = (url or "").strip()
        referer = ""
        sticky_session = f"chain:{cur}"

        for hop_idx in range(eff_max_hops + 1):
            if dl.expired(0.2):
                chain.final = cur
                chain.reason = "timeout"
                return chain

            parsed_cur = urllib.parse.urlparse(cur)
            if parsed_cur.scheme.lower() not in ("http", "https") or not parsed_cur.hostname:
                chain.hops.append(Hop(cur, 0, "error"))
                chain.final = cur
                chain.reason = "invalid_scheme"
                return chain

            if enforce_ssrf:
                err_resp, _, _, _, _ = await asyncio.to_thread(
                    self.fetcher.validate_and_resolve, cur
                )
                if err_resp is not None and err_resp.kind == "ssrf":
                    chain.hops.append(Hop(cur, 0, "error"))
                    chain.final = cur
                    chain.reason = "ssrf_blocked"
                    return chain

            norm_cur = urllib.parse.urldefrag(cur).url
            if norm_cur in seen:
                chain.final = cur
                chain.reason = "loop"
                return chain
            seen.add(norm_cur)

            # Pada hop terakhir izinkan membaca hingga full_limit agar body siap dibedah DOM Parser
            byte_cap = full_limit if hop_idx == eff_max_hops else max(inspect_limit, full_limit)
            resp: FetchResponse = await self.fetcher.fetch_once(
                cur,
                stage="redirect_chase",
                sticky_key=sticky_session,
                referer=referer,
                hl=hl,
                gl=gl,
                timeout=eff_timeout,
                max_bytes=byte_cap,
                deadline=dl,
                verify_ssl=verify_ssl,
                allow_error_body=True,
            )

            if resp.kind == "ssrf":
                chain.hops.append(Hop(cur, 0, "error", engine=resp.engine))
                chain.final = cur
                chain.reason = "ssrf_blocked"
                return chain

            status = resp.status
            headers = resp.headers
            body = resp.text or ""

            # 1. HTTP 30x Redirect standar
            loc = headers.get("location", "").strip()
            if status in REDIRECT_CODES and loc:
                chain.hops.append(Hop(cur, status, "http", engine=resp.engine))
                next_url = safe_urljoin(cur, loc) or urllib.parse.urljoin(cur, loc)
                if next_url and next_url not in chain.discovered_urls:
                    chain.discovered_urls.append(next_url)
                referer = cur
                cur = next_url
                continue

            # 2. HTTP Refresh Header pada status non-30x (termasuk 200/403/404 cloaker)
            refresh_hdr = headers.get("refresh", "").strip()
            if 200 <= status < 600 and status not in REDIRECT_CODES and refresh_hdr:
                hdr_target = _parse_refresh_content(refresh_hdr)
                if hdr_target and not hdr_target.lower().startswith(NON_HTTP_SCHEMES):
                    chain.hops.append(
                        Hop(cur, status, "header_refresh", engine=resp.engine)
                    )
                    next_url = safe_urljoin(cur, hdr_target) or urllib.parse.urljoin(
                        cur, hdr_target
                    )
                    if next_url and next_url not in chain.discovered_urls:
                        chain.discovered_urls.append(next_url)
                    referer = cur
                    cur = next_url
                    continue

            # 3. Pengalihan sisi klien (Meta Refresh DOM / JS / Base64 atob / Hex)
            if 200 <= status < 600 and status not in REDIRECT_CODES and body:
                nxt, via = extract_client_redirect(body[:inspect_limit * 2])
                if nxt and not nxt.lower().startswith(NON_HTTP_SCHEMES):
                    chain.hops.append(Hop(cur, status, via, engine=resp.engine))
                    next_url = safe_urljoin(cur, nxt) or urllib.parse.urljoin(cur, nxt)
                    if next_url and next_url not in chain.discovered_urls:
                        chain.discovered_urls.append(next_url)
                    referer = cur
                    cur = next_url
                    continue

            # 4. Titik akhir rantai atau error jaringan
            chain.hops.append(
                Hop(cur, status, "end" if status > 0 else "error", engine=resp.engine)
            )
            chain.final = cur
            chain.final_status = status
            chain.final_body = body
            chain.reached = status > 0
            chain.reason = "" if status > 0 else (resp.kind or "network_error")
            return chain

        chain.final = cur
        chain.reason = "too_many_hops"
        return chain


_DEFAULT_TRACER_LOCK = threading.Lock()
_DEFAULT_TRACER: RedirectTracer | None = None


def _get_default_tracer() -> RedirectTracer:
    global _DEFAULT_TRACER
    with _DEFAULT_TRACER_LOCK:
        if _DEFAULT_TRACER is None:
            _DEFAULT_TRACER = RedirectTracer(load_config())
        return _DEFAULT_TRACER


async def async_trace(
    url: str,
    max_hops: int = 8,
    timeout: float = 10.0,
    verify_ssl: bool = True,
    block_private_ips: bool = True,
    *,
    tracer: RedirectTracer | None = None,
) -> Chain:
    """Antarmuka tingkat modul untuk penelusuran rantai redirect asinkron."""
    active = tracer or _get_default_tracer()
    return await active.async_trace(
        url,
        max_hops=max_hops,
        timeout=timeout,
        verify_ssl=verify_ssl,
        block_private_ips=block_private_ips,
    )


def trace(
    url: str,
    max_hops: int = 8,
    timeout: float = 10.0,
    verify_ssl: bool = True,
    block_private_ips: bool = True,
    *,
    tracer: RedirectTracer | None = None,
) -> Chain:
    """Wrapper sinkron di atas async_trace() agar aman dipanggil dari kode sinkron & pytest."""
    coro = async_trace(
        url,
        max_hops=max_hops,
        timeout=timeout,
        verify_ssl=verify_ssl,
        block_private_ips=block_private_ips,
        tracer=tracer,
    )
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)

    # Jika sudah berada di dalam event loop aktif, jalankan di thread terpisah
    box: dict[str, Chain | BaseException] = {}

    def _runner() -> None:
        try:
            box["res"] = asyncio.run(coro)
        except BaseException as exc:
            box["err"] = exc

    t = threading.Thread(target=_runner, daemon=True)
    t.start()
    t.join()
    if "err" in box:
        raise box["err"]  # type: ignore[misc]
    return box["res"]  # type: ignore[return-value]
      

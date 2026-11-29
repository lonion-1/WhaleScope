# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Deep Chaser (Lapisan Field — Python 3.14+):
- Pagar kedua yang masuk ke dalam situs dan mengejar terus sampai ujung:
  1. Menelusuri rantai redirect penuh (HTTPS -> fallback HTTP / TLS).
  2. Mengetuk hidden path (/login, /daftar, /register) bila root kosong/403/404.
  3. Mengekstrak & mengejar click-gate / tombol CTA (via selectolax.lexbor -> beautifulsoup4 + hex JS).
  4. Menjelajahi sub-halaman internal prioritas dengan jitter adaptif.
  5. Menjalankan Adaptive +1 Subpage Probe ketika halaman utama berada di zona abu-abu.
"""

from __future__ import annotations

import html as html_lib
import random
import re
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field

from bs4 import BeautifulSoup
from selectolax.lexbor import LexborHTMLParser

from ..config_loader import WhaleScopeConfig
from ..core.gatekeeper import needs_adaptive_probe
from ..core.models import Chain, Deadline, PageZones, PreflightVerdict
from ..text_utils import extract_safe_domain, norm_space, safe_urljoin
from .fetcher import HybridFetcher
from .redirects import RedirectTracer, extract_client_redirect
from .ua_manager import UAManager

RE_CTA_WORDS = re.compile(
    r"\b(?:login|daftar|masuk|register|claim|klaim|lanjut|link\s*alternatif|rtp|slot|main|nonton|watch|download|unduh|baca)\b",
    re.IGNORECASE,
)
RE_SUSPECT_PATH = re.compile(
    r"(?:daftar|register|login|masuk|rtp|slot|gacor|promo|bonus|casino|togel|depo|withdraw|livechat|nonton|watch|stream|download|chapter|baca|komik|manhwa|manga|anime)",
    re.IGNORECASE,
)
RE_TRUST_PATH = re.compile(
    r"(?:about|tentang|contact|kontak|redaksi|profil|profile|privacy|privasi|terms|syarat|kebijakan|faq|layanan|service|produk|company|perusahaan)",
    re.IGNORECASE,
)
RE_ASSET_EXT = re.compile(
    r"\.(?:jpg|jpeg|png|gif|webp|svg|ico|css|js|pdf|zip|rar|7z|mp4|mkv|mp3|woff2?)$",
    re.IGNORECASE,
)
RE_HEX_URL = re.compile(r"((?:\\x[0-9a-fA-F]{2}){10,})")
RE_WIN_OPEN = re.compile(r"""window\.open\(\s*['"](https?://[^'"]+)['"]""", re.IGNORECASE)


@dataclass(slots=True)
class ChaseReport:
    """Hasil lengkap pengejaran ke dalam satu domain untuk disetor ke lapisan Translators."""

    domain: str
    reach: str  # "ok" | "gone" | "blocked" | "transient" | "skipped"
    chain: Chain
    pages: list[tuple[str, str]] = field(default_factory=list)
    discovered_domains: list[str] = field(default_factory=list)
    primary_zones: PageZones | None = None
    secondary_zones: PageZones | None = None
    probed_subpage: str = ""
    notes: list[str] = field(default_factory=list)


def extract_click_gates_dom(raw_html: str, base_url: str, base_host: str, limit: int = 10) -> list[str]:
    """Ekstrak kandidat URL tujuan dari tombol CTA, data-href, window.open, dan hex JS."""
    if not raw_html:
        return []
    snippet = raw_html[:200_000]
    candidates: list[str] = []

    for m in RE_HEX_URL.finditer(snippet):
        try:
            decoded = bytes.fromhex(m.group(1).replace(r"\x", "")).decode("utf-8", "ignore")
            full = safe_urljoin(base_url, decoded)
            if full:
                candidates.append(full)
        except ValueError:
            pass

    for m in RE_WIN_OPEN.finditer(snippet):
        full = safe_urljoin(base_url, m.group(1))
        if full:
            candidates.append(full)

    def _collect_from_nodes(nodes) -> None:
        for node in nodes:
            attrs = getattr(node, "attributes", None) or {}
            raw_href = (
                attrs.get("href")
                or attrs.get("data-href")
                or attrs.get("data-url")
                or attrs.get("data-target")
                or ""
            ).strip()
            if not raw_href:
                continue
            full = safe_urljoin(base_url, raw_href)
            if not full:
                continue
            h = (urllib.parse.urlparse(full).hostname or "").lower().removeprefix("www.")
            if not h or h == base_host or h.endswith("." + base_host):
                continue
            txt = norm_space(
                node.text(separator=" ") if hasattr(node, "text") else node.get_text(" ")
            )
            title_attr = str(attrs.get("title") or attrs.get("aria-label") or "")
            if RE_CTA_WORDS.search(f"{txt} {title_attr} {full}"):
                candidates.append(full)

    try:
        tree = LexborHTMLParser(snippet)
        _collect_from_nodes(tree.css("a, button")[:400])
    except Exception:
        soup = BeautifulSoup(snippet, "html.parser")
        _collect_from_nodes(soup.find_all(["a", "button"])[:400])

    return list(dict.fromkeys(candidates))[:limit]


def pick_internal_deep_links(
    raw_html: str, base_url: str, site_host: str, limit: int = 3
) -> list[str]:
    """Pilih tautan internal prioritas (halaman aksi mencurigakan & halaman identitas resmi)."""
    if not raw_html or limit <= 0:
        return []
    snippet = raw_html[:250_000]
    hrefs: list[str] = []

    try:
        tree = LexborHTMLParser(snippet)
        for node in tree.css("a[href]")[:600]:
            h = (node.attributes.get("href") or "").strip()
            if h:
                hrefs.append(h)
    except Exception:
        soup = BeautifulSoup(snippet, "html.parser")
        for tag in soup.find_all("a", href=True)[:600]:
            hrefs.append(str(tag.get("href") or "").strip())

    suspect: list[str] = []
    trust: list[str] = []
    other: list[str] = []
    seen_paths: set[str] = {"", "/"}

    for raw_href in hrefs:
        full = safe_urljoin(base_url, html_lib.unescape(raw_href))
        if not full:
            continue
        p = urllib.parse.urlparse(full)
        if p.scheme not in ("http", "https"):
            continue
        host = (p.hostname or "").lower().removeprefix("www.")
        if host != site_host:
            continue
        path = p.path or "/"
        if path in seen_paths or RE_ASSET_EXT.search(path):
            continue
        seen_paths.add(path)
        clean_url = f"{p.scheme}://{p.netloc}{path}"
        if RE_SUSPECT_PATH.search(path):
            suspect.append(clean_url)
        elif RE_TRUST_PATH.search(path):
            trust.append(clean_url)
        else:
            other.append(clean_url)

    for bucket in (suspect, trust, other):
        random.shuffle(bucket)

    return (suspect[:2] + trust[:2] + other)[:limit]


class DeepChaser:
    """Mesin pengejar mendalam ke dalam situs target."""

    def __init__(
        self,
        cfg: WhaleScopeConfig,
        fetcher: HybridFetcher | None = None,
        ua_manager: UAManager | None = None,
        allowlist: set[str] | None = None,
    ) -> None:
        self.cfg = cfg
        self.ua = ua_manager or UAManager(cfg)
        self.fetcher = fetcher or HybridFetcher(cfg, self.ua)
        self.tracer = RedirectTracer(cfg, self.fetcher, self.ua)
        self.allowlist: set[str] = {d.lower() for d in (allowlist or set())}

    def _safe_dom(self, host_or_url: str) -> str | None:
        return extract_safe_domain(
            host_or_url,
            protected_domains=self.cfg.protected_domains,
            protected_suffixes=self.cfg.protected_suffixes,
            free_hosts=self.cfg.free_hosts,
            multi_tlds=self.cfg.multi_tlds,
            allowlist=self.allowlist,
        )

    @staticmethod
    def _classify_reach(chain: Chain) -> str:
        st = chain.final_status
        if chain.reached and 200 <= st < 400:
            return "ok"
        if st in (404, 410) or chain.reason == "gone":
            return "gone"
        if st in (401, 403, 429, 451) or chain.reason in ("ssrf_blocked", "invalid_scheme"):
            return "blocked"
        if chain.reason == "timeout" and not chain.reached:
            return "skipped"
        return "transient"

    async def chase(
        self,
        target: str,
        *,
        preflight: PreflightVerdict | None = None,
        hint_cat: str = "",
        hl: str | None = None,
        gl: str | None = None,
        deadline: Deadline | None = None,
        parse_zones_fn: Callable[[str, str], PageZones] | None = None,
    ) -> ChaseReport:
        """Kejar satu target sampai ke halaman terdalam dan kumpulkan seluruh bukti halaman."""
        eff_timeout = float(self.cfg.http.get("timeout_sec", 8.0))
        max_hops = int(self.cfg.chaser.get("max_hops", 8))
        max_client_redirs = int(self.cfg.chaser.get("max_client_redirects", 3))
        max_gates = int(self.cfg.chaser.get("max_click_gates", 10))
        max_deep = int(self.cfg.chaser.get("max_deep_pages", 3))
        hidden_paths = [
            str(p) for p in (self.cfg.chaser.get("hidden_probe_paths") or ["/login", "/daftar"])
        ]

        dl = deadline or Deadline(eff_timeout * 6 + 10.0)
        has_scheme = target.startswith(("http://", "https://"))
        start_url = target if has_scheme else f"https://{target}/"
        base_dom = (
            preflight.domain
            if preflight and preflight.domain
            else (
                self._safe_dom(start_url)
                or (urllib.parse.urlparse(start_url).hostname or target).lower().removeprefix("www.")
            )
        )
        eff_hint = hint_cat or (preflight.hint_category if preflight else "")

        # 1. Telusuri rantai redirect penuh dari titik masuk
        chain = await self.tracer.async_trace(
            start_url,
            max_hops=max_hops,
            timeout=eff_timeout,
            verify_ssl=True,
            hl=hl,
            gl=gl,
            deadline=dl,
        )
        if (
            not chain.reached
            and not has_scheme
            and chain.reason not in ("ssrf_blocked", "invalid_scheme", "gone")
            and not dl.expired(2.0)
        ):
            await self.ua.sleep_backoff(0, deadline=dl)
            chain = await self.tracer.async_trace(
                f"http://{base_dom}/",
                max_hops=max_hops,
                timeout=eff_timeout,
                verify_ssl=False,
                hl=hl,
                gl=gl,
                deadline=dl,
            )

        discovered_doms: list[str] = []
        notes: list[str] = []
        for url_item in list(chain.discovered_urls) + [h.url for h in chain.hops]:
            d = self._safe_dom(url_item)
            if d and d != base_dom and d not in discovered_doms:
                discovered_doms.append(d)

        # 2. Jika root diblokir/kosong (403/404/405), ketuk hidden_probe_paths (/login, /daftar)
        if (
            (not chain.reached or not chain.final_body.strip())
            and chain.final_status in (200, 403, 404, 405)
            and not dl.expired(2.5)
        ):
            base_origin = f"https://{base_dom}"
            for hpath in hidden_paths[:3]:
                if dl.expired(2.0):
                    break
                probe_url = urllib.parse.urljoin(base_origin, hpath)
                pr = await self.fetcher.get(
                    probe_url,
                    stage="deep_probe",
                    sticky_key=f"deep:{base_dom}",
                    hl=hl,
                    gl=gl,
                    timeout=eff_timeout,
                    retries=0,
                    deadline=dl,
                )
                if pr.ok and pr.text.strip():
                    chain.final = pr.url
                    chain.final_status = pr.status
                    chain.final_body = pr.text
                    chain.reached = True
                    notes.append(f"hidden_alive:{hpath}")
                    break

        reach = self._classify_reach(chain)
        if not chain.reached or not chain.final_body.strip():
            return ChaseReport(
                domain=base_dom,
                reach=reach,
                chain=chain,
                discovered_domains=discovered_doms,
                notes=notes,
            )

        final_url = chain.final
        final_host = (urllib.parse.urlparse(final_url).hostname or base_dom).lower().removeprefix("www.")
        pages: list[tuple[str, str]] = [(final_url, chain.final_body)]

        # 3. Kejar secondary client-redirect atau click-gate CTA keluar
        nxt_redir, via_redir = extract_client_redirect(chain.final_body)
        client_targets: list[str] = []
        if nxt_redir:
            full_nxt = safe_urljoin(final_url, nxt_redir)
            if full_nxt:
                client_targets.append(full_nxt)
                notes.append(f"secondary_{via_redir}")

        gate_targets = extract_click_gates_dom(
            chain.final_body, final_url, final_host, limit=max_gates
        )
        for g_url in gate_targets:
            g_dom = self._safe_dom(g_url)
            if g_dom and g_dom != base_dom and g_dom not in discovered_doms:
                discovered_doms.append(g_dom)

        follow_candidates = list(dict.fromkeys(client_targets + gate_targets[:max_client_redirs]))
        for f_url in follow_candidates[:max_client_redirs]:
            if dl.expired(2.5):
                break
            f_dom = self._safe_dom(f_url)
            if f_dom and f_dom != base_dom and f_dom not in discovered_doms:
                discovered_doms.append(f_dom)
            rr = await self.fetcher.get(
                f_url,
                stage="deep_probe",
                sticky_key=f"deep:{base_dom}",
                referer=final_url,
                hl=hl,
                gl=gl,
                timeout=eff_timeout,
                retries=0,
                deadline=dl,
            )
            if rr.ok and rr.text.strip():
                pages.append((rr.url, rr.text))

        # 4. Jelajahi sub-halaman internal prioritas dengan jitter adaptif
        deep_links = pick_internal_deep_links(
            chain.final_body, final_url, final_host, limit=max_deep
        )
        for d_url in deep_links:
            if dl.expired(2.5):
                break
            await self.ua.sleep_deep(deadline=dl)
            rr = await self.fetcher.get(
                d_url,
                stage="deep_probe",
                sticky_key=f"deep:{base_dom}",
                referer=final_url,
                hl=hl,
                gl=gl,
                timeout=eff_timeout,
                retries=0,
                deadline=dl,
            )
            if rr.ok and rr.text.strip():
                pages.append((rr.url, rr.text))

        # 5. Adaptive +1 Subpage Probe (bila parser 5-zona tersedia & halaman utama ambigu)
        primary_zones: PageZones | None = None
        secondary_zones: PageZones | None = None
        probed_subpage = ""

        if parse_zones_fn is not None:
            primary_zones = parse_zones_fn(chain.final_body, final_url)
            probe_candidate = needs_adaptive_probe(
                self.cfg, base_dom, primary_zones, hint_cat=eff_hint
            )
            if probe_candidate and not dl.expired(2.5):
                already_fetched = {u for u, _ in pages}
                if probe_candidate in already_fetched:
                    matched_html = next(
                        (html_txt for u, html_txt in pages if u == probe_candidate), ""
                    )
                    if matched_html:
                        probed_subpage = probe_candidate
                        secondary_zones = parse_zones_fn(matched_html, probe_candidate)
                else:
                    await self.ua.sleep_deep(deadline=dl)
                    pr = await self.fetcher.get(
                        probe_candidate,
                        stage="deep_probe",
                        sticky_key=f"deep:{base_dom}",
                        referer=final_url,
                        hl=hl,
                        gl=gl,
                        timeout=eff_timeout,
                        retries=0,
                        deadline=dl,
                    )
                    if pr.ok and pr.text.strip():
                        probed_subpage = pr.url
                        pages.append((pr.url, pr.text))
                        secondary_zones = parse_zones_fn(pr.text, pr.url)
                        notes.append("adaptive_probe:+1")

        return ChaseReport(
            domain=base_dom,
            reach=reach,
            chain=chain,
            pages=pages,
            discovered_domains=discovered_doms,
            primary_zones=primary_zones,
            secondary_zones=secondary_zones,
            probed_subpage=probed_subpage,
            notes=notes,
  )
      

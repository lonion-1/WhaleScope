# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Kontrak Dasar & Utilitas Bersama untuk seluruh Harvester Independen WhaleScope (Python 3.14+)."""

from __future__ import annotations

import base64
import html as html_lib
import re
import urllib.parse
from abc import ABC, abstractmethod
from typing import Any

from bs4 import BeautifulSoup
from selectolax.lexbor import LexborHTMLParser

from ...config_loader import CategoryRule, WhaleScopeConfig
from ...core.models import Ctx, Deadline, HarvesterResult, Sighting
from ...output.storage import WhaleScopeStorage
from ...text_utils import RE_DOMAIN, RE_URL_EXTRACT, extract_safe_domain, safe_urljoin

RE_JS_WINDOW_OPEN = re.compile(
    r"""window\.open\(\s*['"](https?://[^'"]+)['"]""", re.IGNORECASE
)
RE_HEX_SEQ = re.compile(r"((?:\\x[0-9a-fA-F]{2}){10,})")
RE_B64_PARAM = re.compile(r"^[A-Za-z0-9+/=]{16,256}$")


class BaseHarvester(ABC):
    """Kelas dasar untuk setiap modul pengejar independen per target."""

    kind: str = "base"

    def __init__(
        self,
        cfg: WhaleScopeConfig,
        storage: WhaleScopeStorage,
        target: str,
    ) -> None:
        self.cfg = cfg
        self.storage = storage
        self.target = target
        self.cat_rule: CategoryRule | None = cfg.categories.get(target)
        self.hcfg: dict[str, Any] = dict(self.cat_rule.harvester) if self.cat_rule else {}

    @property
    def state_name(self) -> str:
        return f"harvester_{self.target}"

    def load_state(self) -> dict[str, Any]:
        return self.storage.load_state(
            self.state_name,
            default={
                "sites": {},
                "checked_mirrors": {},
                "rejected_until": {},
                "cursor": 0,
            },
        )

    def save_state(self, state: dict[str, Any]) -> None:
        self.storage.save_state(self.state_name, state)

    def safe_domain(self, raw_host_or_url: str, allowlist: set[str]) -> str | None:
        return extract_safe_domain(
            raw_host_or_url,
            protected_domains=self.cfg.protected_domains,
            protected_suffixes=self.cfg.protected_suffixes,
            free_hosts=self.cfg.free_hosts,
            multi_tlds=self.cfg.multi_tlds,
            allowlist=allowlist,
        )

    def collect_seed_sites(
        self,
        state: dict[str, Any],
        allowlist: set[str],
        *,
        max_sites: int = 100,
    ) -> list[str]:
        """Gabungkan situs sumber dari state harvester, Pool/<target>.jsonl, dan seeds TOML."""
        sites_map: dict[str, dict[str, Any]] = state.setdefault("sites", {})
        now_ts = int(state.get("_now_ts", 0))

        # 1. Seeds statis dari TOML target
        for raw_seed in self.hcfg.get("seeds") or []:
            d = self.safe_domain(str(raw_seed), allowlist)
            if d and d not in sites_map:
                sites_map[d] = {"added": now_ts, "last_scan": 0, "hits": 0}

        # 2. Domain terverifikasi dari Pool/<target>.jsonl
        for rec in self.storage.read_bucket("pool", self.target):
            d = self.safe_domain(str(rec.get("d") or ""), allowlist)
            if d and d not in sites_map:
                sites_map[d] = {"added": now_ts, "last_scan": 0, "hits": int(rec.get("s") or 0)}

        # Urutkan dari yang paling lama belum dipindai
        ordered = sorted(
            [d for d in sites_map if d not in allowlist and RE_DOMAIN.match(d)],
            key=lambda dom: (int(sites_map[dom].get("last_scan", 0)), dom),
        )
        return ordered[:max_sites]

    def decode_redirect_wrapper(
        self,
        raw_url: str,
        param_keys: list[str],
        allowlist: set[str],
    ) -> str | None:
        """Bongkar URL safelink/wrapper (mis. ?url=https://... atau ?to=aHR0cHM6...)."""
        try:
            parsed = urllib.parse.urlparse(raw_url)
        except ValueError:
            return None
        qs = urllib.parse.parse_qs(parsed.query)
        for key in param_keys:
            vals = qs.get(key)
            if not vals:
                continue
            cand = urllib.parse.unquote(vals[0]).strip()
            if cand.startswith(("http://", "https://")):
                return self.safe_domain(cand, allowlist)
            if RE_B64_PARAM.match(cand):
                try:
                    decoded = base64.b64decode(cand).decode("utf-8", "ignore").strip()
                    if decoded.startswith(("http://", "https://")):
                        return self.safe_domain(decoded, allowlist)
                except Exception:
                    pass
        return None

    def extract_outbound_and_wrappers(
        self,
        raw_html: str,
        base_url: str,
        source_domain: str,
        allowlist: set[str],
        *,
        param_keys: list[str] | None = None,
    ) -> list[tuple[str, str]]:
        """Ekstrak pasangan (domain_tujuan, konteks_teks) dari anchor, iframe, script, & safelink."""
        if not raw_html:
            return []
        snippet = raw_html[:250_000]
        keys = param_keys or ["url", "u", "target", "dest", "to", "go", "redir", "link"]
        found: dict[str, str] = {}

        def _register(raw_target: str, ctx_label: str) -> None:
            full = safe_urljoin(base_url, html_lib.unescape(raw_target))
            if not full:
                return
            wrapped_dom = self.decode_redirect_wrapper(full, keys, allowlist)
            if wrapped_dom and wrapped_dom != source_domain:
                found.setdefault(wrapped_dom, f"wrapper:{ctx_label[:80]}")

            ext_dom = self.safe_domain(full, allowlist)
            if ext_dom and ext_dom != source_domain:
                found.setdefault(ext_dom, ctx_label[:100])

        try:
            tree = LexborHTMLParser(snippet)
            for node in tree.css("a, button, iframe")[:600]:
                attrs = node.attributes
                href = (
                    attrs.get("href")
                    or attrs.get("src")
                    or attrs.get("data-href")
                    or attrs.get("data-url")
                    or ""
                ).strip()
                if not href:
                    continue
                txt = (node.text(separator=" ") or "").strip()
                alt = ""
                img = node.css_first("img")
                if img is not None:
                    alt = (img.attributes.get("alt") or img.attributes.get("title") or "").strip()
                _register(href, f"{txt} {alt}".strip())
        except Exception:
            soup = BeautifulSoup(snippet, "html.parser")
            for tag in soup.find_all(["a", "button", "iframe"])[:600]:
                href = str(
                    tag.get("href")
                    or tag.get("src")
                    or tag.get("data-href")
                    or tag.get("data-url")
                    or ""
                ).strip()
                if not href:
                    continue
                txt = tag.get_text(" ").strip()
                _register(href, txt)

        for m in RE_JS_WINDOW_OPEN.finditer(snippet):
            _register(m.group(1), "window.open")

        for m in RE_HEX_SEQ.finditer(snippet):
            try:
                decoded = bytes.fromhex(m.group(1).replace(r"\x", "")).decode("utf-8", "ignore")
                for u_match in RE_URL_EXTRACT.finditer(decoded):
                    _register("https://" + u_match.group(1), "hex_js")
            except ValueError:
                pass

        return list(found.items())

    def infer_sighting_category(self, domain: str, context_text: str) -> str:
        """Tentukan kategori temuan (mis. iklan judol di situs komik/film, atau mirror target)."""
        blob = f"{domain} {context_text}".lower()
        best_cat = self.target
        best_hits = 0
        for cat_name, crule in self.cfg.categories.items():
            if not crule.enabled:
                continue
            hits = 0
            for lrule in crule.locales.values():
                if lrule.re_domain_hints.search(domain):
                    hits += 3
                if lrule.re_strong.search(blob):
                    hits += 2
                if lrule.re_ad_markers.search(blob):
                    hits += 1
            if hits > best_hits:
                best_hits = hits
                best_cat = cat_name
        return best_cat

    @abstractmethod
    async def run(self, ctx: Ctx, deadline: Deadline) -> HarvesterResult:
        """Jalankan pengejaran spesifik target secara asinkron."""
      

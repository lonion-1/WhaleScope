# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Harvester Independen Khusus Target Komik (Python 3.14+):
- Masuk ke halaman daftar komik & halaman baca chapter terdalam untuk menyedot banner/rotator judol.
- Mendeteksi domain mirror/kloningan komik baru dari tautan navigasi atau ganti domain.
- Mengelola parole & cooldown per situs induk dari config/categories/comic.toml.
"""

from __future__ import annotations

import random
import re
import urllib.parse
from typing import Any

from selectolax.lexbor import LexborHTMLParser

from ...core.models import Ctx, Deadline, HarvesterResult, Sighting
from ...text_utils import safe_urljoin
from .base import BaseHarvester


class ComicHarvester(BaseHarvester):
    """Pengejar khusus anatomi situs komik/manhwa/manga ilegal."""

    kind = "comic"

    def _pick_chapter_links(
        self,
        raw_html: str,
        base_url: str,
        site_dom: str,
        chapter_rx: re.Pattern[str],
        limit: int,
    ) -> list[str]:
        if not raw_html or limit <= 0:
            return []
        candidates: list[str] = []
        seen: set[str] = set()
        try:
            tree = LexborHTMLParser(raw_html[:250_000])
            for node in tree.css("a[href]")[:600]:
                href = (node.attributes.get("href") or "").strip()
                full = safe_urljoin(base_url, href)
                if not full:
                    continue
                p = urllib.parse.urlparse(full)
                host = (p.hostname or "").lower().removeprefix("www.")
                if host != site_dom and not host.endswith("." + site_dom):
                    continue
                if chapter_rx.search(p.path) and full not in seen:
                    seen.add(full)
                    candidates.append(full)
        except Exception:
            pass
        random.shuffle(candidates)
        return candidates[:limit]

    async def run(self, ctx: Ctx, deadline: Deadline) -> HarvesterResult:
        res = HarvesterResult(name="ComicHarvester", target=self.target)
        if not bool(self.hcfg.get("enabled", True)):
            return res

        state = self.load_state()
        state["_now_ts"] = int(ctx.ts)
        sites_per_run = int(self.hcfg.get("sites_per_run", 25))
        max_sites = int(self.hcfg.get("max_sites", 90))
        deep_pages = int(self.hcfg.get("deep_pages", 2))
        param_keys = [
            str(k)
            for k in (
                self.hcfg.get("redirect_param_keys")
                or ["url", "u", "target", "dest", "to", "go", "redir", "link"]
            )
        ]
        ch_pattern = str(
            self.hcfg.get("chapter_path_regex")
            or r"/(?:chapter|ch|baca|read|komik|manga|manhwa)[-/a-z0-9_]+"
        )
        chapter_rx = re.compile(ch_pattern, re.IGNORECASE)

        seeds = self.collect_seed_sites(state, ctx.allowlist, max_sites=max_sites)
        batch = seeds[:sites_per_run]
        sites_meta: dict[str, dict[str, Any]] = state.setdefault("sites", {})

        seen_sightings: set[str] = set()
        scanned = 0

        for dom in batch:
            if deadline.expired(3.0):
                break
            scanned += 1
            entry = sites_meta.setdefault(dom, {"added": int(ctx.ts), "last_scan": 0, "hits": 0})
            entry["last_scan"] = int(ctx.ts)

            root_url = f"https://{dom}/"
            resp = await ctx.fetcher.get(
                root_url,
                stage="deep_probe",
                sticky_key=f"comic:{dom}",
                retries=1,
                deadline=deadline.sub(12.0),
            )
            if not resp.ok or not resp.text.strip():
                continue

            pages_html: list[tuple[str, str]] = [(resp.url, resp.text)]
            chapter_urls = self._pick_chapter_links(
                resp.text, resp.url, dom, chapter_rx, deep_pages
            )
            for ch_url in chapter_urls:
                if deadline.expired(2.5):
                    break
                await ctx.ua_manager.sleep_deep(deadline=deadline)
                ch_resp = await ctx.fetcher.get(
                    ch_url,
                    stage="deep_probe",
                    sticky_key=f"comic:{dom}",
                    referer=resp.url,
                    retries=0,
                    deadline=deadline.sub(10.0),
                )
                if ch_resp.ok and ch_resp.text.strip():
                    pages_html.append((ch_resp.url, ch_resp.text))

            for page_url, html_txt in pages_html:
                outbound_pairs = self.extract_outbound_and_wrappers(
                    html_txt,
                    page_url,
                    dom,
                    ctx.allowlist,
                    param_keys=param_keys,
                )
                for ext_dom, label_ctx in outbound_pairs:
                    if ext_dom in seen_sightings or ext_dom in ctx.known:
                        continue
                    seen_sightings.add(ext_dom)
                    inferred_cat = self.infer_sighting_category(ext_dom, label_ctx)
                    entry["hits"] = int(entry.get("hits", 0)) + 1
                    res.sightings.append(
                        Sighting(
                            domain=ext_dom,
                            source=f"comic_harvester:{dom}",
                            pts=5 if inferred_cat != self.target else 4,
                            note=f"dari_{dom}:{label_ctx[:40]}",
                            cat=inferred_cat,
                            locale="ID/id",
                        )
                    )

        state.pop("_now_ts", None)
        if not ctx.dry:
            self.save_state(state)

        res.stats = {"scanned_sites": scanned, "sightings": len(res.sightings)}
        return res
          

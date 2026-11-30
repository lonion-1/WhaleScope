# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Harvester Independen Khusus Streaming Film, Anime, Sport, & Konten Dewasa (Python 3.14+):
- Menelusuri halaman tontonan (/nonton, /watch, /episode, /live) hingga player iframe & server cadangan.
- Memanen domain iframe player pihak ketiga, domain mirror baru, serta overlay iklan judol.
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


class MediaStreamHarvester(BaseHarvester):
    """Pengejar khusus situs streaming bajakan (film, anime, sport, porn)."""

    kind = "media_stream"

    def _pick_watch_links(
        self,
        raw_html: str,
        base_url: str,
        site_dom: str,
        watch_rx: re.Pattern[str],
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
                if watch_rx.search(p.path) and full not in seen:
                    seen.add(full)
                    candidates.append(full)
        except Exception:
            pass
        random.shuffle(candidates)
        return candidates[:limit]

    async def run(self, ctx: Ctx, deadline: Deadline) -> HarvesterResult:
        res = HarvesterResult(name=f"MediaStreamHarvester[{self.target}]", target=self.target)
        if not bool(self.hcfg.get("enabled", True)):
            return res

        state = self.load_state()
        state["_now_ts"] = int(ctx.ts)
        sites_per_run = int(self.hcfg.get("sites_per_run", 20))
        max_sites = int(self.hcfg.get("max_sites", 90))
        deep_pages = int(self.hcfg.get("deep_pages", 2))
        param_keys = [
            str(k)
            for k in (
                self.hcfg.get("redirect_param_keys")
                or ["url", "u", "target", "dest", "to", "go", "redir", "link"]
            )
        ]
        watch_pattern = str(
            self.hcfg.get("watch_path_regex")
            or r"/(?:nonton|watch|movie|film|anime|episode|live|stream|video)[-/a-z0-9_]+"
        )
        watch_rx = re.compile(watch_pattern, re.IGNORECASE)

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

            resp = await ctx.fetcher.get(
                f"https://{dom}/",
                stage="deep_probe",
                sticky_key=f"stream:{self.target}:{dom}",
                retries=1,
                deadline=deadline.sub(12.0),
            )
            if not resp.ok or not resp.text.strip():
                continue

            pages_html: list[tuple[str, str]] = [(resp.url, resp.text)]
            for w_url in self._pick_watch_links(resp.text, resp.url, dom, watch_rx, deep_pages):
                if deadline.expired(2.5):
                    break
                await ctx.ua_manager.sleep_deep(deadline=deadline)
                w_resp = await ctx.fetcher.get(
                    w_url,
                    stage="deep_probe",
                    sticky_key=f"stream:{self.target}:{dom}",
                    referer=resp.url,
                    retries=0,
                    deadline=deadline.sub(10.0),
                )
                if w_resp.ok and w_resp.text.strip():
                    pages_html.append((w_resp.url, w_resp.text))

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
                            source=f"stream_harvester:{self.target}:{dom}",
                            pts=4,
                            note=f"player_atau_iklan:{dom}",
                            cat=inferred_cat,
                            locale="ID/id",
                        )
                    )

        state.pop("_now_ts", None)
        if not ctx.dry:
            self.save_state(state)

        res.stats = {"scanned_sites": scanned, "sightings": len(res.sightings)}
        return res
          

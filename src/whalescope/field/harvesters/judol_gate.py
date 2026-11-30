# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Harvester Independen Khusus Rotator Judol, Pinjol, & Scam (Python 3.14+):
- Mengetuk jalur gerbang utama (/login, /daftar, /register, /rtp, /ajukan) pada situs aktif.
- Mengejar tombol CTA ("Link Alternatif", "Login", "Daftar", "Ajukan") untuk memanen
  domain tujuan rotator terbaru.
"""

from __future__ import annotations

import urllib.parse
from typing import Any

from ...core.models import Ctx, Deadline, HarvesterResult, Sighting
from ...text_utils import safe_urljoin
from ..redirects import RedirectTracer
from .base import BaseHarvester


class JudolGateHarvester(BaseHarvester):
    """Pengejar rotator & gerbang CTA untuk target judol, pinjol, dan scam."""

    kind = "judol_gate"

    async def run(self, ctx: Ctx, deadline: Deadline) -> HarvesterResult:
        res = HarvesterResult(name=f"JudolGateHarvester[{self.target}]", target=self.target)
        if not bool(self.hcfg.get("enabled", True)):
            return res

        state = self.load_state()
        state["_now_ts"] = int(ctx.ts)
        sites_per_run = int(self.hcfg.get("sites_per_run", 25))
        max_sites = int(self.hcfg.get("max_sites", 120))
        probe_paths = [
            str(p) for p in (self.hcfg.get("probe_paths") or ["/login", "/daftar", "/register"])
        ]
        cta_words = {str(w).lower() for w in (self.hcfg.get("cta_keywords") or [])}

        seeds = self.collect_seed_sites(state, ctx.allowlist, max_sites=max_sites)
        batch = seeds[:sites_per_run]
        sites_meta: dict[str, dict[str, Any]] = state.setdefault("sites", {})
        tracer = RedirectTracer(self.cfg, ctx.fetcher, ctx.ua_manager)

        seen_sightings: set[str] = set()
        scanned = 0

        for dom in batch:
            if deadline.expired(3.0):
                break
            scanned += 1
            entry = sites_meta.setdefault(dom, {"added": int(ctx.ts), "last_scan": 0, "hits": 0})
            entry["last_scan"] = int(ctx.ts)

            chain = await tracer.async_trace(
                f"https://{dom}/",
                max_hops=int(self.cfg.chaser.get("max_hops", 8)),
                deadline=deadline.sub(12.0),
            )

            # Kumpulkan seluruh domain baru yang dilewati rantai rotator
            for hopped_url in list(chain.discovered_urls) + [h.url for h in chain.hops]:
                h_dom = self.safe_domain(hopped_url, ctx.allowlist)
                if h_dom and h_dom != dom and h_dom not in seen_sightings and h_dom not in ctx.known:
                    seen_sightings.add(h_dom)
                    entry["hits"] = int(entry.get("hits", 0)) + 1
                    res.sightings.append(
                        Sighting(
                            domain=h_dom,
                            source=f"rotator_chain:{dom}",
                            pts=5,
                            note=f"rotator_dari_{dom}",
                            cat=self.target,
                            locale="ID/id",
                        )
                    )

            bodies: list[tuple[str, str]] = []
            if chain.final_body.strip():
                bodies.append((chain.final or f"https://{dom}/", chain.final_body))

            # Ketuk jalur gerbang tambahan (/login, /daftar, /rtp)
            for p_path in probe_paths[:2]:
                if deadline.expired(2.5):
                    break
                p_url = urllib.parse.urljoin(f"https://{dom}", p_path)
                pr = await ctx.fetcher.get(
                    p_url,
                    stage="deep_probe",
                    sticky_key=f"gate:{dom}",
                    retries=0,
                    deadline=deadline.sub(8.0),
                )
                if pr.ok and pr.text.strip():
                    bodies.append((pr.url, pr.text))

            for page_url, html_txt in bodies:
                outbound_pairs = self.extract_outbound_and_wrappers(
                    html_txt, page_url, dom, ctx.allowlist
                )
                for ext_dom, label_ctx in outbound_pairs:
                    if ext_dom in seen_sightings or ext_dom in ctx.known:
                        continue
                    low_ctx = f"{ext_dom} {label_ctx}".lower()
                    if cta_words and not any(w in low_ctx for w in cta_words):
                        if self.infer_sighting_category(ext_dom, label_ctx) != self.target:
                            continue
                    seen_sightings.add(ext_dom)
                    entry["hits"] = int(entry.get("hits", 0)) + 1
                    res.sightings.append(
                        Sighting(
                            domain=ext_dom,
                            source=f"cta_gate:{dom}",
                            pts=5,
                            note=f"cta_{label_ctx[:35]}",
                            cat=self.target,
                            locale="ID/id",
                        )
                    )

        state.pop("_now_ts", None)
        if not ctx.dry:
            self.save_state(state)

        res.stats = {"scanned_sites": scanned, "sightings": len(res.sightings)}
        return res
              

# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Harvester Independen Khusus Phishing / Typosquatting Merek (Python 3.14+):
- Membaca daftar merek resmi dari config/brands.toml tanpa hardcode.
- Membangkitkan permutasi domain (homoglyph, penghilangan karakter, sisipan tanda hubung,
  dan TLD berisiko), memvalidasi DNS secara paralel, lalu memeriksa kemunculan nama merek
  serta form kredensial pada halaman hidup.
"""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

from selectolax.lexbor import LexborHTMLParser

from ...core.models import Ctx, Deadline, HarvesterResult, Sighting
from ...text_utils import RE_DOMAIN, norm_space
from ..preflight import Preflighter
from .base import BaseHarvester

_CONFUSABLES = {"o": "0", "i": "1", "l": "1", "e": "3", "a": "4", "s": "5"}


def generate_brand_permutations(
    official_domain: str,
    tlds: list[str],
    limit: int = 28,
) -> list[str]:
    """Bangkitkan variasi domain typosquatting untuk satu domain merek resmi."""
    parts = official_domain.lower().split(".", 1)
    if len(parts) != 2:
        return []
    label, orig_tld = parts[0], f".{parts[1]}"
    if len(label) < 3:
        return []

    raw_labels: list[str] = []

    # 1. Penambahan sufiks umum phishing
    for suffix in ("-login", "-verif", "-update", "-secure", "-id", "online", "official"):
        raw_labels.append(f"{label}{suffix}")

    # 2. Penghilangan 1 karakter (omission)
    if len(label) >= 5:
        for i in range(1, len(label) - 1):
            raw_labels.append(label[:i] + label[i + 1 :])

    # 3. Penggantian 1 karakter leetspeak/homoglyph
    for i, ch in enumerate(label):
        rep = _CONFUSABLES.get(ch)
        if rep:
            raw_labels.append(label[:i] + rep + label[i + 1 :])

    # 4. Penggandaan karakter
    for i in range(len(label)):
        raw_labels.append(label[:i] + label[i] + label[i:])

    candidates: list[str] = []
    seen: set[str] = {official_domain}

    # Variasi TLD dengan label asli
    for tld in tlds:
        clean_tld = tld if tld.startswith(".") else f".{tld}"
        dom = f"{label}{clean_tld}"
        if dom not in seen and RE_DOMAIN.match(dom):
            seen.add(dom)
            candidates.append(dom)

    # Variasi label typo dengan TLD asli & .com / .xyz
    for v_lab in raw_labels:
        for tld in (orig_tld, ".com", ".xyz", ".site"):
            dom = f"{v_lab}{tld}"
            if dom not in seen and RE_DOMAIN.match(dom):
                seen.add(dom)
                candidates.append(dom)
                if len(candidates) >= limit:
                    return candidates

    return candidates[:limit]


class PhishTypoHarvester(BaseHarvester):
    """Pengejar domain penyamaran merek resmi dari config/brands.toml."""

    kind = "phish_typo"

    def _load_brands(self) -> tuple[dict[str, Any], dict[str, list[str]]]:
        bpath: Path = self.cfg.config_dir / "brands.toml"
        if not bpath.exists():
            return {}, {}
        try:
            with bpath.open("rb") as f:
                data = tomllib.load(f)
        except Exception:
            return {}, {}
        settings = data.get("settings") if isinstance(data.get("settings"), dict) else {}
        official = data.get("official") if isinstance(data.get("official"), dict) else {}
        brands: dict[str, list[str]] = {}
        for bname, doms in official.items():
            if isinstance(doms, list):
                brands[str(bname).lower()] = [str(d).lower() for d in doms]
        return settings, brands

    async def run(self, ctx: Ctx, deadline: Deadline) -> HarvesterResult:
        res = HarvesterResult(name="PhishTypoHarvester", target=self.target)
        if not bool(self.hcfg.get("enabled", True)):
            return res

        settings, brands = self._load_brands()
        if not bool(settings.get("enabled", True)) or not brands:
            return res

        state = self.load_state()
        checked_cache: dict[str, int] = state.setdefault("checked_mirrors", {})
        max_per_brand = int(settings.get("max_variants_per_brand", 28))
        dns_conc = int(settings.get("dns_concurrency", 24))
        tlds = [str(t) for t in (settings.get("default_tlds") or [".com", ".co.id", ".xyz"])]
        sites_per_run = int(self.hcfg.get("sites_per_run", 30))

        cand_to_brand: dict[str, str] = {}
        for brand_name, official_doms in brands.items():
            for off_dom in official_doms:
                for variant in generate_brand_permutations(off_dom, tlds, limit=max_per_brand):
                    safe_d = self.safe_domain(variant, ctx.allowlist)
                    if not safe_d or safe_d in ctx.known or safe_d in checked_cache:
                        continue
                    cand_to_brand.setdefault(safe_d, brand_name)

        all_cands = list(cand_to_brand.keys())[: sites_per_run * 4]
        if not all_cands:
            return res

        pf = Preflighter(self.cfg, allowlist=ctx.allowlist)
        pf_results = await pf.check_many(
            all_cands, concurrency=dns_conc, deadline=deadline.sub(25.0)
        )

        alive_cands: list[str] = []
        for dom, verdict in pf_results.items():
            checked_cache[dom] = int(ctx.ts)
            if verdict.proceed:
                alive_cands.append(dom)

        probed = 0
        for dom in alive_cands[:sites_per_run]:
            if deadline.expired(3.0):
                break
            probed += 1
            brand_name = cand_to_brand[dom]
            resp = await ctx.fetcher.get(
                f"https://{dom}/",
                stage="deep_probe",
                sticky_key=f"typo:{dom}",
                retries=0,
                deadline=deadline.sub(10.0),
            )
            if not resp.ok or not resp.text.strip():
                continue

            low_html = resp.text[:150_000].lower()
            has_brand = brand_name in low_html
            has_form = False
            try:
                tree = LexborHTMLParser(resp.text[:150_000])
                has_form = bool(tree.css_first("input[type='password' i], form input"))
                title_txt = norm_space(
                    tree.css_first("title").text() if tree.css_first("title") else ""
                )
            except Exception:
                title_txt = ""

            if has_brand or has_form:
                pts = 6 if (has_brand and has_form) else 4
                res.sightings.append(
                    Sighting(
                        domain=dom,
                        source=f"phish_typo:{brand_name}",
                        pts=pts,
                        note=f"mirip_{brand_name}:{title_txt[:40]}",
                        cat="phishing",
                        locale="ID/id",
                    )
                )

        # Jaga ukuran cache checked_mirrors agar tetap ringkas
        if len(checked_cache) > 5000:
            newest = sorted(checked_cache.items(), key=lambda x: x[1], reverse=True)[:2500]
            state["checked_mirrors"] = dict(newest)

        if not ctx.dry:
            self.save_state(state)

        res.stats = {
            "dns_checked": len(all_cands),
            "alive_probed": probed,
            "sightings": len(res.sightings),
        }
        return res
      

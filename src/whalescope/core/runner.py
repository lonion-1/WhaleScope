# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Orkestrator Utama WhaleScope (Lapisan Core — Python 3.14+):
- Menggerakkan alur lengkap 4 lapisan:
  1. Field: Preflighter -> DeepChaser (HybridFetcher + RedirectTracer + Click-Gates + Subpages)
  2. Translators: parse_page_zones (5-Zone DOM) -> MultiCategoryMatcher (Regex Multi-Bahasa)
  3. Core: Contrastive 4-Pillar Gatekeeper (decide_gate_verdict)
  4. Output: WhaleScopeStorage & BlocklistExporter
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any

from ..config_loader import WhaleScopeConfig
from ..field.chaser import ChaseReport, DeepChaser
from ..field.fetcher import HybridFetcher
from ..field.preflight import Preflighter
from ..field.ua_manager import UAManager
from ..output.exporter import BlocklistExporter
from ..output.storage import WhaleScopeStorage
from ..translators.dom_parser import parse_page_zones
from ..translators.matcher import MultiCategoryMatcher
from .gatekeeper import decide_gate_verdict, merge_page_zones
from .models import Deadline, GateVerdict, PageZones, PreflightVerdict, Sighting


@dataclass(slots=True)
class RunSummary:
    """Ringkasan hasil satu siklus eksekusi WhaleScope."""

    processed: int = 0
    accepted: int = 0
    review: int = 0
    veto_legal: int = 0
    rejected: int = 0
    dead: int = 0
    new_sightings: int = 0
    curated_counts: dict[str, int] = field(default_factory=dict)
    verdicts: list[GateVerdict] = field(default_factory=list)


class WhaleScopeRunner:
    """Mesin orkestrator utama pagar kedua WhaleScope."""

    def __init__(
        self,
        cfg: WhaleScopeConfig,
        *,
        storage: WhaleScopeStorage | None = None,
        exporter: BlocklistExporter | None = None,
        ua_manager: UAManager | None = None,
        fetcher: HybridFetcher | None = None,
        dry: bool = False,
    ) -> None:
        self.cfg = cfg
        self.dry = dry
        self.storage = storage or WhaleScopeStorage(cfg)
        self.exporter = exporter or BlocklistExporter(cfg, self.storage)
        self.ua = ua_manager or UAManager(cfg)
        self.fetcher = fetcher or HybridFetcher(cfg, self.ua, dry=dry)
        self.matcher = MultiCategoryMatcher(cfg)

    def _parse_zones_adapter(self, raw_html: str, final_url: str) -> PageZones:
        return parse_page_zones(raw_html, final_url, multi_tlds=self.cfg.multi_tlds)

    def _combine_chase_zones(self, report: ChaseReport) -> PageZones:
        if report.primary_zones is not None:
            combined = report.primary_zones
        elif report.pages:
            first_url, first_html = report.pages[0]
            combined = self._parse_zones_adapter(first_html, first_url)
        else:
            combined = PageZones(final_url=report.chain.final)

        if report.secondary_zones is not None:
            combined = merge_page_zones(combined, report.secondary_zones)
        else:
            # Gabungkan maksimal 1 halaman dalam tambahan yang berhasil diambil chaser
            for extra_url, extra_html in report.pages[1:2]:
                extra_zones = self._parse_zones_adapter(extra_html, extra_url)
                combined = merge_page_zones(combined, extra_zones)

        return combined

    async def inspect_candidate(
        self,
        raw_target: str,
        *,
        preflight: PreflightVerdict | None = None,
        hint_cat: str = "",
        hl: str | None = None,
        gl: str | None = None,
        allowlist: set[str] | None = None,
        deadline: Deadline | None = None,
    ) -> tuple[GateVerdict, list[Sighting]]:
        """Kejar dan nilai satu kandidat domain dari awal hingga keputusan Gatekeeper."""
        al = allowlist if allowlist is not None else self.storage.load_allowlist()
        pf_engine = Preflighter(self.cfg, allowlist=al)
        pf = preflight or await pf_engine.check(raw_target)

        if not pf.proceed:
            if pf.status == "allowlist":
                verdict = GateVerdict(
                    decision="VETO_LEGAL",
                    domain=pf.domain,
                    category=hint_cat or pf.hint_category,
                    legal_score=8,
                    legal_reasons=[pf.reason or "allowlist"],
                    reach="ok",
                )
            elif pf.status == "dead":
                verdict = GateVerdict(
                    decision="DEAD",
                    domain=pf.domain,
                    category=hint_cat or pf.hint_category,
                    reasons=[pf.reason or "dead"],
                    reach="gone",
                )
            else:
                verdict = GateVerdict(
                    decision="REVIEW",
                    domain=pf.domain,
                    category=hint_cat or pf.hint_category,
                    reasons=[pf.reason or "preflight_hold"],
                    reach="blocked",
                )
            return verdict, []

        eff_hint = hint_cat or pf.hint_category
        chaser = DeepChaser(
            self.cfg,
            fetcher=self.fetcher,
            ua_manager=self.ua,
            allowlist=al,
        )
        report = await chaser.chase(
            pf.domain,
            preflight=pf,
            hint_cat=eff_hint,
            hl=hl,
            gl=gl,
            deadline=deadline,
            parse_zones_fn=self._parse_zones_adapter,
        )

        if report.reach != "ok" or not report.pages:
            decision = "DEAD" if report.reach == "gone" else "REVIEW"
            verdict = GateVerdict(
                decision=decision,
                domain=report.domain,
                landing_url=report.chain.final,
                category=eff_hint,
                reasons=report.notes + ([report.chain.reason] if report.chain.reason else [report.reach]),
                chain_domains=report.chain.domains(),
                reach=report.reach,
            )
            return verdict, []

        zones = self._combine_chase_zones(report)
        match_res = self.matcher.match(report.domain, zones, hint_cat=eff_hint)
        chain_doms = report.chain.domains()
        chain_bonus = 2 if len(chain_doms) >= 2 else 0

        verdict = decide_gate_verdict(
            self.cfg,
            report.domain,
            zones,
            match_res,
            hint_cat=eff_hint,
            chain_domains=chain_doms,
            chain_bonus=chain_bonus,
            probed_url=report.probed_subpage,
            allowlist=al,
        )
        verdict.reach = report.reach

        # Kumpulkan domain baru yang ditemukan dari rantai redirect & banner outbound
        sightings: list[Sighting] = []
        if verdict.decision in ("ACCEPT", "REVIEW"):
            target_cat = verdict.category or eff_hint or "judol"
            seen_s: set[str] = {report.domain}
            for disc in report.discovered_domains + verdict.outbound_domains:
                if disc and disc not in seen_s and disc not in al:
                    seen_s.add(disc)
                    sightings.append(
                        Sighting(
                            domain=disc,
                            source=f"chase:{report.domain}",
                            pts=4 if verdict.decision == "ACCEPT" else 2,
                            note=f"terkait_{report.domain}",
                            cat=target_cat,
                            locale=verdict.locale,
                        )
                    )

        return verdict, sightings

    async def process_batch(
        self,
        candidates: list[dict[str, Any]],
        *,
        concurrency: int = 8,
        total_budget_sec: float = 180.0,
    ) -> RunSummary:
        """Proses batch kandidat dari antrean WhaleScout / Pool / Suspicious."""
        summary = RunSummary()
        if not candidates:
            if not self.dry:
                summary.curated_counts = self.exporter.export_all()
            return summary

        dl = Deadline(total_budget_sec)
        allowlist = self.storage.load_allowlist()
        known = self.storage.known_domains()
        pf_engine = Preflighter(self.cfg, allowlist=allowlist)

        raw_targets = [str(c.get("d") or "").strip() for c in candidates if c.get("d")]
        pf_map = await pf_engine.check_many(
            raw_targets, concurrency=max(8, concurrency * 2), deadline=dl.sub(30.0)
        )

        sem = asyncio.Semaphore(max(1, concurrency))
        per_item_budget = float(self.cfg.http.get("timeout_sec", 8.0)) * 5 + 8.0
        now_ts = time.time()

        async def _worker(item: dict[str, Any]) -> None:
            if dl.expired(2.0):
                return
            raw_d = str(item.get("d") or "").strip()
            hint_cat = str(item.get("cat") or "").strip()
            src_bucket = str(item.get("from_bucket") or "pool")
            locale_str = str(item.get("locale") or "")
            hl_val: str | None = None
            gl_val: str | None = None
            if "/" in locale_str:
                gl_part, hl_part = locale_str.split("/", 1)
                gl_val = gl_part.upper()
                hl_val = hl_part.lower()

            async with sem:
                verdict, sightings = await self.inspect_candidate(
                    raw_d,
                    preflight=pf_map.get(raw_d),
                    hint_cat=hint_cat,
                    hl=hl_val,
                    gl=gl_val,
                    allowlist=allowlist,
                    deadline=dl.sub(per_item_budget),
                )
                summary.processed += 1
                summary.verdicts.append(verdict)

                if verdict.decision == "ACCEPT":
                    summary.accepted += 1
                elif verdict.decision == "REVIEW":
                    summary.review += 1
                elif verdict.decision == "VETO_LEGAL":
                    summary.veto_legal += 1
                elif verdict.decision == "DEAD":
                    summary.dead += 1
                else:
                    summary.rejected += 1

                if not self.dry:
                    self.storage.commit_verdict(
                        verdict,
                        source_bucket=src_bucket,
                        source_cat=hint_cat,
                        ts=now_ts,
                    )
                    fresh_sightings = [s for s in sightings if s.domain not in known]
                    for fs in fresh_sightings:
                        known.add(fs.domain)
                    if fresh_sightings:
                        summary.new_sightings += self.storage.enqueue_sightings(
                            fresh_sightings, ts=now_ts
                        )

        await asyncio.gather(*(_worker(item) for item in candidates))

        if not self.dry:
            summary.curated_counts = self.exporter.export_all()
            self.exporter.write_run_summary(
                {
                    "ts": int(now_ts),
                    "processed": summary.processed,
                    "accepted": summary.accepted,
                    "review": summary.review,
                    "veto_legal": summary.veto_legal,
                    "rejected": summary.rejected,
                    "dead": summary.dead,
                    "new_sightings": summary.new_sightings,
                    "curated": summary.curated_counts,
                }
            )

        return summary
          

# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Tahap Akhir (Slow-Lane): Pemantau Certificate Transparency (crt.sh & sejenisnya — Python 3.14+).
- Dijalankan paling akhir setelah seluruh pengejaran aktif selesai agar latensi API CT
  tidak pernah menyita anggaran waktu pengejaran utama.
- Mendukung multi-provider dari config/ct_logs.toml (crt.sh JSON, CertSpotter JSON, dll.)
  serta pemisahan pola query per blok `# ===NEGARA/BAHASA===`.
"""

from __future__ import annotations

import asyncio
import json
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any

from ...core.models import Ctx, Deadline, HarvesterResult, Sighting
from ...text_utils import RE_DOMAIN
from .base import BaseHarvester


class CtLogsHarvester(BaseHarvester):
    """Pemantau pasif Certificate Transparency (crt.sh dan sejenisnya) untuk tahap akhir."""

    kind = "ct_logs"

    def __init__(self, cfg, storage) -> None:
        super().__init__(cfg, storage, target="ct_logs")

    @property
    def state_name(self) -> str:
        return "ct_logs_state"

    def _collect_queries(self) -> list[tuple[str, str, str, str]]:
        """Kumpulkan daftar (locale, hl, gl, pattern) dari config/ct_logs.toml."""
        q_root = self.cfg.ct_logs.get("queries")
        if not isinstance(q_root, dict):
            return []
        out: list[tuple[str, str, str, str]] = []
        for loc_key, sec in q_root.items():
            if not isinstance(sec, dict):
                continue
            hl = str(sec.get("hl") or "id").lower()
            gl = str(sec.get("gl") or "ID").upper()
            norm_loc = str(loc_key).replace("_", "/")
            for pat in sec.get("patterns") or []:
                s = str(pat).strip()
                if s:
                    out.append((norm_loc, hl, gl, s))
        return out

    @staticmethod
    def _parse_ct_payload(
        kind: str,
        raw_text: str,
        max_entries: int,
        max_age_days: int,
    ) -> list[str]:
        """Ekstrak nama domain dari respons JSON crt.sh atau CertSpotter."""
        try:
            payload = json.loads(raw_text)
        except json.JSONDecodeError:
            return []
        if not isinstance(payload, list):
            return []

        cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, max_age_days))
        names: list[str] = []

        for entry in payload[:max_entries]:
            if not isinstance(entry, dict):
                continue

            if kind == "certspotter_json":
                dns_list = entry.get("dns_names")
                if isinstance(dns_list, list):
                    for n in dns_list:
                        if isinstance(n, str):
                            names.append(n)
                continue

            # Standar crtsh_json
            raw_ts = str(entry.get("not_before") or entry.get("entry_timestamp") or "")
            if raw_ts:
                try:
                    dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    if dt < cutoff:
                        continue
                except ValueError:
                    pass

            for field_name in ("name_value", "common_name"):
                val = entry.get(field_name)
                if isinstance(val, str):
                    names.extend(val.splitlines())

        return names

    def _score_ct_domain(self, domain: str) -> tuple[int, str]:
        """Beri skor awal kandidat CT berdasarkan kecocokan domain_hints & mirror_patterns."""
        best_pts = 0
        best_cat = "judol"
        for cat_name, crule in self.cfg.categories.items():
            if not crule.enabled:
                continue
            pts = 0
            for lrule in crule.locales.values():
                if lrule.re_domain_hints.search(domain):
                    pts += 4
                if lrule.re_mirror_patterns.search(domain):
                    pts += 2
                if any(domain.endswith(tld) for tld in lrule.high_risk_tlds):
                    pts += 1
            if pts > best_pts:
                best_pts = pts
                best_cat = cat_name
        return best_pts, best_cat

    async def run(self, ctx: Ctx, deadline: Deadline) -> HarvesterResult:
        res = HarvesterResult(name="CtLogsHarvester", target="ct_logs")
        ct_meta = self.cfg.ct_logs.get("ct")
        if not isinstance(ct_meta, dict) or not bool(ct_meta.get("enabled", True)):
            return res

        providers_cfg = self.cfg.ct_logs.get("providers")
        if not isinstance(providers_cfg, dict):
            return res

        active_providers: list[tuple[str, str, str]] = []
        for pname, psec in providers_cfg.items():
            if isinstance(psec, dict) and bool(psec.get("enabled", False)):
                tpl = str(psec.get("url_template") or "").strip()
                kind = str(psec.get("kind") or "crtsh_json").strip()
                if tpl:
                    active_providers.append((str(pname), kind, tpl))

        queries = self._collect_queries()
        if not active_providers or not queries:
            return res

        state = self.load_state()
        cursor = int(state.get("cursor", 0))
        batch_size = max(1, int(ct_meta.get("batch_per_run", 4)))
        max_entries = int(ct_meta.get("max_entries_per_query", 300))
        max_age_days = int(ct_meta.get("max_age_days", 90))
        timeout_sec = float(ct_meta.get("timeout_sec", 35.0))
        min_interval = float(ct_meta.get("min_interval_sec", 2.0))
        min_score = int(ct_meta.get("min_candidate_score", 4))

        selected_queries: list[tuple[str, str, str, str]] = []
        for idx in range(min(batch_size, len(queries))):
            selected_queries.append(queries[(cursor + idx) % len(queries)])
        state["cursor"] = (cursor + len(selected_queries)) % len(queries)

        seen_doms: set[str] = set()
        queried_count = 0

        for pname, pkind, url_tpl in active_providers:
            for norm_loc, hl, gl, pattern in selected_queries:
                if deadline.expired(4.0):
                    break
                encoded_q = urllib.parse.quote(pattern, safe="")
                req_url = url_tpl.format(query=encoded_q)
                queried_count += 1

                resp = await ctx.fetcher.get(
                    req_url,
                    stage="ct_logs",
                    sticky_key=f"ct:{pname}",
                    hl=hl,
                    gl=gl,
                    timeout=timeout_sec,
                    retries=1,
                    max_bytes=1_500_000,
                    deadline=deadline.sub(timeout_sec + 2.0),
                    extra_headers={"Accept": "application/json,text/plain,*/*"},
                )
                if resp.ok and resp.text.strip():
                    raw_names = self._parse_ct_payload(
                        pkind, resp.text, max_entries, max_age_days
                    )
                    for raw_name in raw_names:
                        safe_d = self.safe_domain(raw_name, ctx.allowlist)
                        if (
                            not safe_d
                            or not RE_DOMAIN.match(safe_d)
                            or safe_d in seen_doms
                            or safe_d in ctx.known
                        ):
                            continue
                        pts, cat = self._score_ct_domain(safe_d)
                        if pts < min_score:
                            continue
                        seen_doms.add(safe_d)
                        res.sightings.append(
                            Sighting(
                                domain=safe_d,
                                source=f"ct_logs:{pname}",
                                pts=pts,
                                note=f"ct_pattern:{pattern}",
                                cat=cat,
                                locale=norm_loc,
                            )
                        )

                if not deadline.expired(min_interval + 1.0):
                    await asyncio.sleep(min_interval)

        if not ctx.dry:
            self.save_state(state)

        res.stats = {"queries_run": queried_count, "sightings": len(res.sightings)}
        return res
          

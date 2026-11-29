# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Multi-Category & Multi-Language Regex Matcher (Lapisan Translators — Python 3.14+):
- Menerima PageZones hasil pembedahan DOM dan mencocokkannya dengan seluruh aturan
  `config/categories/*.toml` (termasuk setiap varian `# ===NEGARA/BAHASA===`).
- Menggunakan deobfuscate() untuk membongkar leetspeak, homoglyph, spasi terpisah, & karakter tersembunyi.
- Menyetorkan MatchResult berisi skor mentah per kategori ke Contrastive 4-Pillar Gatekeeper.
"""

from __future__ import annotations

import urllib.parse

from ..config_loader import CategoryRule, LocaleCategoryRule, WhaleScopeConfig
from ..core.models import CategoryMatchDetail, MatchResult, PageZones
from ..text_utils import deobfuscate, is_subdomain_of, registrable_domain


class MultiCategoryMatcher:
    """Pencocok pola semantik, domain, tautan keluar, dan konteks negatif lintas bahasa."""

    def __init__(self, cfg: WhaleScopeConfig) -> None:
        self.cfg = cfg

    def _build_outbound_blob(self, domain: str, zones: PageZones) -> str:
        chunks: list[str] = []
        for out_url, anchor_ctx, _ in zones.outbound_links[:250]:
            out_host = (urllib.parse.urlparse(out_url).hostname or "").lower()
            out_dom = registrable_domain(out_host, self.cfg.multi_tlds)
            if not out_dom or out_dom == domain:
                continue
            if is_subdomain_of(out_dom, self.cfg.protected_domains):
                continue
            chunks.append(f"{out_dom} {anchor_ctx}")
        return " | ".join(chunks)[:12000]

    def _score_locale(
        self,
        domain: str,
        dom_variants: list[str],
        head_variants: list[str],
        body_variants: list[str],
        out_variants: list[str],
        lrule: LocaleCategoryRule,
    ) -> CategoryMatchDetail:
        detail = CategoryMatchDetail(category=lrule.category, locale=lrule.locale)

        # 1. Skor Domain & Mirror
        if any(lrule.re_domain_hints.search(v) for v in dom_variants):
            detail.domain_score += 3
            detail.reasons.append(f"{lrule.locale}:domain_hint")
        if any(lrule.re_mirror_patterns.search(v) for v in dom_variants):
            detail.domain_score += 2
            detail.reasons.append(f"{lrule.locale}:mirror_pattern")
        if any(domain.endswith(tld) for tld in lrule.high_risk_tlds):
            detail.domain_score += 1
            detail.reasons.append(f"{lrule.locale}:high_risk_tld")

        # 2. Skor Zona Kepala (Title + Meta + Head + CTA)
        head_strong: set[str] = set()
        head_medium: set[str] = set()
        head_weak: set[str] = set()
        for v in head_variants:
            head_strong.update(m.group(0).lower() for m in lrule.re_strong.finditer(v))
            head_medium.update(m.group(0).lower() for m in lrule.re_medium.finditer(v))
            head_weak.update(m.group(0).lower() for m in lrule.re_weak.finditer(v))

        detail.head_score = min(
            12,
            (len(head_strong) * 4) + (len(head_medium) * 2) + min(3, len(head_weak)),
        )

        # 3. Skor Zona Badan (Nav + Main + Form + Image Alt)
        body_strong: set[str] = set()
        body_medium: set[str] = set()
        body_weak: set[str] = set()
        neg_hits: set[str] = set()
        for v in body_variants:
            body_strong.update(m.group(0).lower() for m in lrule.re_strong.finditer(v))
            body_medium.update(m.group(0).lower() for m in lrule.re_medium.finditer(v))
            body_weak.update(m.group(0).lower() for m in lrule.re_weak.finditer(v))
            neg_hits.update(m.group(0).lower() for m in lrule.re_negative.finditer(v))

        detail.body_score = min(
            14,
            (len(body_strong) * 3) + (len(body_medium) * 2) + min(4, len(body_weak)),
        )

        # 4. Skor Ekosistem Tautan Keluar (cocok untuk sarang iklan seperti komik/film/warez)
        out_hits: set[str] = set()
        for v in out_variants:
            out_hits.update(m.group(0).lower() for m in lrule.re_strong.finditer(v))
            out_hits.update(m.group(0).lower() for m in lrule.re_medium.finditer(v))
            out_hits.update(m.group(0).lower() for m in lrule.re_ad_markers.finditer(v))
        detail.outbound_score = min(6, len(out_hits) * 2)

        # 5. Penalti Konteks Negatif (artikel berita, edukasi, peringatan hukum)
        detail.negative_hits = sorted(neg_hits)
        detail.negative_penalty = min(12, len(neg_hits) * 4)

        detail.strong_hits = sorted(head_strong | body_strong)
        detail.medium_hits = sorted(head_medium | body_medium)
        detail.weak_hits = sorted(head_weak | body_weak)

        total_raw = (
            detail.domain_score
            + detail.head_score
            + detail.body_score
            + detail.outbound_score
            - detail.negative_penalty
        )
        detail.raw_score = max(0, total_raw)

        if detail.strong_hits:
            detail.reasons.append(
                f"{lrule.locale}:strong({','.join(detail.strong_hits[:3])})"
            )
        if detail.medium_hits:
            detail.reasons.append(
                f"{lrule.locale}:medium({','.join(detail.medium_hits[:3])})"
            )
        if detail.outbound_score > 0:
            detail.reasons.append(f"{lrule.locale}:outbound(+{detail.outbound_score})")
        if detail.negative_penalty > 0:
            detail.reasons.append(f"{lrule.locale}:neg(-{detail.negative_penalty})")

        return detail

    def _evaluate_category(
        self,
        domain: str,
        dom_variants: list[str],
        head_variants: list[str],
        body_variants: list[str],
        out_variants: list[str],
        cat_rule: CategoryRule,
    ) -> CategoryMatchDetail:
        best_detail: CategoryMatchDetail | None = None
        for lrule in cat_rule.locales.values():
            cand = self._score_locale(
                domain,
                dom_variants,
                head_variants,
                body_variants,
                out_variants,
                lrule,
            )
            if best_detail is None or (
                cand.raw_score,
                len(cand.strong_hits),
                len(cand.medium_hits),
            ) > (
                best_detail.raw_score,
                len(best_detail.strong_hits),
                len(best_detail.medium_hits),
            ):
                best_detail = cand

        if best_detail is None:
            return CategoryMatchDetail(category=cat_rule.name)
        return best_detail

    def match(
        self,
        domain: str,
        zones: PageZones,
        *,
        hint_cat: str = "",
    ) -> MatchResult:
        """Terjemahkan PageZones menjadi MatchResult lintas seluruh kategori aktif."""
        clean_dom = (domain or "").strip().lower().removeprefix("www.")
        dom_variants = [clean_dom] + deobfuscate(clean_dom, 200)

        head_blob = f"{zones.head_text} {zones.cta_text}"
        body_blob = f"{zones.nav_text} {zones.main_text} {zones.form_text} {zones.img_alt_text}"
        out_blob = self._build_outbound_blob(clean_dom, zones)

        head_variants = deobfuscate(head_blob, 4000) or [head_blob.lower()]
        body_variants = deobfuscate(body_blob, 22000) or [body_blob.lower()]
        out_variants = deobfuscate(out_blob, 10000) if out_blob else []

        active_rules = [r for r in self.cfg.categories.values() if r.enabled]
        if not active_rules:
            active_rules = list(self.cfg.categories.values())

        result = MatchResult(domain=clean_dom)
        best_rank = (-1, -1, -1)

        for crule in active_rules:
            detail = self._evaluate_category(
                clean_dom,
                dom_variants,
                head_variants,
                body_variants,
                out_variants,
                crule,
            )
            result.by_category[crule.name] = detail

            # Beri sedikit prioritas tie-breaker bila cocok dengan petunjuk asal harvester
            hint_tie = 1 if (hint_cat and crule.name == hint_cat and detail.raw_score > 0) else 0
            rank = (detail.raw_score, len(detail.strong_hits), hint_tie)
            if rank > best_rank:
                best_rank = rank
                result.best_category = crule.name
                result.best_locale = detail.locale
                result.best_score = detail.raw_score
                result.reasons = list(detail.reasons)

        return result
  

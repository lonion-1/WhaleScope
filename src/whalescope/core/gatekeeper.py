# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Contrastive 4-Pillar Gatekeeper (Core-First — Python 3.14+):
- Menimbang Bukti Legal (entitas nyata, lembaga resmi, media, kampus, RS) vs Bukti Ilegal 4 Pilar.
- Menerima PageZones + MatchResult (dari lapisan Translators) dan menghasilkan GateVerdict final.
- Murni logika domain tanpa ketergantungan jaringan maupun penyimpanan.
"""

from __future__ import annotations

import re
import urllib.parse

from ..config_loader import CategoryRule, LocaleCategoryRule, WhaleScopeConfig
from ..text_utils import (
    deobfuscate,
    extract_safe_domain,
    is_subdomain_of,
    norm_space,
    registrable_domain,
)
from .models import (
    CategoryMatchDetail,
    CategoryScore,
    GateVerdict,
    LegalAssessment,
    MatchResult,
    PageZones,
)

RE_CORP_ENTITY = re.compile(
    r"©\s*(?:19|20)\d\d\s+[A-Z][\w&.,\- ]{2,45}|"
    r"\b(?:PT|CV|Tbk|Inc\.?|Ltd\.?|LLC|GmbH|Corp\.?|Sdn\.?\s*Bhd\.?|Pte\.?\s*Ltd\.?|RSUD|RSU)\b"
)
RE_PHONE_OR_ADDR = re.compile(
    r"(?:"
    r"(?:tel|telp|phone|fax|hotline|call\s*us)\s*[:.]?\s*\+?\d[\d\s\-().]{6,18}|"
    r"\b(?:1-800|0800|021|031|022|024|061|0274|0361)[-\s]?\d{3,4}[-\s]?\d{3,4}\b|"
    r"\b(?:jl\.|jalan)\s+[a-z0-9.\s]{4,35}(?:no\.|nomor|rt|rw|kota|kabupaten|jakarta|bandung|surabaya)"
    r")",
    re.IGNORECASE,
)


def merge_page_zones(primary: PageZones, secondary: PageZones) -> PageZones:
    """Gabungkan zona halaman utama dengan +1 halaman sampel hasil adaptive probe."""
    return PageZones(
        final_url=primary.final_url,
        title=primary.title or secondary.title,
        meta=norm_space(f"{primary.meta} {secondary.meta}")[:800],
        head_text=norm_space(f"{primary.head_text} {secondary.head_text}")[:1200],
        nav_text=norm_space(f"{primary.nav_text} {secondary.nav_text}")[:3500],
        main_text=norm_space(f"{primary.main_text} {secondary.main_text}")[:24000],
        footer_text=norm_space(f"{primary.footer_text} {secondary.footer_text}")[:4000],
        full_text=norm_space(f"{primary.full_text} {secondary.full_text}")[:30000],
        raw_html=primary.raw_html,
        jsonld_types=primary.jsonld_types | secondary.jsonld_types,
        nav_links=list(dict.fromkeys(primary.nav_links + secondary.nav_links)),
        internal_links=list(
            dict.fromkeys(primary.internal_links + secondary.internal_links)
        ),
        outbound_links=primary.outbound_links + secondary.outbound_links,
        iframes=list(dict.fromkeys(primary.iframes + secondary.iframes)),
        has_password_input=primary.has_password_input or secondary.has_password_input,
        form_text=norm_space(f"{primary.form_text} {secondary.form_text}")[:4000],
        script_markers=norm_space(
            f"{primary.script_markers} {secondary.script_markers}"
        )[:8000],
        cta_text=norm_space(f"{primary.cta_text} {secondary.cta_text}")[:1200],
        img_alt_text=norm_space(f"{primary.img_alt_text} {secondary.img_alt_text}")[:1000],
    )


def evaluate_legal(
    cfg: WhaleScopeConfig, domain: str, zones: PageZones
) -> LegalAssessment:
    """Hitung bukti bahwa situs ini merupakan entitas dunia nyata yang sah (Legal)."""
    lcfg = cfg.legal
    res = LegalAssessment()

    if any(domain.endswith(tld) for tld in lcfg.institutional_tlds):
        res.score += 8
        res.is_institutional_tld = True
        res.reasons.append("legal:institutional_tld")

    matched_ld = sorted(zones.jsonld_types & lcfg.jsonld_benign_types)
    if matched_ld:
        res.score += 4
        res.reasons.append(f"legal:jsonld({','.join(matched_ld[:3])})")

    full_low = zones.full_text.lower()
    news_hits = {
        m.group(0).lower() for m in lcfg.re_news_reporting.finditer(full_low)
    }
    if news_hits:
        res.has_passive_news_context = True
        res.score += min(4, len(news_hits) * 2)
        res.reasons.append(f"legal:news_context({len(news_hits)})")

    identity_blob = f"{zones.head_text} {zones.footer_text}".lower()
    benign_hits = {
        m.group(0).lower() for m in lcfg.re_benign_markers.finditer(identity_blob)
    }
    if len(benign_hits) >= 2:
        res.score += min(3, len(benign_hits))
        res.reasons.append(f"legal:benign_overlay({len(benign_hits)})")

    footer_and_tail = f"{zones.footer_text} {zones.main_text[-3000:]}"
    if RE_CORP_ENTITY.search(footer_and_tail):
        res.score += 2
        res.reasons.append("legal:corp_entity")
    if RE_PHONE_OR_ADDR.search(footer_and_tail):
        res.score += 2
        res.reasons.append("legal:physical_contact")

    nav_set = " ".join(zones.nav_links)
    for pname, prof in lcfg.profiles.items():
        if prof.official_domains and is_subdomain_of(domain, prof.official_domains):
            res.score += 8
            res.matched_profiles.append(pname)
            res.reasons.append(f"legal:official_domain({pname})")
            continue

        nav_matches = sum(1 for np in prof.nav_paths if np in nav_set)
        body_matches = len(
            {m.group(0).lower() for m in prof.re_body_markers.finditer(full_low)}
        )

        if (
            nav_matches >= 2
            or body_matches >= 2
            or (nav_matches >= 1 and body_matches >= 1)
        ):
            res.score += prof.weight
            res.matched_profiles.append(pname)
            res.reasons.append(
                f"legal:profile_{pname}(nav={nav_matches},body={body_matches})"
            )

    return res


def _select_locale_rule(
    cat_rule: CategoryRule, detail: CategoryMatchDetail | None
) -> LocaleCategoryRule:
    if detail and detail.locale in cat_rule.locales:
        return cat_rule.locales[detail.locale]
    if "GLOBAL/en" in cat_rule.locales:
        return cat_rule.locales["GLOBAL/en"]
    return next(iter(cat_rule.locales.values()))


def evaluate_category_pillars(
    cfg: WhaleScopeConfig,
    domain: str,
    zones: PageZones,
    legal: LegalAssessment,
    cat_rule: CategoryRule,
    match_detail: CategoryMatchDetail | None = None,
    *,
    hint_cat: str = "",
    chain_bonus: int = 0,
) -> CategoryScore:
    """Evaluasi 4 Pilar Ilegal untuk satu kategori dengan menggabungkan MatchResult + anatomi DOM."""
    lrule = _select_locale_rule(cat_rule, match_detail)
    cs = CategoryScore(category=cat_rule.name, locale=lrule.locale)
    dom_variants = [domain] + deobfuscate(domain, 200)

    # ── PILAR 1: Domain & Jejak Rantai Redirect (P1_DOMAIN) ──
    p1_pts = chain_bonus
    if chain_bonus > 0:
        cs.reasons.append(f"P1:chain_hit(+{chain_bonus})")
    if any(lrule.re_domain_hints.search(v) for v in dom_variants):
        p1_pts += 3
        cs.reasons.append("P1:domain_hint")
    if any(lrule.re_mirror_patterns.search(v) for v in dom_variants):
        p1_pts += 2
        cs.reasons.append("P1:mirror_pattern")
    if any(domain.endswith(tld) for tld in lrule.high_risk_tlds):
        p1_pts += 1
        cs.reasons.append("P1:high_risk_tld")
    if hint_cat == cat_rule.name and p1_pts > 0:
        p1_pts += 1
    if p1_pts >= 2:
        cs.pillars_hit.append("P1_DOMAIN")
        cs.illegal_score += min(6, p1_pts)

    # ── PILAR 2: Niat Semantik & Skor Regex Multi-Bahasa (P2_SEMANTIC) ──
    if not legal.has_passive_news_context:
        sem_pts = 0
        if match_detail is not None:
            sem_pts += match_detail.head_score + match_detail.body_score
            sem_pts -= match_detail.negative_penalty
            if match_detail.strong_hits:
                cs.reasons.append(
                    f"P2:strong({','.join(match_detail.strong_hits[:3])})"
                )
            if match_detail.medium_hits:
                cs.reasons.append(
                    f"P2:medium({','.join(match_detail.medium_hits[:3])})"
                )
        else:
            # Fallback langsung bila dipanggil tanpa MatchResult pra-hitung
            variants = deobfuscate(f"{zones.head_text} {zones.main_text}", 14000)
            s_hits: set[str] = set()
            m_hits: set[str] = set()
            for v in variants:
                s_hits.update(m.group(0).lower() for m in lrule.re_strong.finditer(v))
                m_hits.update(m.group(0).lower() for m in lrule.re_medium.finditer(v))
            sem_pts = (len(s_hits) * 3) + (len(m_hits) * 2)

        if sem_pts >= 3:
            cs.pillars_hit.append("P2_SEMANTIC")
            cs.illegal_score += min(8, sem_pts)

    # ── PILAR 3: Anatomi & Struktur Fungsional DOM (P3_ANATOMY) ──
    p3_pts = 0
    if zones.internal_links:
        matching_paths = sum(
            1
            for u in zones.internal_links[:200]
            if lrule.re_url_paths.search(urllib.parse.urlparse(u).path)
        )
        if matching_paths >= 2:
            p3_pts += 3
            cs.reasons.append(f"P3:url_paths({matching_paths})")
        elif matching_paths == 1:
            p3_pts += 1

    dom_blob = f"{zones.nav_text} {zones.main_text} {zones.form_text} {zones.cta_text}".lower()
    sig_hits = {m.group(0).lower() for m in lrule.re_dom_signatures.finditer(dom_blob)}
    if len(sig_hits) >= 2:
        p3_pts += min(4, len(sig_hits))
        cs.reasons.append(f"P3:dom_sigs({len(sig_hits)})")

    ext_iframes = [
        src
        for src in zones.iframes
        if registrable_domain(urllib.parse.urlparse(src).hostname or "", cfg.multi_tlds)
        not in ("", domain)
    ]
    if cat_rule.name in ("film", "porn", "sport", "anime") and ext_iframes:
        p3_pts += 2
        cs.reasons.append(f"P3:ext_iframe({len(ext_iframes)})")

    if cat_rule.name in ("phishing", "pinjol") and zones.has_password_input:
        p3_pts += 3
        cs.reasons.append("P3:password_form")

    if p3_pts >= 3:
        cs.pillars_hit.append("P3_ANATOMY")
        cs.illegal_score += min(6, p3_pts)

    # ── PILAR 4: Ekosistem Tautan Keluar & Jaringan Iklan (P4_ECOSYSTEM) ──
    p4_pts = 0
    total_links = len(zones.internal_links) + len(zones.outbound_links)
    if total_links >= 5:
        out_ratio = len(zones.outbound_links) / total_links
        if out_ratio >= lrule.outbound_ratio_threshold:
            p4_pts += 2
            cs.reasons.append(f"P4:out_ratio({out_ratio:.2f})")

    if match_detail and match_detail.outbound_score > 0:
        p4_pts += min(4, match_detail.outbound_score)
        cs.reasons.append(f"P4:matcher_out(+{match_detail.outbound_score})")

    banner_ads = 0
    suspect_out = 0
    for out_url, anchor_ctx, has_img in zones.outbound_links[:250]:
        out_dom = registrable_domain(
            urllib.parse.urlparse(out_url).hostname or "", cfg.multi_tlds
        )
        if not out_dom or is_subdomain_of(out_dom, cfg.protected_domains):
            continue
        blob_out = f"{out_dom} {anchor_ctx}".lower()
        if cfg.re_any_strong_domain.search(out_dom) or lrule.re_ad_markers.search(blob_out):
            suspect_out += 1
        if has_img and lrule.re_ad_markers.search(blob_out):
            banner_ads += 1

    if suspect_out >= 1:
        p4_pts += min(3, suspect_out + 1)
        cs.reasons.append(f"P4:suspect_out({suspect_out})")
    if banner_ads >= 1:
        p4_pts += 2
        cs.reasons.append(f"P4:banner_ads({banner_ads})")

    ad_blob = f"{zones.script_markers} {zones.img_alt_text} {zones.full_text[-4000:]}".lower()
    ad_hits = {m.group(0).lower() for m in lrule.re_ad_markers.finditer(ad_blob)}
    if ad_hits:
        p4_pts += min(2, len(ad_hits))
        cs.reasons.append(f"P4:ad_markers({len(ad_hits)})")

    if p4_pts >= 2:
        cs.pillars_hit.append("P4_ECOSYSTEM")
        cs.illegal_score += min(6, p4_pts)

    return cs


def pick_adaptive_probe_url(cfg: WhaleScopeConfig, zones: PageZones) -> str:
    """Pilih maksimal 1 tautan internal terbaik untuk uji lanjut bila halaman utama ambigu."""
    if not zones.internal_links:
        return ""

    for u in zones.internal_links:
        path = urllib.parse.urlparse(u).path
        if path and path != "/" and cfg.legal.re_action_path.search(path):
            return u

    for u in zones.internal_links:
        path = urllib.parse.urlparse(u).path.lower().rstrip("/")
        if any(path == ip or path.endswith(ip) for ip in cfg.legal.identity_paths):
            return u

    return ""


def _collect_outbound_domains(
    cfg: WhaleScopeConfig, domain: str, zones: PageZones, allowlist: set[str]
) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for out_url, _, _ in zones.outbound_links:
        d = extract_safe_domain(
            out_url,
            protected_domains=cfg.protected_domains,
            protected_suffixes=cfg.protected_suffixes,
            free_hosts=cfg.free_hosts,
            multi_tlds=cfg.multi_tlds,
            allowlist=allowlist,
        )
        if d and d != domain and d not in seen:
            seen.add(d)
            out.append(d)
            if len(out) >= 25:
                break
    return out


def decide_gate_verdict(
    cfg: WhaleScopeConfig,
    domain: str,
    landing_zones: PageZones,
    match_result: MatchResult | None = None,
    *,
    hint_cat: str = "",
    chain_domains: list[str] | None = None,
    chain_bonus: int = 0,
    secondary_zones: PageZones | None = None,
    probed_url: str = "",
    allowlist: set[str] | None = None,
) -> GateVerdict:
    """Jalankan keputusan akhir Contrastive 4-Pillar Gatekeeper."""
    zones = (
        merge_page_zones(landing_zones, secondary_zones)
        if secondary_zones is not None
        else landing_zones
    )
    legal = evaluate_legal(cfg, domain, zones)
    al = allowlist or set()
    out_doms = _collect_outbound_domains(cfg, domain, zones, al)
    c_doms = list(chain_domains or [])

    active_rules = [r for r in cfg.categories.values() if r.enabled]
    if not active_rules:
        active_rules = list(cfg.categories.values())

    best_cs: CategoryScore | None = None
    best_rule: CategoryRule | None = None

    for cat_rule in active_rules:
        detail = (
            match_result.by_category.get(cat_rule.name)
            if match_result is not None
            else None
        )
        cs = evaluate_category_pillars(
            cfg,
            domain,
            zones,
            legal,
            cat_rule,
            detail,
            hint_cat=hint_cat,
            chain_bonus=chain_bonus,
        )
        if best_cs is None or (len(cs.pillars_hit), cs.illegal_score) > (
            len(best_cs.pillars_hit),
            best_cs.illegal_score,
        ):
            best_cs = cs
            best_rule = cat_rule

    if best_cs is None or best_rule is None:
        return GateVerdict(
            decision="REJECT",
            domain=domain,
            landing_url=zones.final_url,
            legal_score=legal.score,
            legal_reasons=legal.reasons,
            probed_subpage=probed_url,
            outbound_domains=out_doms,
            chain_domains=c_doms,
            title=zones.title,
        )

    has_strong_anatomy = (
        "P3_ANATOMY" in best_cs.pillars_hit and best_cs.illegal_score >= 9
    )

    # 1. Veto entitas sah
    if legal.is_institutional_tld or (
        legal.score >= best_rule.veto_legal_threshold and not has_strong_anatomy
    ):
        return GateVerdict(
            decision="VETO_LEGAL",
            domain=domain,
            landing_url=zones.final_url,
            category=best_cs.category,
            locale=best_cs.locale,
            illegal_score=best_cs.illegal_score,
            legal_score=legal.score,
            pillars=best_cs.pillars_hit,
            reasons=best_cs.reasons,
            legal_reasons=legal.reasons,
            probed_subpage=probed_url,
            outbound_domains=out_doms,
            chain_domains=c_doms,
            title=zones.title,
        )

    # 2. Terkonfirmasi target
    if (
        len(best_cs.pillars_hit) >= best_rule.min_pillars
        and best_cs.illegal_score >= best_rule.min_illegal_score
        and (best_cs.illegal_score - legal.score) >= 3
    ):
        return GateVerdict(
            decision="ACCEPT",
            domain=domain,
            landing_url=zones.final_url,
            category=best_cs.category,
            locale=best_cs.locale,
            illegal_score=best_cs.illegal_score,
            legal_score=legal.score,
            pillars=best_cs.pillars_hit,
            reasons=best_cs.reasons,
            legal_reasons=legal.reasons,
            probed_subpage=probed_url,
            outbound_domains=out_doms,
            chain_domains=c_doms,
            title=zones.title,
        )

    # 3. Zona abu-abu (masuk Suspicious untuk pemeriksaan ulang)
    if (
        len(best_cs.pillars_hit) >= 2
        and best_cs.illegal_score >= 5
        and legal.score < best_rule.veto_legal_threshold
    ):
        return GateVerdict(
            decision="REVIEW",
            domain=domain,
            landing_url=zones.final_url,
            category=best_cs.category,
            locale=best_cs.locale,
            illegal_score=best_cs.illegal_score,
            legal_score=legal.score,
            pillars=best_cs.pillars_hit,
            reasons=best_cs.reasons,
            legal_reasons=legal.reasons,
            probed_subpage=probed_url,
            outbound_domains=out_doms,
            chain_domains=c_doms,
            title=zones.title,
        )

    # 4. Tidak terbukti sebagai target
    return GateVerdict(
        decision="REJECT",
        domain=domain,
        landing_url=zones.final_url,
        category=best_cs.category,
        locale=best_cs.locale,
        illegal_score=best_cs.illegal_score,
        legal_score=legal.score,
        pillars=best_cs.pillars_hit,
        reasons=best_cs.reasons,
        legal_reasons=legal.reasons,
        probed_subpage=probed_url,
        outbound_domains=out_doms,
        chain_domains=c_doms,
        title=zones.title,
    )


def needs_adaptive_probe(
    cfg: WhaleScopeConfig,
    domain: str,
    landing_zones: PageZones,
    match_result: MatchResult | None = None,
    *,
    hint_cat: str = "",
) -> str:
    """Tentukan apakah perlu mengambil +1 halaman internal bila halaman depan masih ambigu."""
    if not bool(cfg.chaser.get("adaptive_probe", True)):
        return ""
    initial = decide_gate_verdict(
        cfg, domain, landing_zones, match_result, hint_cat=hint_cat
    )
    if initial.decision in ("ACCEPT", "VETO_LEGAL"):
        return ""
    if len(initial.pillars) >= 1 or initial.illegal_score >= 3:
        return pick_adaptive_probe_url(cfg, landing_zones)
    return ""
      

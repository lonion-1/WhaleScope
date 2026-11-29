# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Kontrak Data Utama (Core-First Models) untuk seluruh lapisan WhaleScope.
Modul ini dilarang mengimpor lapisan field, translators, atau output agar bebas circular import.
"""

from __future__ import annotations

import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any


class Deadline:
    """Pengatur anggaran waktu monotonik agar setiap tahap berhenti tepat waktu."""

    def __init__(self, seconds: float) -> None:
        self.end = time.monotonic() + max(0.0, float(seconds))

    def left(self) -> float:
        return self.end - time.monotonic()

    def expired(self, margin: float = 0.0) -> bool:
        return self.left() <= margin

    def sub(self, seconds: float) -> Deadline:
        return Deadline(min(max(0.0, float(seconds)), max(0.0, self.left())))


@dataclass(slots=True)
class FetchResponse:
    """Hasil mentah satu permintaan HTTP dari lapisan Field (httpx / curl_cffi)."""

    ok: bool
    kind: str  # "ok" | "gone" | "blocked" | "transient" | "ssrf" | "skipped"
    status: int = 0
    url: str = ""
    text: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    engine: str = "httpx"  # "httpx" | "curl_cffi"
    ua_profile: str = ""
    retry_after: float = 0.0


@dataclass(slots=True)
class Hop:
    """Satu langkah perpindahan dalam rantai redirect."""

    url: str
    status: int
    via: str  # "http" | "header_refresh" | "meta" | "js" | "click_gate" | "end" | "error"
    engine: str = "httpx"


@dataclass(slots=True)
class Chain:
    """Rekam jejak lengkap penelusuran rantai redirect hingga titik akhir."""

    hops: list[Hop] = field(default_factory=list)
    final: str = ""
    final_status: int = 0
    final_body: str = ""
    reached: bool = False
    reason: str = ""
    discovered_urls: list[str] = field(default_factory=list)

    def domains(self) -> list[str]:
        """Daftar domain unik berurutan yang dilewati rantai tanpa duplikat bersebelahan."""
        seen_domains: list[str] = []
        for h in self.hops:
            host = urllib.parse.urlparse(h.url).hostname or ""
            clean = host.lower().removeprefix("www.")
            if clean and (not seen_domains or seen_domains[-1] != clean):
                seen_domains.append(clean)
        return seen_domains


@dataclass(slots=True)
class PreflightVerdict:
    """Keputusan filter cepat sebelum membuka koneksi jaringan."""

    proceed: bool
    domain: str
    status: str = ""  # "" | "allowlist" | "dead" | "suspicious" | "obvious_target"
    reason: str = ""
    resolved_ips: list[str] = field(default_factory=list)
    hint_category: str = ""


@dataclass(slots=True)
class PageZones:
    """Representasi struktural 5 zona halaman hasil pembedahan DOM."""

    final_url: str = ""
    title: str = ""
    meta: str = ""
    head_text: str = ""
    nav_text: str = ""
    main_text: str = ""
    footer_text: str = ""
    full_text: str = ""
    raw_html: str = ""
    jsonld_types: set[str] = field(default_factory=set)
    nav_links: list[str] = field(default_factory=list)
    internal_links: list[str] = field(default_factory=list)
    outbound_links: list[tuple[str, str, bool]] = field(default_factory=list)
    iframes: list[str] = field(default_factory=list)
    has_password_input: bool = False
    form_text: str = ""
    script_markers: str = ""
    cta_text: str = ""
    img_alt_text: str = ""


@dataclass(slots=True)
class CategoryMatchDetail:
    """Skor mentah hasil pencocokan regex multi-bahasa untuk satu kategori."""

    category: str
    locale: str = "GLOBAL/en"
    domain_score: int = 0
    head_score: int = 0
    body_score: int = 0
    outbound_score: int = 0
    negative_penalty: int = 0
    raw_score: int = 0
    strong_hits: list[str] = field(default_factory=list)
    medium_hits: list[str] = field(default_factory=list)
    weak_hits: list[str] = field(default_factory=list)
    negative_hits: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


@dataclass(slots=True)
class MatchResult:
    """Hasil terjemahan lapisan Translators (DOM + Regex) yang disetor ke Gatekeeper."""

    domain: str
    best_category: str = ""
    best_locale: str = "GLOBAL/en"
    best_score: int = 0
    by_category: dict[str, CategoryMatchDetail] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)


@dataclass(slots=True)
class LegalAssessment:
    """Hasil penilaian bukti sah (entitas dunia nyata / pemerintah / media resmi)."""

    score: int = 0
    is_institutional_tld: bool = False
    has_passive_news_context: bool = False
    matched_profiles: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


@dataclass(slots=True)
class CategoryScore:
    """Evaluasi 4 Pilar Ilegal untuk satu kategori kandidat."""

    category: str
    locale: str = "GLOBAL/en"
    pillars_hit: list[str] = field(default_factory=list)
    illegal_score: int = 0
    reasons: list[str] = field(default_factory=list)


@dataclass(slots=True)
class GateVerdict:
    """Vonis akhir Contrastive 4-Pillar Gatekeeper untuk satu domain."""

    decision: str  # "ACCEPT" | "VETO_LEGAL" | "REVIEW" | "REJECT" | "DEAD"
    domain: str
    landing_url: str = ""
    category: str = ""
    locale: str = "GLOBAL/en"
    illegal_score: int = 0
    legal_score: int = 0
    pillars: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    legal_reasons: list[str] = field(default_factory=list)
    probed_subpage: str = ""
    outbound_domains: list[str] = field(default_factory=list)
    chain_domains: list[str] = field(default_factory=list)
    title: str = ""
    reach: str = "ok"


@dataclass(slots=True)
class Sighting:
    """Temuan domain kandidat dari harvester atau rantai redirect."""

    domain: str
    source: str
    pts: int
    note: str = ""
    cat: str = "judol"
    locale: str = "GLOBAL/en"


@dataclass(slots=True)
class HarvesterResult:
    """Keluaran standar dari setiap modul harvester independen."""

    name: str
    target: str
    sightings: list[Sighting] = field(default_factory=list)
    proposals: list[tuple[str, str]] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)
    error: str = ""


@dataclass(slots=True)
class Ctx:
    """Konteks eksekusi bersama lintas modul dalam satu siklus run."""

    cfg: Any
    fetcher: Any
    ua_manager: Any
    known: set[str]
    allowlist: set[str]
    ts: float
    dry: bool = False
    landing: dict[str, str] = field(default_factory=dict)

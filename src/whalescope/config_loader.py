# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Loader Konfigurasi TOML WhaleScope (Python 3.14+):
- Memuat http.toml, safety.toml, legal.toml, ct_logs.toml, dan config/categories/*.toml.
- Mendukung pemisahan aturan per negara/bahasa menggunakan penanda `# ===NEGARA/BAHASA===`.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .text_utils import RE_DOMAIN, extract_safe_domain

NEVER_MATCH = re.compile(r"(?!x)x")
RE_LOCALE_MARKER = re.compile(
    r"^\s*#\s*===\s*([A-Za-z]{2,6})\s*/\s*([A-Za-z]{2,6})\s*===\s*$"
)
RE_CATEGORY_TABLE = re.compile(r"^\s*\[categories\.([a-zA-Z0-9_-]+)\]\s*$")


class ConfigError(Exception):
    """Kesalahan fatal saat memuat atau memvalidasi berkas TOML."""


@dataclass(slots=True)
class LegalProfile:
    name: str
    weight: int
    official_domains: set[str]
    nav_paths: tuple[str, ...]
    re_body_markers: re.Pattern[str]


@dataclass(slots=True)
class LegalConfig:
    institutional_tlds: tuple[str, ...]
    jsonld_benign_types: set[str]
    identity_paths: tuple[str, ...]
    re_action_path: re.Pattern[str]
    re_news_reporting: re.Pattern[str]
    re_benign_markers: re.Pattern[str]
    profiles: dict[str, LegalProfile]


@dataclass(slots=True)
class LocaleCategoryRule:
    """Aturan spesifik negara/bahasa di dalam satu target kategori."""

    category: str
    locale: str  # Contoh: "ID/id" atau "GLOBAL/en"
    country: str  # Contoh: "ID"
    language: str  # Contoh: "id"
    label: str
    re_strong: re.Pattern[str]
    re_medium: re.Pattern[str]
    re_weak: re.Pattern[str]
    re_negative: re.Pattern[str]
    re_domain_hints: re.Pattern[str]
    re_mirror_patterns: re.Pattern[str]
    re_url_paths: re.Pattern[str]
    re_dom_signatures: re.Pattern[str]
    re_ad_markers: re.Pattern[str]
    high_risk_tlds: tuple[str, ...]
    outbound_ratio_threshold: float
    min_score: int
    curate_score: int


@dataclass(slots=True)
class CategoryRule:
    """Konfigurasi lengkap satu target kategori beserta varian negara/bahasanya."""

    name: str
    enabled: bool
    label: str
    min_pillars: int
    min_illegal_score: int
    veto_legal_threshold: int
    locales: dict[str, LocaleCategoryRule] = field(default_factory=dict)
    harvester: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class WhaleScopeConfig:
    """Konfigurasi terkompilasi seluruh ekosistem WhaleScope."""

    root_dir: Path
    config_dir: Path
    data_dir: Path
    http: dict[str, Any]
    chaser: dict[str, Any]
    ssrf: dict[str, Any]
    breaker: dict[str, Any]
    ua: dict[str, Any]
    protected_domains: set[str]
    protected_suffixes: tuple[str, ...]
    multi_tlds: set[str]
    free_hosts: set[str]
    shorteners: set[str]
    sinkhole_ips: set[str]
    legal: LegalConfig
    ct_logs: dict[str, Any]
    categories: dict[str, CategoryRule]
    re_any_strong_domain: re.Pattern[str]
    warnings: list[str] = field(default_factory=list)


def _compile_regex_list(
    patterns: list[str] | tuple[str, ...],
    label: str,
    *,
    prefix: str = "",
    suffix: str = "",
) -> re.Pattern[str]:
    valid: list[str] = []
    for raw in patterns or ():
        s = str(raw).strip()
        if not s:
            continue
        try:
            re.compile(s, re.IGNORECASE)
        except re.error as exc:
            raise ConfigError(f"{label}: regex tidak valid {s!r} ({exc})") from exc
        valid.append(f"(?:{s})")
    if not valid:
        return NEVER_MATCH
    try:
        return re.compile(f"{prefix}(?:{'|'.join(valid)}){suffix}", re.IGNORECASE)
    except re.error as exc:
        raise ConfigError(f"{label}: kompilasi gabungan regex gagal ({exc})") from exc


def _compile_word_list(
    words: list[str] | tuple[str, ...],
    label: str,
    *,
    word_boundary: bool = False,
) -> re.Pattern[str]:
    parts: list[str] = []
    for raw in words or ():
        s = str(raw).strip().lower()
        if not s:
            continue
        esc = re.escape(s)
        if word_boundary:
            parts.append(rf"(?<!\w){esc}(?!\w)")
        else:
            parts.append(esc)
    return _compile_regex_list(parts, label)


def _load_toml_file(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as f:
            return tomllib.load(f)
    except FileNotFoundError as exc:
        raise ConfigError(f"Berkas konfigurasi tidak ditemukan: {path}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Format TOML rusak pada {path.name}: {exc}") from exc


def _preprocess_locale_toml(raw_text: str) -> str:
    """Ubah pembatas `# ===NEGARA/BAHASA===` menjadi sub-tabel TOML unik agar tidak bentrok."""
    current_locale: str | None = None
    out_lines: list[str] = []
    for line in raw_text.splitlines():
        m_loc = RE_LOCALE_MARKER.match(line)
        if m_loc:
            gl = m_loc.group(1).upper()
            hl = m_loc.group(2).lower()
            current_locale = f"{gl}/{hl}"
            out_lines.append(line)
            continue

        m_cat = RE_CATEGORY_TABLE.match(line)
        if m_cat and current_locale:
            target = m_cat.group(1)
            out_lines.append(f'[categories.{target}."{current_locale}"]')
            continue

        out_lines.append(line)
    return "\n".join(out_lines) + "\n"


def _parse_locale_rule(
    cat_name: str,
    locale_key: str,
    sec: dict[str, Any],
    base_sec: dict[str, Any] | None = None,
) -> LocaleCategoryRule:
    base = base_sec or {}
    if "/" in locale_key:
        gl_part, hl_part = locale_key.split("/", 1)
    elif "_" in locale_key:
        gl_part, hl_part = locale_key.split("_", 1)
    else:
        gl_part, hl_part = "GLOBAL", locale_key

    country = gl_part.upper()
    language = hl_part.lower()
    norm_locale = f"{country}/{language}"
    lab = f"{cat_name}[{norm_locale}]"

    def _merged_list(field_name: str) -> list[str]:
        return list(base.get(field_name, []) or []) + list(sec.get(field_name, []) or [])

    strong = _merged_list("strong")
    medium = _merged_list("medium")
    weak = _merged_list("weak")
    negative = _merged_list("negative")
    domain_hints = _merged_list("domain_hints")
    mirror_patterns = _merged_list("mirror_patterns")
    url_paths = _merged_list("url_paths")
    dom_signatures = _merged_list("dom_signatures")
    ad_markers = _merged_list("ad_markers")

    tlds_raw = _merged_list("high_risk_tlds")
    high_risk_tlds = tuple(
        (t if str(t).startswith(".") else f".{t}").lower() for t in tlds_raw if str(t).strip()
    )

    min_score = int(sec.get("min_score", base.get("min_score", 8)))
    curate_score = int(sec.get("curate_score", base.get("curate_score", min_score + 4)))

    return LocaleCategoryRule(
        category=cat_name,
        locale=norm_locale,
        country=country,
        language=language,
        label=str(sec.get("label", base.get("label", f"{cat_name} ({norm_locale})"))),
        re_strong=_compile_word_list(strong, f"{lab}.strong", word_boundary=False),
        re_medium=_compile_word_list(medium, f"{lab}.medium", word_boundary=False),
        re_weak=_compile_word_list(weak, f"{lab}.weak", word_boundary=True),
        re_negative=_compile_word_list(negative, f"{lab}.negative", word_boundary=False),
        re_domain_hints=_compile_word_list(domain_hints, f"{lab}.domain_hints", word_boundary=False),
        re_mirror_patterns=_compile_regex_list(mirror_patterns, f"{lab}.mirror_patterns"),
        re_url_paths=_compile_regex_list(url_paths, f"{lab}.url_paths"),
        re_dom_signatures=_compile_word_list(dom_signatures, f"{lab}.dom_signatures"),
        re_ad_markers=_compile_word_list(ad_markers, f"{lab}.ad_markers"),
        high_risk_tlds=high_risk_tlds,
        outbound_ratio_threshold=float(
            sec.get("outbound_ratio_threshold", base.get("outbound_ratio_threshold", 0.45))
        ),
        min_score=min_score,
        curate_score=curate_score,
    )


def _load_category_file(path: Path) -> CategoryRule:
    raw_text = path.read_text(encoding="utf-8")
    processed = _preprocess_locale_toml(raw_text)
    try:
        data = tomllib.loads(processed)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Format TOML rusak pada {path.name}: {exc}") from exc

    meta = data.get("meta")
    if not isinstance(meta, dict):
        raise ConfigError(f"{path.name}: tabel [meta] wajib ada")

    cats_block = data.get("categories")
    if not isinstance(cats_block, dict) or not cats_block:
        raise ConfigError(f"{path.name}: tabel [categories.<target>] wajib ada")

    cat_name = next(iter(cats_block.keys()))
    cat_body = cats_block[cat_name]
    if not isinstance(cat_body, dict):
        raise ConfigError(f"{path.name}: struktur [categories.{cat_name}] tidak valid")

    # Pisahkan kunci langsung (jika tidak memakai pembatas negara) vs sub-tabel locale
    direct_keys = {k: v for k, v in cat_body.items() if not isinstance(v, dict)}
    locale_tables = {k: v for k, v in cat_body.items() if isinstance(v, dict)}

    locales: dict[str, LocaleCategoryRule] = {}
    if locale_tables:
        for loc_key, loc_sec in locale_tables.items():
            rule = _parse_locale_rule(cat_name, loc_key, loc_sec, base_sec=direct_keys)
            locales[rule.locale] = rule
    else:
        rule = _parse_locale_rule(cat_name, "GLOBAL/en", direct_keys)
        locales[rule.locale] = rule

    harvester_cfg = data.get("harvester") if isinstance(data.get("harvester"), dict) else {}

    return CategoryRule(
        name=cat_name,
        enabled=bool(meta.get("enabled", True)),
        label=str(meta.get("label", cat_name)),
        min_pillars=int(meta.get("min_pillars", 2)),
        min_illegal_score=int(meta.get("min_illegal_score", 8)),
        veto_legal_threshold=int(meta.get("veto_legal_threshold", 5)),
        locales=locales,
        harvester=dict(harvester_cfg),
    )


def _load_legal_config(path: Path) -> LegalConfig:
    data = _load_toml_file(path)
    profiles: dict[str, LegalProfile] = {}
    for pname, psec in (data.get("profiles") or {}).items():
        if not isinstance(psec, dict):
            continue
        profiles[str(pname)] = LegalProfile(
            name=str(pname),
            weight=int(psec.get("weight", 3)),
            official_domains={str(d).lower() for d in (psec.get("official_domains") or [])},
            nav_paths=tuple(str(p).lower() for p in (psec.get("nav_paths") or [])),
            re_body_markers=_compile_word_list(
                psec.get("body_markers") or [], f"legal.profiles.{pname}.body_markers"
            ),
        )

    return LegalConfig(
        institutional_tlds=tuple(
            str(t).lower() for t in (data.get("institutional_tlds") or [])
        ),
        jsonld_benign_types={str(t) for t in (data.get("jsonld_benign_types") or [])},
        identity_paths=tuple(str(p).lower() for p in (data.get("identity_paths") or [])),
        re_action_path=_compile_regex_list(
            [data["action_path_regex"]] if data.get("action_path_regex") else [],
            "legal.action_path_regex",
        ),
        re_news_reporting=_compile_word_list(
            data.get("news_reporting_markers") or [], "legal.news_reporting_markers"
        ),
        re_benign_markers=_compile_word_list(
            data.get("benign_overlay_markers") or [], "legal.benign_overlay_markers"
        ),
        profiles=profiles,
    )


def load_config(root_dir: Path | None = None) -> WhaleScopeConfig:
    """Muat dan validasi seluruh konfigurasi WhaleScope dari direktori config/."""
    root = (root_dir or Path(__file__).resolve().parents[2]).resolve()
    cfg_dir = root / "config"
    data_dir = root / "data"

    http_raw = _load_toml_file(cfg_dir / "http.toml")
    safety_raw = _load_toml_file(cfg_dir / "safety.toml")
    legal_cfg = _load_legal_config(cfg_dir / "legal.toml")
    ct_raw = _load_toml_file(cfg_dir / "ct_logs.toml")

    cat_dir = cfg_dir / "categories"
    if not cat_dir.exists():
        raise ConfigError(f"Direktori kategori tidak ditemukan: {cat_dir}")

    categories: dict[str, CategoryRule] = {}
    all_domain_hints: list[str] = []
    for cat_file in sorted(cat_dir.glob("*.toml")):
        crule = _load_category_file(cat_file)
        categories[crule.name] = crule
        for lrule in crule.locales.values():
            if lrule.re_domain_hints is not NEVER_MATCH:
                all_domain_hints.append(lrule.re_domain_hints.pattern)

    if not categories:
        raise ConfigError("Tidak ada berkas kategori *.toml di config/categories/")

    protected_domains = {str(x).lower() for x in (safety_raw.get("protected_domains") or [])}
    shorteners = {str(x).lower() for x in (safety_raw.get("shorteners") or [])}
    protected_domains |= shorteners

    protected_suffixes = tuple(
        str(x).lower() for x in (safety_raw.get("protected_tld_suffixes") or [])
    )
    multi_tlds = {str(x).lower() for x in (safety_raw.get("multi_part_tlds") or [])}
    free_hosts = {str(x).lower() for x in (safety_raw.get("free_host_suffixes") or [])}
    sinkhole_ips = {str(x).lower() for x in (safety_raw.get("sinkhole_ips") or [])}

    # Tambahkan domain resmi dari profil legal ke daftar proteksi
    for prof in legal_cfg.profiles.values():
        for off_dom in prof.official_domains:
            if RE_DOMAIN.match(off_dom):
                protected_domains.add(off_dom)

    # Uji kewarasan pagar pengaman agar domain target uji tidak ikut terblokir
    for probe in ("slotgacor88-uji.com", "contoh-target-uji.net", "halaman-uji.co.id"):
        if (
            extract_safe_domain(
                probe,
                protected_domains=protected_domains,
                protected_suffixes=protected_suffixes,
                free_hosts=free_hosts,
                multi_tlds=multi_tlds,
            )
            is None
        ):
            raise ConfigError(
                f"Pagar pengaman terlalu luas: domain uji '{probe}' ikut terlindungi. Periksa safety.toml / legal.toml."
            )

    return WhaleScopeConfig(
        root_dir=root,
        config_dir=cfg_dir,
        data_dir=data_dir,
        http=dict(http_raw.get("HTTP") or {}),
        chaser=dict(http_raw.get("chaser") or {}),
        ssrf=dict(http_raw.get("ssrf") or {}),
        breaker=dict(http_raw.get("breaker") or {}),
        ua=dict(http_raw.get("UA") or {}),
        protected_domains=protected_domains,
        protected_suffixes=protected_suffixes,
        multi_tlds=multi_tlds,
        free_hosts=free_hosts,
        shorteners=shorteners,
        sinkhole_ips=sinkhole_ips,
        legal=legal_cfg,
        ct_logs=ct_raw,
        categories=categories,
        re_any_strong_domain=_compile_regex_list(all_domain_hints, "all_domain_hints"),
  )
  

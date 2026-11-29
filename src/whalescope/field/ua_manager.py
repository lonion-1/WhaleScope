# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Manajer Identitas Browser (UA Auto-Switch per Tahap), Sinkronisasi Sec-CH-UA, & Adaptive Jitter.
Membaca seluruh konfigurasi dari [UA], [HTTP], dan [chaser] di config/http.toml tanpa hardcode.
"""

from __future__ import annotations

import asyncio
import hashlib
import random
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass

from ..config_loader import WhaleScopeConfig
from ..core.models import Deadline


@dataclass(frozen=True, slots=True)
class UAProfile:
    """Satu profil identitas klien HTTP yang sinkron antara header dan TLS impersonation."""

    name: str
    user_agent: str
    impersonate: str = "chrome"
    sec_ch_ua: str = ""
    sec_ch_ua_mobile: str = ""
    sec_ch_ua_platform: str = ""


_FALLBACK_PROFILE = UAProfile(
    name="chrome_win",
    user_agent=(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
    ),
    impersonate="chrome",
    sec_ch_ua='"Chromium";v="134", "Not:A-Brand";v="24", "Google Chrome";v="134"',
    sec_ch_ua_mobile="?0",
    sec_ch_ua_platform='"Windows"',
)


class UAManager:
    """Pengatur rotasi User-Agent otomatis berdasarkan tahap eksekusi dan perhitungan jitter."""

    def __init__(self, cfg: WhaleScopeConfig) -> None:
        self.cfg = cfg
        self._lock = threading.Lock()
        self._rr_counters: dict[str, int] = {}
        self._sticky_cache: dict[str, UAProfile] = {}
        self._profiles: dict[str, UAProfile] = self._parse_profiles()
        self._stages: dict[str, dict] = dict(cfg.ua.get("stages") or {})

    def _parse_profiles(self) -> dict[str, UAProfile]:
        raw_profiles = self.cfg.ua.get("profiles") or {}
        parsed: dict[str, UAProfile] = {}
        for name, sec in raw_profiles.items():
            if not isinstance(sec, dict):
                continue
            ua_str = str(sec.get("user_agent") or "").strip()
            if not ua_str:
                continue
            parsed[str(name)] = UAProfile(
                name=str(name),
                user_agent=ua_str,
                impersonate=str(sec.get("impersonate") or "chrome").strip(),
                sec_ch_ua=str(sec.get("sec_ch_ua") or "").strip(),
                sec_ch_ua_mobile=str(sec.get("sec_ch_ua_mobile") or "").strip(),
                sec_ch_ua_platform=str(sec.get("sec_ch_ua_platform") or "").strip(),
            )
        if not parsed:
            parsed[_FALLBACK_PROFILE.name] = _FALLBACK_PROFILE
        return parsed

    def get_profile(self, name: str) -> UAProfile:
        """Ambil profil UA berdasarkan nama; kembali ke profil pertama bila tidak ditemukan."""
        if name in self._profiles:
            return self._profiles[name]
        return next(iter(self._profiles.values()))

    def select_profile(
        self,
        stage: str = "deep_probe",
        *,
        sticky_key: str | None = None,
        impersonate_hint: str | None = None,
    ) -> tuple[UAProfile, str]:
        """Pilih (UAProfile, recommended_tier) sesuai tahapan eksekusi.
        - `sticky_key`: menjaga UA tetap konsisten selama satu sesi rantai redirect.
        - `impersonate_hint`: menyelaraskan header UA dengan TLS fingerprint curl_cffi.
        """
        auto_switch = bool(self.cfg.ua.get("auto_switch", True))
        stage_cfg = self._stages.get(stage) if auto_switch else None
        if not isinstance(stage_cfg, dict):
            stage_cfg = self._stages.get("deep_probe") or {}

        tier = str(stage_cfg.get("tier") or self.cfg.http.get("engine_mode", "auto"))
        strategy = str(stage_cfg.get("strategy") or "rotate").lower()
        cand_names = [
            str(n) for n in (stage_cfg.get("profiles") or []) if str(n) in self._profiles
        ]
        if not cand_names:
            cand_names = list(self._profiles.keys())

        if impersonate_hint:
            matched = [
                n
                for n in cand_names
                if self._profiles[n].impersonate.lower() == impersonate_hint.lower()
            ]
            if not matched:
                matched = [
                    n
                    for n, p in self._profiles.items()
                    if p.impersonate.lower() == impersonate_hint.lower()
                ]
            if matched:
                cand_names = matched

        use_sticky = bool(sticky_key) and (
            strategy == "sticky" or bool(self.cfg.ua.get("sticky_per_chain", True))
        )
        if use_sticky and sticky_key:
            cache_id = f"{stage}:{impersonate_hint or ''}:{sticky_key}"
            with self._lock:
                cached = self._sticky_cache.get(cache_id)
                if cached is not None:
                    return cached, tier
                digest = hashlib.blake2b(sticky_key.encode("utf-8"), digest_size=4).digest()
                idx = int.from_bytes(digest, "big") % len(cand_names)
                chosen = self._profiles[cand_names[idx]]
                if len(self._sticky_cache) > 4096:
                    self._sticky_cache.clear()
                self._sticky_cache[cache_id] = chosen
                return chosen, tier

        with self._lock:
            cur = self._rr_counters.get(stage, 0)
            self._rr_counters[stage] = (cur + 1) % len(cand_names)
        chosen = self._profiles[cand_names[cur % len(cand_names)]]
        return chosen, tier

    def build_headers(
        self,
        profile: UAProfile,
        *,
        referer: str = "",
        hl: str | None = None,
        gl: str | None = None,
        accept: str | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> dict[str, str]:
        """Susun dictionary header HTTP yang konsisten dengan profil UA dan bahasa target."""
        eff_hl = (hl or str(self.cfg.http.get("default_hl", "id"))).strip().lower()
        eff_gl = (gl or str(self.cfg.http.get("default_gl", "ID"))).strip().upper()
        lang_fmt = str(
            self.cfg.http.get("accept_lang_fmt", "{hl}-{gl_upper},{hl};q=0.9,en;q=0.7")
        )
        accept_lang = lang_fmt.format(hl=eff_hl, gl_upper=eff_gl, gl=eff_gl.lower())
        accept_hdr = accept or str(
            self.cfg.http.get(
                "accept",
                "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            )
        )

        headers: dict[str, str] = {
            "User-Agent": profile.user_agent,
            "Accept": accept_hdr,
            "Accept-Language": accept_lang,
            "Upgrade-Insecure-Requests": "1",
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "cross-site" if referer else "none",
            "Sec-Fetch-User": "?1",
        }

        # Hanya kirim Client Hints (Sec-CH-UA*) untuk browser berbasis Chromium
        if profile.sec_ch_ua:
            headers["Sec-CH-UA"] = profile.sec_ch_ua
        if profile.sec_ch_ua_mobile:
            headers["Sec-CH-UA-Mobile"] = profile.sec_ch_ua_mobile
        if profile.sec_ch_ua_platform:
            headers["Sec-CH-UA-Platform"] = profile.sec_ch_ua_platform

        if referer:
            headers["Referer"] = referer

        if extra_headers:
            headers.update(extra_headers)

        return headers

    def compute_backoff_jitter(
        self, attempt: int = 0, *, retry_after: float = 0.0
    ) -> float:
        """Hitung waktu tunda retry/backoff dengan jitter dari parameter [HTTP] TOML."""
        base = float(self.cfg.http.get("backoff_base_sec", 1.2))
        jitter = float(self.cfg.http.get("backoff_jitter_sec", 1.3))
        if retry_after > 0:
            return min(retry_after + random.uniform(0.1, 0.6), 30.0)
        exp_delay = base * (2 ** max(0, attempt))
        return min(exp_delay + random.uniform(0.0, jitter), 30.0)

    def compute_deep_jitter(self) -> float:
        """Hitung jeda acak antar-halaman internal saat deep chasing agar tidak terdeteksi bot burst."""
        base = float(self.cfg.chaser.get("deep_sleep_base_sec", 1.0))
        jitter = float(self.cfg.chaser.get("deep_sleep_jitter_sec", 1.5))
        return max(0.0, base + random.uniform(0.0, jitter))

    async def sleep_backoff(
        self,
        attempt: int = 0,
        *,
        retry_after: float = 0.0,
        deadline: Deadline | None = None,
    ) -> float:
        """Tidur asinkron selama durasi backoff+jitter tanpa melampaui Deadline."""
        wait = self.compute_backoff_jitter(attempt, retry_after=retry_after)
        if deadline is not None:
            wait = min(wait, max(0.0, deadline.left()))
        if wait > 0:
            await asyncio.sleep(wait)
        return wait

    async def sleep_deep(self, deadline: Deadline | None = None) -> float:
        """Tidur asinkron antar-langkah penelusuran dalam situs."""
        wait = self.compute_deep_jitter()
        if deadline is not None:
            wait = min(wait, max(0.0, deadline.left()))
        if wait > 0:
            await asyncio.sleep(wait)
        return wait

    def sleep_deep_sync(self, deadline: Deadline | None = None) -> float:
        """Versi sinkron jeda antar-langkah penelusuran dalam situs."""
        wait = self.compute_deep_jitter()
        if deadline is not None:
            wait = min(wait, max(0.0, deadline.left()))
        if wait > 0:
            time.sleep(wait)
        return wait
  

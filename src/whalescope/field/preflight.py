# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Preflight Filter (Lapisan Field — Python 3.14+):
- Menyaring domain sebelum membuka koneksi HTTP (Allowlist, pagar pengaman, brand-typo, DNS, Sinkhole, & IP privat).
- Eksekusi batch menggunakan asyncio + asyncio.to_thread agar optimal di Python 3.14+ (termasuk 3.14t No-GIL).
"""

from __future__ import annotations

import asyncio
import difflib
import ipaddress
import socket
import tomllib
from pathlib import Path

from ..config_loader import WhaleScopeConfig
from ..core.models import Deadline, PreflightVerdict
from ..text_utils import (
    RE_DOMAIN,
    extract_safe_domain,
    is_subdomain_of,
    leet_variants,
)

_NX_ERRNOS = frozenset({socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5)})


def is_private_or_reserved_ip(ip_str: str) -> bool:
    """Periksa apakah alamat IP termasuk lokal, privat, CGNAT, multicast, atau IPv4-mapped IPv6."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def resolve_dns_sync(domain: str) -> tuple[str, list[str]]:
    """Resolusi DNS sinkron → ('ok' | 'nxdomain' | 'error', daftar_ip_unik)."""
    try:
        infos = socket.getaddrinfo(domain, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        if exc.errno in _NX_ERRNOS:
            return "nxdomain", []
        return "error", []
    except OSError:
        return "error", []

    ips: list[str] = []
    for info in infos[:8]:
        addr = info[4][0]
        if addr and addr not in ips:
            ips.append(addr)

    # Prioritaskan IPv4 di urutan awal agar lebih stabil pada runner tanpa rute IPv6
    ips.sort(key=lambda x: ":" in x)
    return ("ok" if ips else "nxdomain"), ips


class Preflighter:
    """Penyaring cepat sebelum domain diserahkan ke HybridFetcher & RedirectTracer."""

    def __init__(
        self,
        cfg: WhaleScopeConfig,
        allowlist: set[str] | None = None,
    ) -> None:
        self.cfg = cfg
        self.allowlist: set[str] = {d.lower() for d in (allowlist or set())}
        self._brands: dict[str, list[str]] = self._load_brands_map(cfg.config_dir)

    @staticmethod
    def _load_brands_map(config_dir: Path) -> dict[str, list[str]]:
        """Muat daftar domain merek resmi dari config/brands.toml jika tersedia."""
        bpath = config_dir / "brands.toml"
        if not bpath.exists():
            return {}
        try:
            with bpath.open("rb") as f:
                data = tomllib.load(f)
        except Exception:
            return {}
        official = data.get("official")
        if not isinstance(official, dict):
            return {}
        out: dict[str, list[str]] = {}
        for brand, doms in official.items():
            if isinstance(doms, list):
                valid = [str(d).lower() for d in doms if RE_DOMAIN.match(str(d).lower())]
                if valid:
                    out[str(brand)] = valid
        return out

    def _detect_hint_category(self, domain: str) -> str:
        """Cocokkan pola domain awal dengan kategori aktif untuk memberi petunjuk Gatekeeper."""
        variants = [domain] + leet_variants(domain)
        for cat_name, crule in self.cfg.categories.items():
            if not crule.enabled:
                continue
            for lrule in crule.locales.values():
                if any(lrule.re_domain_hints.search(v) for v in variants):
                    return cat_name
        return ""

    def _looks_like_brand_typo(self, domain: str) -> str:
        """Deteksi kemiripan tinggi (typosquatting) terhadap domain merek resmi."""
        if not self._brands:
            return ""
        label = domain.split(".", 1)[0]
        if len(label) < 4:
            return ""
        for brand, official_list in self._brands.items():
            for off in official_list:
                if domain == off or domain.endswith("." + off):
                    return ""
                olab = off.split(".", 1)[0]
                if len(olab) >= 4 and difflib.SequenceMatcher(None, label, olab).ratio() >= 0.80:
                    return brand
        return ""

    def check_sync(self, raw_target: str) -> PreflightVerdict:
        """Evaluasi preflight satu domain/URL secara sinkron."""
        raw = (raw_target or "").strip()
        if not raw:
            return PreflightVerdict(
                proceed=False, domain="", status="dead", reason="input_kosong"
            )

        safe_dom = extract_safe_domain(
            raw,
            protected_domains=self.cfg.protected_domains,
            protected_suffixes=self.cfg.protected_suffixes,
            free_hosts=self.cfg.free_hosts,
            multi_tlds=self.cfg.multi_tlds,
            allowlist=self.allowlist,
        )
        if not safe_dom:
            low_host = raw.lower().removeprefix("www.")
            if is_subdomain_of(low_host, self.cfg.protected_domains | self.allowlist) or low_host.endswith(
                self.cfg.protected_suffixes
            ):
                return PreflightVerdict(
                    proceed=False,
                    domain=low_host,
                    status="allowlist",
                    reason="dilindungi/allowlist",
                )
            return PreflightVerdict(
                proceed=False,
                domain=low_host,
                status="dead",
                reason="domain_tidak_valid",
            )

        hint_cat = self._detect_hint_category(safe_dom)
        status = "obvious_target" if hint_cat else ""
        reason = f"domain_hint:{hint_cat}" if hint_cat else ""

        typo_brand = self._looks_like_brand_typo(safe_dom)
        if typo_brand:
            hint_cat = hint_cat or "phishing"
            status = "obvious_target"
            reason = f"brand_typo:{typo_brand}"

        dns_status, ips = resolve_dns_sync(safe_dom)
        if dns_status == "nxdomain":
            return PreflightVerdict(
                proceed=False,
                domain=safe_dom,
                status="dead",
                reason="DNS NXDOMAIN",
                hint_category=hint_cat,
            )
        if dns_status != "ok":
            return PreflightVerdict(
                proceed=False,
                domain=safe_dom,
                status="suspicious",
                reason="DNS timeout/SERVFAIL",
                hint_category=hint_cat,
            )

        ip_set = {ip.lower() for ip in ips}
        if ip_set & self.cfg.sinkhole_ips:
            return PreflightVerdict(
                proceed=False,
                domain=safe_dom,
                status="dead",
                reason="Sinkhole IP",
                resolved_ips=ips,
                hint_category=hint_cat,
            )

        if bool(self.cfg.ssrf.get("block_private_ips", True)) and any(
            is_private_or_reserved_ip(ip) for ip in ips
        ):
            return PreflightVerdict(
                proceed=False,
                domain=safe_dom,
                status="suspicious",
                reason="ssrf_blocked",
                resolved_ips=ips,
                hint_category=hint_cat,
            )

        return PreflightVerdict(
            proceed=True,
            domain=safe_dom,
            status=status,
            reason=reason,
            resolved_ips=ips,
            hint_category=hint_cat,
        )

    async def check(self, raw_target: str) -> PreflightVerdict:
        """Jalankan evaluasi preflight secara asinkron tanpa memblokir event loop."""
        return await asyncio.to_thread(self.check_sync, raw_target)

    async def check_many(
        self,
        targets: list[str],
        *,
        concurrency: int = 32,
        deadline: Deadline | None = None,
    ) -> dict[str, PreflightVerdict]:
        """Evaluasi daftar domain secara paralel menggunakan asyncio + worker threads."""
        results: dict[str, PreflightVerdict] = {}
        if not targets:
            return results

        sem = asyncio.Semaphore(max(1, concurrency))

        async def _worker(item: str) -> None:
            if deadline is not None and deadline.expired(1.0):
                results[item] = PreflightVerdict(
                    proceed=False,
                    domain=item,
                    status="suspicious",
                    reason="deadline_expired",
                )
                return
            async with sem:
                results[item] = await self.check(item)

        await asyncio.gather(*(_worker(t) for t in targets))
        return results
                  

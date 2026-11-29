# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exporter Daftar Blokir Curated (Lapisan Output — Python 3.14+):
- Menghasilkan berkas blocklist bersih `data/Curated/<target>.txt` (sintaks AdGuard/DNS `||domain^`)
  hanya dari domain berstatus `verified = True` dan `decision = "ACCEPT"`.
- Memastikan seluruh domain di Allowlist.txt dan protected_domains selalu dikecualikan.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..config_loader import WhaleScopeConfig
from ..text_utils import RE_DOMAIN, is_subdomain_of
from .storage import WhaleScopeStorage


class BlocklistExporter:
    """Generator berkas Curated/<target>.txt dan laporan ringkasan eksekusi."""

    def __init__(self, cfg: WhaleScopeConfig, storage: WhaleScopeStorage) -> None:
        self.cfg = cfg
        self.storage = storage

    def export_target(self, target: str) -> tuple[Path, int]:
        """Ekspor satu target kategori ke data/Curated/<target>.txt."""
        allowlist = self.storage.load_allowlist()
        guard = self.cfg.protected_domains | allowlist
        records = self.storage.read_bucket("pool", target)

        crule = self.cfg.categories.get(target)
        min_curate = crule.min_illegal_score if crule else 7
        label = crule.label if crule else target

        verified_domains: set[str] = set()
        for rec in records:
            if rec.get("verified") is not True:
                continue
            if str(rec.get("decision") or "ACCEPT") != "ACCEPT":
                continue
            score = int(rec.get("s") or 0)
            if score < min_curate:
                continue
            dom = str(rec.get("d") or "").strip().lower().removeprefix("www.")
            if not RE_DOMAIN.match(dom):
                continue
            if dom.endswith(self.cfg.protected_suffixes) or is_subdomain_of(dom, guard):
                continue
            verified_domains.add(dom)

        sorted_doms = sorted(verified_domains)
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        header = [
            f"! Title: WhaleScope Curated Blocklist — {label} ({target})",
            f"! Updated: {now_iso}",
            f"! Total Entries: {len(sorted_doms)}",
            "! Format: AdGuard / DNS Domain Rule (||domain^)",
            "!",
        ]
        body = [f"||{d}^" for d in sorted_doms]
        out_path = self.storage.curated_dir / f"{target}.txt"
        self.storage._atomic_write_text(out_path, "\n".join(header + body) + "\n")
        return out_path, len(sorted_doms)

    def export_all(self) -> dict[str, int]:
        """Ekspor seluruh target aktif sekaligus gabungan Curated/all_targets.txt."""
        targets: set[str] = set(self.cfg.categories.keys())
        for pfile in self.storage.pool_dir.glob("*.jsonl"):
            targets.add(pfile.stem)

        counts: dict[str, int] = {}
        all_combined: set[str] = set()

        for target in sorted(targets):
            if target == "all_targets":
                continue
            out_path, count = self.export_target(target)
            counts[target] = count
            if out_path.exists():
                for ln in out_path.read_text(encoding="utf-8").splitlines():
                    if ln.startswith("||") and ln.endswith("^"):
                        all_combined.add(ln[2:-1])

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        combined_header = [
            "! Title: WhaleScope Curated Blocklist — Gabungan Semua Target",
            f"! Updated: {now_iso}",
            f"! Total Entries: {len(all_combined)}",
            "!",
        ]
        combined_body = [f"||{d}^" for d in sorted(all_combined)]
        combined_path = self.storage.curated_dir / "all_targets.txt"
        self.storage._atomic_write_text(
            combined_path, "\n".join(combined_header + combined_body) + "\n"
        )
        counts["all_targets"] = len(all_combined)
        return counts

    def write_run_summary(self, summary: dict[str, Any]) -> None:
        """Simpan ringkasan metrik eksekusi terakhir ke data/state/last_run_report.json."""
        self.storage.save_state("last_run_report.json", summary)
                      

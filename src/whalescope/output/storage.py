# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Manajemen Penyimpanan Atomik WhaleScope (Lapisan Output — Python 3.14+):
- Mengelola data/Allowlist.txt, data/Pool/<target>.jsonl, data/Suspicious/<target>.jsonl,
  data/Archive/<target>.jsonl.gz, dan data/state/<name>.json.
- Menggunakan penulisan atomik (temp file + os.replace) dengan penguncian thread-safe
  agar aman pada Python 3.14t (No-GIL).
"""

from __future__ import annotations

import gzip
import json
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from ..config_loader import WhaleScopeConfig
from ..core.models import GateVerdict, Sighting
from ..text_utils import RE_DOMAIN


class WhaleScopeStorage:
    """Lapisan persistensi disk untuk antrean, karantina Suspicious, arsip, & state JSON."""

    def __init__(self, cfg: WhaleScopeConfig) -> None:
        self.cfg = cfg
        self.data_dir = cfg.data_dir
        self.pool_dir = self.data_dir / "Pool"
        self.suspicious_dir = self.data_dir / "Suspicious"
        self.archive_dir = self.data_dir / "Archive"
        self.curated_dir = self.data_dir / "Curated"
        self.state_dir = self.data_dir / "state"
        self.allowlist_path = self.data_dir / "Allowlist.txt"
        self._lock = threading.Lock()
        self.ensure_dirs()

    def ensure_dirs(self) -> None:
        """Pastikan seluruh direktori kerja output tersedia."""
        for folder in (
            self.data_dir,
            self.pool_dir,
            self.suspicious_dir,
            self.archive_dir,
            self.curated_dir,
            self.state_dir,
        ):
            folder.mkdir(parents=True, exist_ok=True)
        if not self.allowlist_path.exists():
            self._atomic_write_text(
                self.allowlist_path,
                "# Daftar Domain Sah (Allowlist) WhaleScope — satu domain per baris\n",
            )

    @staticmethod
    def _atomic_write_text(target: Path, content: str) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                f.write(content)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, target)
        except BaseException:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def load_state(self, name: str, default: dict[str, Any] | None = None) -> dict[str, Any]:
        """Muat berkas JSON state dari data/state/<name>.json secara aman."""
        safe_name = name if name.endswith(".json") else f"{name}.json"
        path = self.state_dir / safe_name
        with self._lock:
            if not path.exists():
                return dict(default or {})
            try:
                raw = path.read_text(encoding="utf-8")
                loaded = json.loads(raw)
                return loaded if isinstance(loaded, dict) else dict(default or {})
            except Exception:
                return dict(default or {})

    def save_state(self, name: str, payload: dict[str, Any]) -> None:
        """Simpan berkas JSON state secara atomik."""
        safe_name = name if name.endswith(".json") else f"{name}.json"
        path = self.state_dir / safe_name
        serialized = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        with self._lock:
            self._atomic_write_text(path, serialized)

    def load_allowlist(self) -> set[str]:
        """Baca seluruh domain sah dari data/Allowlist.txt."""
        with self._lock:
            if not self.allowlist_path.exists():
                return set()
            out: set[str] = set()
            for line in self.allowlist_path.read_text(encoding="utf-8").splitlines():
                clean = line.split("#", 1)[0].strip().lower().removeprefix("www.")
                if RE_DOMAIN.match(clean):
                    out.add(clean)
            return out

    def add_to_allowlist(self, domains: list[str] | set[str], reason: str = "") -> int:
        """Tambahkan domain legal terverifikasi ke data/Allowlist.txt tanpa duplikat."""
        clean_new = sorted(
            {
                d.strip().lower().removeprefix("www.")
                for d in domains
                if RE_DOMAIN.match(d.strip().lower().removeprefix("www."))
            }
        )
        if not clean_new:
            return 0

        with self._lock:
            existing: set[str] = set()
            lines: list[str] = []
            if self.allowlist_path.exists():
                lines = self.allowlist_path.read_text(encoding="utf-8").splitlines()
                for ln in lines:
                    dom = ln.split("#", 1)[0].strip().lower().removeprefix("www.")
                    if dom:
                        existing.add(dom)

            added = 0
            note = f"  # {reason}" if reason else ""
            for d in clean_new:
                if d not in existing:
                    existing.add(d)
                    lines.append(f"{d}{note}")
                    added += 1

            if added > 0:
                self._atomic_write_text(
                    self.allowlist_path, "\n".join(lines).rstrip() + "\n"
                )
            return added

    def _read_jsonl_unlocked(self, path: Path) -> list[dict[str, Any]]:
        if not path.exists():
            return []
        records: list[dict[str, Any]] = []
        for line in path.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            try:
                obj = json.loads(s)
                if isinstance(obj, dict) and obj.get("d"):
                    records.append(obj)
            except json.JSONDecodeError:
                if RE_DOMAIN.match(s.lower()):
                    records.append({"d": s.lower()})
        return records

    def _write_jsonl_unlocked(self, path: Path, records: list[dict[str, Any]]) -> None:
        if not records:
            self._atomic_write_text(path, "")
            return
        lines = [json.dumps(rec, ensure_ascii=False, separators=(",", ":")) for rec in records]
        self._atomic_write_text(path, "\n".join(lines) + "\n")

    def read_bucket(self, bucket: str, target: str) -> list[dict[str, Any]]:
        """Baca catatan JSONL dari Pool/<target>.jsonl atau Suspicious/<target>.jsonl."""
        base_dir = self.pool_dir if bucket == "pool" else self.suspicious_dir
        path = base_dir / f"{target}.jsonl"
        with self._lock:
            return self._read_jsonl_unlocked(path)

    def upsert_bucket(
        self, bucket: str, target: str, entries: list[dict[str, Any]]
    ) -> int:
        """Gabungkan atau perbarui catatan berdasarkan kunci domain `d` secara atomik."""
        if not entries:
            return 0
        base_dir = self.pool_dir if bucket == "pool" else self.suspicious_dir
        path = base_dir / f"{target}.jsonl"

        with self._lock:
            existing = self._read_jsonl_unlocked(path)
            by_dom: dict[str, dict[str, Any]] = {
                str(r["d"]).lower(): r for r in existing if r.get("d")
            }
            changed = 0
            for item in entries:
                dom = str(item.get("d") or "").strip().lower()
                if not dom:
                    continue
                prev = by_dom.get(dom)
                if prev is None:
                    by_dom[dom] = dict(item)
                    changed += 1
                else:
                    merged = {**prev, **item}
                    if merged != prev:
                        by_dom[dom] = merged
                        changed += 1

            if changed > 0:
                ordered = sorted(by_dom.values(), key=lambda x: str(x.get("d", "")))
                self._write_jsonl_unlocked(path, ordered)
            return changed

    def remove_from_bucket(
        self, bucket: str, target: str, domains: set[str]
    ) -> int:
        """Hapus domain tertentu dari Pool atau Suspicious setelah diputuskan atau diarsipkan."""
        if not domains:
            return 0
        clean_targets = {d.lower() for d in domains}
        base_dir = self.pool_dir if bucket == "pool" else self.suspicious_dir
        path = base_dir / f"{target}.jsonl"

        with self._lock:
            existing = self._read_jsonl_unlocked(path)
            if not existing:
                return 0
            kept = [r for r in existing if str(r.get("d", "")).lower() not in clean_targets]
            removed = len(existing) - len(kept)
            if removed > 0:
                self._write_jsonl_unlocked(path, kept)
            return removed

    def archive_records(self, target: str, entries: list[dict[str, Any]]) -> int:
        """Simpan domain yang ditolak/mati/veto ke data/Archive/<target>.jsonl.gz."""
        if not entries:
            return 0
        path = self.archive_dir / f"{target}.jsonl.gz"
        with self._lock:
            existing: dict[str, dict[str, Any]] = {}
            if path.exists():
                try:
                    with gzip.open(path, "rt", encoding="utf-8") as gz:
                        for line in gz:
                            s = line.strip()
                            if not s:
                                continue
                            obj = json.loads(s)
                            if isinstance(obj, dict) and obj.get("d"):
                                existing[str(obj["d"]).lower()] = obj
                except Exception:
                    existing = {}

            for item in entries:
                dom = str(item.get("d") or "").strip().lower()
                if dom:
                    existing[dom] = dict(item)

            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
            )
            tmp_path = Path(tmp_name)
            try:
                os.close(fd)
                with gzip.open(tmp_path, "wt", encoding="utf-8", compresslevel=6) as gz_out:
                    for rec in sorted(existing.values(), key=lambda x: str(x.get("d", ""))):
                        gz_out.write(
                            json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n"
                        )
                os.replace(tmp_path, path)
            except BaseException:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
            return len(entries)

    def load_intake_queue(
        self,
        *,
        target_filter: str = "",
        include_suspicious: bool = False,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """Ambil daftar kandidat domain yang belum terverifikasi dari Pool/ (dan Suspicious/ opsional)."""
        queue: list[dict[str, Any]] = []
        seen: set[str] = set()

        pool_files = (
            [self.pool_dir / f"{target_filter}.jsonl"]
            if target_filter
            else sorted(self.pool_dir.glob("*.jsonl"))
        )
        for pfile in pool_files:
            cat_name = pfile.stem
            for rec in self.read_bucket("pool", cat_name):
                if rec.get("verified") is True:
                    continue
                dom = str(rec.get("d") or "").strip().lower()
                if dom and dom not in seen:
                    seen.add(dom)
                    queue.append(
                        {
                            "d": dom,
                            "cat": str(rec.get("cat") or cat_name),
                            "s": int(rec.get("s") or 0),
                            "src": str(rec.get("src") or "whalescout"),
                            "locale": str(rec.get("locale") or ""),
                            "from_bucket": "pool",
                        }
                    )
                    if len(queue) >= limit:
                        return queue

        if include_suspicious and len(queue) < limit:
            susp_files = (
                [self.suspicious_dir / f"{target_filter}.jsonl"]
                if target_filter
                else sorted(self.suspicious_dir.glob("*.jsonl"))
            )
            for sfile in susp_files:
                cat_name = sfile.stem
                for rec in self.read_bucket("suspicious", cat_name):
                    dom = str(rec.get("d") or "").strip().lower()
                    if dom and dom not in seen:
                        seen.add(dom)
                        queue.append(
                            {
                                "d": dom,
                                "cat": str(rec.get("cat") or cat_name),
                                "s": int(rec.get("s") or 0),
                                "src": str(rec.get("src") or "suspicious_reaudit"),
                                "locale": str(rec.get("locale") or ""),
                                "from_bucket": "suspicious",
                            }
                        )
                        if len(queue) >= limit:
                            return queue

        return queue

    def enqueue_sightings(self, sightings: list[Sighting], ts: float | None = None) -> int:
        """Masukkan temuan baru dari harvester atau redirect chain ke Pool/<target>.jsonl."""
        if not sightings:
            return 0
        now = int(ts if ts is not None else time.time())
        by_cat: dict[str, list[dict[str, Any]]] = {}
        for s in sightings:
            cat = s.cat or "judol"
            by_cat.setdefault(cat, []).append(
                {
                    "d": s.domain.lower(),
                    "cat": cat,
                    "s": int(s.pts),
                    "src": s.source,
                    "note": s.note,
                    "locale": s.locale,
                    "verified": False,
                    "ts": now,
                }
            )
        total = 0
        for cat, items in by_cat.items():
            total += self.upsert_bucket("pool", cat, items)
        return total

    def commit_verdict(
        self,
        verdict: GateVerdict,
        *,
        source_bucket: str = "pool",
        source_cat: str = "",
        ts: float | None = None,
    ) -> None:
        """Simpan hasil keputusan Gatekeeper ke bucket yang sesuai secara atomik."""
        now = int(ts if ts is not None else time.time())
        cat = verdict.category or source_cat or "judol"
        dom = verdict.domain.lower()

        record: dict[str, Any] = {
            "d": dom,
            "cat": cat,
            "locale": verdict.locale,
            "decision": verdict.decision,
            "s": verdict.illegal_score,
            "legal_s": verdict.legal_score,
            "pillars": verdict.pillars,
            "reasons": verdict.reasons[:8],
            "legal_reasons": verdict.legal_reasons[:5],
            "landing": verdict.landing_url,
            "title": verdict.title[:160],
            "reach": verdict.reach,
            "ts": now,
        }

        if verdict.decision == "ACCEPT":
            record["verified"] = True
            self.upsert_bucket("pool", cat, [record])
            if source_cat and source_cat != cat:
                self.remove_from_bucket("pool", source_cat, {dom})
            self.remove_from_bucket("suspicious", cat, {dom})
            if source_cat:
                self.remove_from_bucket("suspicious", source_cat, {dom})

        elif verdict.decision == "REVIEW":
            record["verified"] = False
            self.upsert_bucket("suspicious", cat, [record])
            if source_bucket == "pool":
                self.remove_from_bucket("pool", source_cat or cat, {dom})

        elif verdict.decision == "VETO_LEGAL":
            if verdict.legal_score >= 6:
                self.add_to_allowlist(
                    [dom],
                    reason=f"auto-veto({','.join(verdict.legal_reasons[:2])})",
                )
            self.archive_records(cat, [record])
            self.remove_from_bucket("pool", source_cat or cat, {dom})
            self.remove_from_bucket("suspicious", source_cat or cat, {dom})

        else:  # "REJECT" | "DEAD"
            self.archive_records(cat, [record])
            self.remove_from_bucket("pool", source_cat or cat, {dom})
            self.remove_from_bucket("suspicious", source_cat or cat, {dom})

    def known_domains(self) -> set[str]:
        """Kumpulkan seluruh domain yang sudah ada di Pool, Suspicious, dan Allowlist."""
        known = self.load_allowlist()
        for pfile in self.pool_dir.glob("*.jsonl"):
            for rec in self.read_bucket("pool", pfile.stem):
                if rec.get("d"):
                    known.add(str(rec["d"]).lower())
        for sfile in self.suspicious_dir.glob("*.jsonl"):
            for rec in self.read_bucket("suspicious", sfile.stem):
                if rec.get("d"):
                    known.add(str(rec["d"]).lower())
        return known
          

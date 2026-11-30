# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Antarmuka Baris Perintah (CLI) WhaleScope — Pagar Kedua OSINT (Python 3.14+)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from dataclasses import asdict
from pathlib import Path

from .config_loader import ConfigError, load_config
from .core.models import Ctx, Deadline
from .core.runner import WhaleScopeRunner
from .field.fetcher import HybridFetcher
from .field.harvesters import CtLogsHarvester, run_all_harvesters, run_target_harvester
from .field.ua_manager import UAManager
from .output.exporter import BlocklistExporter
from .output.storage import WhaleScopeStorage


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="whalescope",
        description="WhaleScope: Pagar kedua untuk mengejar rantai redirect dalam & audit target.",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=None,
        help="Path direktori root repositori WhaleScope (default: otomatis deteksi).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. chase: kejar & nilai 1 domain/URL secara mendalam
    p_chase = sub.add_parser("chase", help="Kejar rantai redirect & halaman dalam satu domain/URL.")
    p_chase.add_argument("target", help="Domain atau URL target (mis. contoh-situs.xyz).")
    p_chase.add_argument("--cat", default="", help="Petunjuk kategori awal (opsional).")
    p_chase.add_argument("--hl", default=None, help="Kode bahasa Accept-Language (mis. id, en).")
    p_chase.add_argument("--gl", default=None, help="Kode negara (mis. ID, US).")
    p_chase.add_argument("--timeout", type=float, default=25.0, help="Batas waktu total (detik).")
    p_chase.add_argument("--save", action="store_true", help="Simpan hasil vonis ke Pool/Suspicious/Curated.")
    p_chase.add_argument("--json", action="store_true", help="Tampilkan keluaran dalam format JSON.")

    # 2. audit: proses antrean masuk dari Pool / Suspicious
    p_audit = sub.add_parser("audit", help="Audit batch antrean kandidat dari Pool (dan Suspicious).")
    p_audit.add_argument("--target", default="", help="Filter khusus satu target kategori.")
    p_audit.add_argument(
        "--include-suspicious",
        action="store_true",
        help="Ikutkan domain karantina dari Suspicious/ untuk audit ulang.",
    )
    p_audit.add_argument("--limit", type=int, default=150, help="Jumlah maksimal kandidat per run.")
    p_audit.add_argument("--concurrency", type=int, default=8, help="Jumlah worker asinkron paralel.")
    p_audit.add_argument("--budget", type=float, default=180.0, help="Anggaran waktu total (detik).")
    p_audit.add_argument("--dry-run", action="store_true", help="Simulasi tanpa menulis ke disk.")

    # 3. harvest: jalankan harvester independen per target (+ ct_logs di akhir)
    p_harv = sub.add_parser("harvest", help="Jalankan pengejar independen per target.")
    group = p_harv.add_mutually_exclusive_group(required=True)
    group.add_argument("--target", help="Nama target tunggal (mis. comic, film, judol, phishing).")
    group.add_argument("--all", action="store_true", help="Jalankan seluruh target aktif.")
    p_harv.add_argument(
        "--include-ct",
        action="store_true",
        help="Jalankan pemindaian CT Logs (crt.sh) di tahap paling akhir.",
    )
    p_harv.add_argument("--budget", type=float, default=150.0, help="Anggaran waktu total (detik).")
    p_harv.add_argument("--dry-run", action="store_true", help="Simulasi tanpa menulis ke disk.")

    # 4. ct-scan: jalankan khusus slow-lane CT Logs (crt.sh & sejenisnya)
    p_ct = sub.add_parser("ct-scan", help="Jalankan tahap akhir pemantauan CT Logs (crt.sh).")
    p_ct.add_argument("--budget", type=float, default=60.0, help="Anggaran waktu CT Logs (detik).")
    p_ct.add_argument("--dry-run", action="store_true", help="Simulasi tanpa menulis ke disk.")

    # 5. export: bangun ulang Curated/<target>.txt dari Pool terverifikasi
    p_exp = sub.add_parser("export", help="Ekspor daftar blokir bersih Curated/<target>.txt.")
    p_exp.add_argument("--target", default="", help="Target tunggal (kosongkan untuk semua target).")

    return parser


async def _run_cli_async(args: argparse.Namespace) -> int:
    cfg = load_config(args.root)
    storage = WhaleScopeStorage(cfg)
    exporter = BlocklistExporter(cfg, storage)
    ua = UAManager(cfg)
    fetcher = HybridFetcher(cfg, ua, dry=getattr(args, "dry_run", False))

    try:
        if args.command == "chase":
            runner = WhaleScopeRunner(
                cfg,
                storage=storage,
                exporter=exporter,
                ua_manager=ua,
                fetcher=fetcher,
                dry=not args.save,
            )
            verdict, sightings = await runner.inspect_candidate(
                args.target,
                hint_cat=args.cat,
                hl=args.hl,
                gl=args.gl,
                deadline=Deadline(args.timeout),
            )
            if args.save:
                now_ts = time.time()
                storage.commit_verdict(verdict, source_cat=args.cat, ts=now_ts)
                if sightings:
                    storage.enqueue_sightings(sightings, ts=now_ts)
                exporter.export_all()

            if args.json:
                print(
                    json.dumps(
                        {
                            "verdict": asdict(verdict),
                            "sightings": [asdict(s) for s in sightings],
                        },
                        ensure_ascii=False,
                        indent=2,
                    )
                )
            else:
                print(f"Domain     : {verdict.domain}")
                print(f"Keputusan  : {verdict.decision} (reach={verdict.reach})")
                print(f"Kategori   : {verdict.category or '-'} [{verdict.locale}]")
                print(f"Skor       : illegal={verdict.illegal_score} | legal={verdict.legal_score}")
                print(f"Pilar      : {', '.join(verdict.pillars) or '-'}")
                print(f"Landing    : {verdict.landing_url or '-'}")
                if verdict.probed_subpage:
                    print(f"Sub-Probe  : {verdict.probed_subpage}")
                if verdict.reasons:
                    print(f"Alasan     : {', '.join(verdict.reasons)}")
                if verdict.legal_reasons:
                    print(f"Bukti Legal: {', '.join(verdict.legal_reasons)}")
                if sightings:
                    print(f"Temuan Baru: {len(sightings)} domain terkait")
            return 0

        if args.command == "audit":
            runner = WhaleScopeRunner(
                cfg,
                storage=storage,
                exporter=exporter,
                ua_manager=ua,
                fetcher=fetcher,
                dry=args.dry_run,
            )
            queue = storage.load_intake_queue(
                target_filter=args.target,
                include_suspicious=args.include_suspicious,
                limit=args.limit,
            )
            summary = await runner.process_batch(
                queue,
                concurrency=args.concurrency,
                total_budget_sec=args.budget,
            )
            print(
                f"Selesai audit: diproses={summary.processed}, ACCEPT={summary.accepted}, "
                f"REVIEW={summary.review}, VETO_LEGAL={summary.veto_legal}, "
                f"REJECT={summary.rejected}, DEAD={summary.dead}, temuan_baru={summary.new_sightings}"
            )
            return 0

        if args.command == "harvest":
            now_ts = time.time()
            ctx = Ctx(
                cfg=cfg,
                fetcher=fetcher,
                ua_manager=ua,
                known=storage.known_domains(),
                allowlist=storage.load_allowlist(),
                ts=now_ts,
                dry=args.dry_run,
            )
            dl = Deadline(args.budget)
            if args.all:
                results = await run_all_harvesters(
                    cfg,
                    storage,
                    ctx,
                    dl,
                    include_ct_last=args.include_ct,
                )
            else:
                results = [
                    await run_target_harvester(cfg, storage, ctx, args.target, dl)
                ]
                if args.include_ct and not dl.expired(4.0):
                    ct_h = CtLogsHarvester(cfg, storage)
                    results.append(await ct_h.run(ctx, dl))

            total_added = 0
            for hr in results:
                if not args.dry_run and hr.sightings:
                    total_added += storage.enqueue_sightings(hr.sightings, ts=now_ts)
                print(
                    f"[{hr.name}] target={hr.target} sightings={len(hr.sightings)} "
                    f"stats={hr.stats} error={hr.error or '-'}"
                )
            if not args.dry_run:
                print(f"Total domain baru disetor ke Pool: {total_added}")
            return 0

        if args.command == "ct-scan":
            now_ts = time.time()
            ctx = Ctx(
                cfg=cfg,
                fetcher=fetcher,
                ua_manager=ua,
                known=storage.known_domains(),
                allowlist=storage.load_allowlist(),
                ts=now_ts,
                dry=args.dry_run,
            )
            ct_h = CtLogsHarvester(cfg, storage)
            hr = await ct_h.run(ctx, Deadline(args.budget))
            added = 0
            if not args.dry_run and hr.sightings:
                added = storage.enqueue_sightings(hr.sightings, ts=now_ts)
            print(
                f"[{hr.name}] queries={hr.stats.get('queries_run', 0)} "
                f"sightings={len(hr.sightings)} disetor={added}"
            )
            return 0

        if args.command == "export":
            if args.target:
                out_path, count = exporter.export_target(args.target)
                print(f"Diekspor: {out_path} ({count} domain)")
            else:
                counts = exporter.export_all()
                for k, v in counts.items():
                    print(f"  {k}: {v} domain")
            return 0

        return 1
    finally:
        await fetcher.aclose()


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return asyncio.run(_run_cli_async(args))
    except ConfigError as exc:
        print(f"Kesalahan konfigurasi WhaleScope: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
  

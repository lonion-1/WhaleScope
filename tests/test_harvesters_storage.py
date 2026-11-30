# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Pengujian Harvester Independen per Target, Storage Atomik, & Exporter Curated."""

from __future__ import annotations

from pathlib import Path

from whalescope.config_loader import load_config
from whalescope.core.models import GateVerdict, Sighting
from whalescope.field.harvesters.phish_typo import generate_brand_permutations
from whalescope.output.exporter import BlocklistExporter
from whalescope.output.storage import WhaleScopeStorage


def test_brand_permutation_generator():
    variants = generate_brand_permutations("bca.co.id", [".com", ".xyz"], limit=15)
    assert "bca.com" in variants
    assert "bca.xyz" in variants
    assert "bca.co.id" not in variants


def test_storage_and_curated_exporter(tmp_path: Path):
    root = Path(__file__).resolve().parents[1]
    cfg = load_config(root)
    cfg.data_dir = tmp_path / "data"

    storage = WhaleScopeStorage(cfg)
    exporter = BlocklistExporter(cfg, storage)

    # 1. Kandidat baru dari WhaleScout / Harvester masuk dengan verified=False
    added = storage.enqueue_sightings(
        [Sighting(domain="kandidat-baru.xyz", source="comic_harvester:induk.com", pts=5, cat="judol")]
    )
    assert added == 1

    # Belum boleh masuk Curated sebelum diverifikasi Gatekeeper
    _, count_before = exporter.export_target("judol")
    assert count_before == 0

    # 2. Setelah Gatekeeper memvonis ACCEPT
    verdict = GateVerdict(
        decision="ACCEPT",
        domain="kandidat-baru.xyz",
        landing_url="https://kandidat-baru.xyz/",
        category="judol",
        locale="ID/id",
        illegal_score=11,
        legal_score=0,
        pillars=["P1_DOMAIN", "P2_SEMANTIC", "P3_ANATOMY"],
    )
    storage.commit_verdict(verdict)

    curated_path, count_after = exporter.export_target("judol")
    assert count_after == 1
    content = curated_path.read_text(encoding="utf-8")
    assert "||kandidat-baru.xyz^" in content
  

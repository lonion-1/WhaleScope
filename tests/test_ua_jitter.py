# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Pengujian UA Auto-Switch per Tahapan, Sinkronisasi Sec-CH-UA, & Jitter."""

from __future__ import annotations

from pathlib import Path

from whalescope.config_loader import load_config
from whalescope.field.ua_manager import UAManager


def test_ua_stage_auto_switch_and_client_hints():
    root = Path(__file__).resolve().parents[1]
    cfg = load_config(root)
    ua = UAManager(cfg)

    prof_stealth, tier_stealth = ua.select_profile("stealth_waf", sticky_key="test-domain.xyz")
    assert tier_stealth == "stealth"
    headers = ua.build_headers(prof_stealth, hl="id", gl="ID")
    assert headers["Accept-Language"].startswith("id-ID,id")
    if prof_stealth.impersonate == "chrome":
        assert "Sec-CH-UA" in headers
    elif prof_stealth.impersonate == "firefox":
        assert "Sec-CH-UA" not in headers

    prof_ct, tier_ct = ua.select_profile("ct_logs")
    assert tier_ct == "fast"
    assert prof_ct.user_agent != ""


def test_jitter_bounds():
    root = Path(__file__).resolve().parents[1]
    cfg = load_config(root)
    ua = UAManager(cfg)

    for _ in range(15):
        b = ua.compute_backoff_jitter(attempt=0)
        assert 1.2 <= b <= 2.6
        d = ua.compute_deep_jitter()
        assert 1.0 <= d <= 2.6
      

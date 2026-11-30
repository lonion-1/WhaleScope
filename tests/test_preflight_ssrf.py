# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Pengujian Preflight, Validasi IP Privat SSRF, & Pagar Domain."""

from __future__ import annotations

from pathlib import Path

import pytest

from whalescope.config_loader import load_config
from whalescope.field.fetcher import HybridFetcher
from whalescope.field.preflight import Preflighter, is_private_or_reserved_ip


@pytest.fixture
def cfg():
    root = Path(__file__).resolve().parents[1]
    return load_config(root)


def test_private_and_mapped_ipv6_detection():
    assert is_private_or_reserved_ip("127.0.0.1") is True
    assert is_private_or_reserved_ip("10.10.1.5") is True
    assert is_private_or_reserved_ip("192.168.1.1") is True
    assert is_private_or_reserved_ip("169.254.169.254") is True
    assert is_private_or_reserved_ip("::ffff:127.0.0.1") is True
    assert is_private_or_reserved_ip("8.8.8.8") is False


def test_preflight_blocks_protected_and_allowlist(cfg):
    pf = Preflighter(cfg, allowlist={"contoh-sah.co.id"})

    v_gov = pf.check_sync("komdigi.go.id")
    assert v_gov.proceed is False
    assert v_gov.status == "allowlist"

    v_al = pf.check_sync("sub.contoh-sah.co.id")
    assert v_al.proceed is False
    assert v_al.status == "allowlist"


def test_fetcher_blocks_ssrf_schemes_and_private_ip(cfg):
    fetcher = HybridFetcher(cfg)
    err_file, _, _, _, _ = fetcher.validate_and_resolve("file:///etc/passwd")
    assert err_file is not None and err_file.kind == "ssrf"

    err_loopback, _, _, _, _ = fetcher.validate_and_resolve("http://127.0.0.1:8080/admin")
    assert err_loopback is not None and err_loopback.kind == "ssrf"

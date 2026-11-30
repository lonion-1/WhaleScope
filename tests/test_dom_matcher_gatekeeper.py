# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Pengujian Contrastive 4-Pillar Gatekeeper: Target Ilegal vs Artikel Berita & Lembaga Sah."""

from __future__ import annotations

from pathlib import Path

from whalescope.config_loader import load_config
from whalescope.core.gatekeeper import decide_gate_verdict
from whalescope.translators.dom_parser import parse_page_zones
from whalescope.translators.matcher import MultiCategoryMatcher


def test_accepts_actual_judol_site_with_deobfuscation():
    root = Path(__file__).resolve().parents[1]
    cfg = load_config(root)
    matcher = MultiCategoryMatcher(cfg)

    html = """
    <html>
      <head>
        <title>S L O T G A C O R 88 — RTP Live &amp; Maxwin Hari Ini</title>
        <meta name="description" content="Situs slot gacor pragmatic play dan pg soft mahjong ways.">
      </head>
      <body>
        <nav><a href="/daftar">Daftar</a><a href="/login">Login</a><a href="/rtp">RTP Slot</a></nav>
        <main>
          <h1>Bonus New Member &amp; Deposit Pulsa Tanpa Potongan</h1>
          <p>Metode deposit bank online dan e-wallet, provider slot lengkap, withdraw cepat.</p>
          <a href="https://alt-slot99.xyz/daftar"><img alt="Banner Promo Slot Gacor" src="/b.gif"></a>
        </main>
      </body>
    </html>
    """
    zones = parse_page_zones(html, "https://zeusgacor88.xyz/", multi_tlds=cfg.multi_tlds)
    mres = matcher.match("zeusgacor88.xyz", zones)
    verdict = decide_gate_verdict(cfg, "zeusgacor88.xyz", zones, mres)

    assert verdict.decision == "ACCEPT"
    assert verdict.category == "judol"
    assert len(verdict.pillars) >= 2


def test_vetoes_legitimate_news_article_about_judol():
    root = Path(__file__).resolve().parents[1]
    cfg = load_config(root)
    matcher = MultiCategoryMatcher(cfg)

    html = """
    <html>
      <head>
        <title>Satgas Judol dan Komdigi Blokir Ribuan Situs Slot Gacor</title>
        <script type="application/ld+json">{"@type": "NewsArticle", "headline": "Pemberantasan Judi Online"}</script>
      </head>
      <body>
        <nav><a href="/nasional">Nasional</a><a href="/ekonomi">Ekonomi</a><a href="/redaksi">Redaksi</a></nav>
        <main>
          <article>
            <p>Editor: Budi Santoso | Wartawan melaporkan upaya pemberantasan judi online oleh Bareskrim dan PPATK.</p>
            <p>Masyarakat diimbau mewaspadai bahaya judi online dan kecanduan judi.</p>
          </article>
        </main>
        <footer>
          <p>© 2026 PT Media Berita Nusantara Tbk. Pedoman Media Siber Dewan Pers.</p>
        </footer>
      </body>
    </html>
    """
    zones = parse_page_zones(html, "https://portalberita-resmi.co.id/nasional/satgas", multi_tlds=cfg.multi_tlds)
    mres = matcher.match("portalberita-resmi.co.id", zones)
    verdict = decide_gate_verdict(cfg, "portalberita-resmi.co.id", zones, mres)

    assert verdict.decision == "VETO_LEGAL"
    assert verdict.legal_score >= 6
  

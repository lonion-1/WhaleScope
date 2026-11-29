# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Lapisan 2 (Translators): Pembedah DOM 5-Zona & Pencocok Regex Multi-Bahasa."""

from __future__ import annotations

from .dom_parser import parse_page_zones
from .matcher import MultiCategoryMatcher

__all__ = [
    "MultiCategoryMatcher",
    "parse_page_zones",
]

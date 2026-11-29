# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""5-Zone DOM Parser (Lapisan Translators — Python 3.14+):
- Menggunakan selectolax.lexbor sebagai parser utama berkecepatan tinggi, dengan fallback beautifulsoup4.
- Memisahkan struktur halaman menjadi 5 zona (Head, Nav, Main, Footer, Forms/Iframes/Outbound)
  serta mengekstrak tipe JSON-LD untuk kebutuhan Contrastive 4-Pillar Gatekeeper.
"""

from __future__ import annotations

import json
import urllib.parse
from typing import Any

from bs4 import BeautifulSoup
from selectolax.lexbor import LexborHTMLParser

from ..core.models import PageZones
from ..text_utils import norm_space, norm_text, registrable_domain, safe_urljoin, strip_tags

_META_KEYS = frozenset(
    {
        "description",
        "keywords",
        "application-name",
        "og:title",
        "og:description",
        "og:site_name",
        "twitter:title",
        "twitter:description",
    }
)
_NAV_HINT_TOKENS = ("nav", "menu", "topbar", "navbar", "header")
_FOOTER_HINT_TOKENS = ("footer", "copyright", "bottom-bar", "site-info")


def _collect_jsonld_types(payload: Any, out: set[str], depth: int = 0) -> None:
    """Ambil nilai `@type` secara rekursif dari struktur JSON-LD tanpa meledak pada nested object."""
    if depth > 6 or payload is None:
        return
    if isinstance(payload, list):
        for item in payload[:30]:
            _collect_jsonld_types(item, out, depth + 1)
        return
    if isinstance(payload, dict):
        raw_type = payload.get("@type")
        if isinstance(raw_type, str) and raw_type.strip():
            out.add(raw_type.strip())
        elif isinstance(raw_type, list):
            for t in raw_type[:10]:
                if isinstance(t, str) and t.strip():
                    out.add(t.strip())
        if "@graph" in payload:
            _collect_jsonld_types(payload.get("@graph"), out, depth + 1)
        for val in list(payload.values())[:20]:
            if isinstance(val, (dict, list)):
                _collect_jsonld_types(val, out, depth + 1)


def _has_token(attrs: dict[str, str | None], tokens: tuple[str, ...]) -> bool:
    blob = f"{attrs.get('id') or ''} {attrs.get('class') or ''}".lower()
    return any(tok in blob for tok in tokens)


def _classify_link(
    raw_href: str,
    anchor_text: str,
    has_img: bool,
    final_url: str,
    base_dom: str,
    base_host: str,
    multi_tlds: set[str],
    internal_links: list[str],
    seen_internal: set[str],
    outbound_links: list[tuple[str, str, bool]],
) -> None:
    full = safe_urljoin(final_url, raw_href)
    if not full:
        return
    parsed = urllib.parse.urlparse(full)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return

    link_host = parsed.hostname.lower().removeprefix("www.")
    link_dom = registrable_domain(link_host, multi_tlds)
    is_same_site = (
        (base_dom and link_dom == base_dom)
        or link_host == base_host
        or (base_host and link_host.endswith("." + base_host))
    )

    if is_same_site:
        clean_internal = urllib.parse.urlunparse(
            (parsed.scheme, parsed.netloc, parsed.path or "/", "", parsed.query, "")
        )
        if clean_internal not in seen_internal and len(internal_links) < 400:
            seen_internal.add(clean_internal)
            internal_links.append(clean_internal)
    else:
        if len(outbound_links) < 400:
            outbound_links.append((full, norm_space(anchor_text)[:160], has_img))


def _parse_with_lexbor(
    raw_html: str, final_url: str, multi_tlds: set[str]
) -> PageZones:
    tree = LexborHTMLParser(raw_html)
    parsed_base = urllib.parse.urlparse(final_url)
    base_host = (parsed_base.hostname or "").lower().removeprefix("www.")
    base_dom = registrable_domain(base_host, multi_tlds)

    # 1. Zona Head (Title, Meta, JSON-LD)
    title_node = tree.css_first("title")
    title = norm_space(norm_text(title_node.text())) if title_node else ""

    meta_parts: list[str] = []
    for mnode in tree.css("meta")[:80]:
        attrs = mnode.attributes
        key = (attrs.get("name") or attrs.get("property") or "").strip().lower()
        content = (attrs.get("content") or "").strip()
        if key in _META_KEYS and content:
            meta_parts.append(norm_text(content))
    meta_text = norm_space(" ".join(meta_parts))[:1000]
    head_text = norm_space(f"{title} {meta_text}")[:1200]

    jsonld_types: set[str] = set()
    script_parts: list[str] = []
    for snode in tree.css("script")[:120]:
        attrs = snode.attributes
        stype = (attrs.get("type") or "").strip().lower()
        ssrc = (attrs.get("src") or "").strip()
        if ssrc:
            script_parts.append(ssrc)
        body_js = snode.text() or ""
        if "ld+json" in stype and body_js.strip():
            try:
                parsed_ld = json.loads(body_js)
                _collect_jsonld_types(parsed_ld, jsonld_types)
            except Exception:
                pass
        elif body_js.strip() and len(script_parts) < 60:
            script_parts.append(norm_space(body_js)[:200])

    # 2. Zona Navigasi & Footer sebelum elemen noise dihapus
    nav_chunks: list[str] = []
    nav_links: list[str] = []
    for nnode in tree.css("nav, header, [role='navigation']")[:20]:
        txt = norm_space(norm_text(nnode.text(separator=" ")))
        if txt:
            nav_chunks.append(txt)
        for anode in nnode.css("a[href]")[:80]:
            href = (anode.attributes.get("href") or "").strip()
            full = safe_urljoin(final_url, href)
            if full:
                path = urllib.parse.urlparse(full).path.lower()
                if path and path not in nav_links and len(nav_links) < 120:
                    nav_links.append(path)

    footer_chunks: list[str] = []
    for fnode in tree.css("footer, [role='contentinfo']")[:15]:
        txt = norm_space(norm_text(fnode.text(separator=" ")))
        if txt:
            footer_chunks.append(txt)

    # Tambahan deteksi blok div dengan class/id nav atau footer jika tidak memakai tag semantik
    if not nav_chunks or not footer_chunks:
        for dnode in tree.css("div[class], div[id], section[class], section[id]")[:150]:
            attrs = dnode.attributes
            if not nav_chunks and _has_token(attrs, _NAV_HINT_TOKENS):
                txt = norm_space(norm_text(dnode.text(separator=" ")))
                if 0 < len(txt) <= 1500:
                    nav_chunks.append(txt)
            if not footer_chunks and _has_token(attrs, _FOOTER_HINT_TOKENS):
                txt = norm_space(norm_text(dnode.text(separator=" ")))
                if 0 < len(txt) <= 2000:
                    footer_chunks.append(txt)

    nav_text = norm_space(" ".join(nav_chunks))[:3500]
    footer_text = norm_space(" ".join(footer_chunks))[:4000]

    # 3. Zona Forms, Iframes, CTA, Image Alt, Internal & Outbound Links
    has_password = bool(tree.css_first("input[type='password' i]"))
    form_parts: list[str] = []
    for fnode in tree.css("form, input, label, select, textarea")[:150]:
        attrs = fnode.attributes
        for attr_name in ("placeholder", "name", "aria-label", "title", "action"):
            val = (attrs.get(attr_name) or "").strip()
            if val:
                form_parts.append(norm_text(val))
        if fnode.tag in ("form", "label"):
            ftxt = norm_space(norm_text(fnode.text(separator=" ")))
            if ftxt:
                form_parts.append(ftxt[:250])
    form_text = norm_space(" ".join(form_parts))[:4000]

    iframes: list[str] = []
    for inode in tree.css("iframe[src]")[:40]:
        src = safe_urljoin(final_url, (inode.attributes.get("src") or "").strip())
        if src and src not in iframes:
            iframes.append(src)

    cta_parts: list[str] = []
    internal_links: list[str] = []
    seen_internal: set[str] = set()
    outbound_links: list[tuple[str, str, bool]] = []

    for node in tree.css("a, button, [role='button']")[:700]:
        attrs = node.attributes
        txt = norm_space(norm_text(node.text(separator=" ")))
        title_attr = norm_space(
            norm_text(f"{attrs.get('title') or ''} {attrs.get('aria-label') or ''}")
        )
        combined_label = norm_space(f"{txt} {title_attr}")
        if combined_label and len(cta_parts) < 80:
            cta_parts.append(combined_label[:80])

        raw_href = (
            attrs.get("href")
            or attrs.get("data-href")
            or attrs.get("data-url")
            or ""
        ).strip()
        if raw_href:
            has_img = node.css_first("img") is not None
            img_alt = ""
            if has_img:
                img_el = node.css_first("img")
                if img_el is not None:
                    img_alt = (
                        img_el.attributes.get("alt")
                        or img_el.attributes.get("title")
                        or ""
                    )
            _classify_link(
                raw_href,
                f"{combined_label} {img_alt}",
                has_img,
                final_url,
                base_dom,
                base_host,
                multi_tlds,
                internal_links,
                seen_internal,
                outbound_links,
            )

    img_alts: list[str] = []
    for img in tree.css("img")[:120]:
        attrs = img.attributes
        alt_blob = norm_space(
            norm_text(f"{attrs.get('alt') or ''} {attrs.get('title') or ''}")
        )
        if alt_blob:
            img_alts.append(alt_blob)
    img_alt_text = norm_space(" ".join(img_alts))[:1000]

    # 4. Zona Main Content (hapus script/style/noscript/svg agar teks bersih)
    for bad_tag in tree.css("script, style, noscript, template, svg"):
        bad_tag.decompose()

    body_node = tree.body or tree.root
    raw_main = body_node.text(separator=" ") if body_node is not None else ""
    main_text = norm_space(norm_text(raw_main))[:24000]
    if not main_text:
        main_text = norm_text(strip_tags(raw_html))[:24000]

    full_text = norm_space(
        f"{title} {meta_text} {nav_text} {main_text} {footer_text}"
    )[:30000]

    return PageZones(
        final_url=final_url,
        title=title[:400],
        meta=meta_text,
        head_text=head_text,
        nav_text=nav_text,
        main_text=main_text,
        footer_text=footer_text,
        full_text=full_text,
        raw_html=raw_html[:250_000],
        jsonld_types=jsonld_types,
        nav_links=nav_links,
        internal_links=internal_links,
        outbound_links=outbound_links,
        iframes=iframes,
        has_password_input=has_password,
        form_text=form_text,
        script_markers=norm_space(" ".join(script_parts))[:8000],
        cta_text=norm_space(" ".join(cta_parts))[:1200],
        img_alt_text=img_alt_text,
    )


def _parse_with_bs4(
    raw_html: str, final_url: str, multi_tlds: set[str]
) -> PageZones:
    """Fallback parser menggunakan BeautifulSoup4 bila Lexbor gagal pada HTML rusak ekstrem."""
    soup = BeautifulSoup(raw_html, "html.parser")
    parsed_base = urllib.parse.urlparse(final_url)
    base_host = (parsed_base.hostname or "").lower().removeprefix("www.")
    base_dom = registrable_domain(base_host, multi_tlds)

    title = norm_space(norm_text(soup.title.get_text(" "))) if soup.title else ""
    meta_parts: list[str] = []
    for tag in soup.find_all("meta")[:80]:
        key = str(tag.get("name") or tag.get("property") or "").strip().lower()
        content = str(tag.get("content") or "").strip()
        if key in _META_KEYS and content:
            meta_parts.append(norm_text(content))
    meta_text = norm_space(" ".join(meta_parts))[:1000]
    head_text = norm_space(f"{title} {meta_text}")[:1200]

    jsonld_types: set[str] = set()
    script_parts: list[str] = []
    for stag in soup.find_all("script")[:120]:
        stype = str(stag.get("type") or "").strip().lower()
        ssrc = str(stag.get("src") or "").strip()
        if ssrc:
            script_parts.append(ssrc)
        body_js = stag.string or stag.get_text() or ""
        if "ld+json" in stype and body_js.strip():
            try:
                _collect_jsonld_types(json.loads(body_js), jsonld_types)
            except Exception:
                pass
        elif body_js.strip() and len(script_parts) < 60:
            script_parts.append(norm_space(body_js)[:200])

    nav_chunks: list[str] = []
    nav_links: list[str] = []
    for ntag in soup.find_all(["nav", "header"])[:20]:
        txt = norm_space(norm_text(ntag.get_text(" ")))
        if txt:
            nav_chunks.append(txt)
        for atag in ntag.find_all("a", href=True)[:80]:
            full = safe_urljoin(final_url, str(atag.get("href") or ""))
            if full:
                path = urllib.parse.urlparse(full).path.lower()
                if path and path not in nav_links and len(nav_links) < 120:
                    nav_links.append(path)

    footer_chunks: list[str] = []
    for ftag in soup.find_all("footer")[:15]:
        txt = norm_space(norm_text(ftag.get_text(" ")))
        if txt:
            footer_chunks.append(txt)

    has_password = bool(soup.find("input", attrs={"type": lambda v: str(v).lower() == "password"}))
    form_parts: list[str] = []
    for ftag in soup.find_all(["form", "input", "label"])[:150]:
        for attr_name in ("placeholder", "name", "aria-label", "title", "action"):
            val = str(ftag.get(attr_name) or "").strip()
            if val:
                form_parts.append(norm_text(val))

    iframes: list[str] = []
    for itag in soup.find_all("iframe", src=True)[:40]:
        src = safe_urljoin(final_url, str(itag.get("src") or ""))
        if src and src not in iframes:
            iframes.append(src)

    cta_parts: list[str] = []
    internal_links: list[str] = []
    seen_internal: set[str] = set()
    outbound_links: list[tuple[str, str, bool]] = []

    for tag in soup.find_all(["a", "button"])[:700]:
        txt = norm_space(norm_text(tag.get_text(" ")))
        title_attr = norm_space(
            norm_text(f"{tag.get('title') or ''} {tag.get('aria-label') or ''}")
        )
        combined = norm_space(f"{txt} {title_attr}")
        if combined and len(cta_parts) < 80:
            cta_parts.append(combined[:80])

        raw_href = str(
            tag.get("href") or tag.get("data-href") or tag.get("data-url") or ""
        ).strip()
        if raw_href:
            img_tag = tag.find("img")
            has_img = img_tag is not None
            img_alt = (
                str(img_tag.get("alt") or img_tag.get("title") or "")
                if img_tag is not None
                else ""
            )
            _classify_link(
                raw_href,
                f"{combined} {img_alt}",
                has_img,
                final_url,
                base_dom,
                base_host,
                multi_tlds,
                internal_links,
                seen_internal,
                outbound_links,
            )

    img_alts: list[str] = []
    for img in soup.find_all("img")[:120]:
        alt_blob = norm_space(
            norm_text(f"{img.get('alt') or ''} {img.get('title') or ''}")
        )
        if alt_blob:
            img_alts.append(alt_blob)

    for bad in soup.find_all(["script", "style", "noscript", "template", "svg"]):
        bad.decompose()

    main_text = norm_space(norm_text(soup.get_text(" ")))[:24000]
    nav_text = norm_space(" ".join(nav_chunks))[:3500]
    footer_text = norm_space(" ".join(footer_chunks))[:4000]
    full_text = norm_space(
        f"{title} {meta_text} {nav_text} {main_text} {footer_text}"
    )[:30000]

    return PageZones(
        final_url=final_url,
        title=title[:400],
        meta=meta_text,
        head_text=head_text,
        nav_text=nav_text,
        main_text=main_text,
        footer_text=footer_text,
        full_text=full_text,
        raw_html=raw_html[:250_000],
        jsonld_types=jsonld_types,
        nav_links=nav_links,
        internal_links=internal_links,
        outbound_links=outbound_links,
        iframes=iframes,
        has_password_input=has_password,
        form_text=norm_space(" ".join(form_parts))[:4000],
        script_markers=norm_space(" ".join(script_parts))[:8000],
        cta_text=norm_space(" ".join(cta_parts))[:1200],
        img_alt_text=norm_space(" ".join(img_alts))[:1000],
    )


def parse_page_zones(
    raw_html: str,
    final_url: str = "",
    *,
    multi_tlds: set[str] | None = None,
) -> PageZones:
    """Bedah HTML menjadi PageZones 5-zona (selectolax.lexbor utama -> beautifulsoup4 fallback)."""
    if not raw_html:
        return PageZones(final_url=final_url)
    snippet = raw_html[:350_000]
    tlds = multi_tlds or set()
    try:
        return _parse_with_lexbor(snippet, final_url, tlds)
    except Exception:
        return _parse_with_bs4(snippet, final_url, tlds)
  

# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Utilitas Normalisasi Teks, Anti-Obfuskasi, & Validasi Domain Aman (Python 3.14+)."""

from __future__ import annotations

import html
import ipaddress
import re
import unicodedata
import urllib.parse
from collections.abc import Iterable

RE_DOMAIN = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:xn--[a-z0-9-]{1,59}|[a-z]{2,63})$"
)
RE_URL_EXTRACT = re.compile(r"(?:https?://|www\.)([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)")
RE_TAGS = re.compile(r"<[^>]+>")
RE_SCRIPT_STYLE = re.compile(r"(?is)<(script|style|noscript)\b.*?</\1>")
RE_WHITESPACE = re.compile(r"\s+")

RE_INVISIBLE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\xad]")
RE_SPACED = re.compile(
    r"(?<![a-z0-9])(?:[a-z0-9][\s.\-_*/|•]+){2,}[a-z0-9](?![a-z0-9])"
)
RE_TOKEN = re.compile(r"[a-z0-9@$!+]+")

_LEET_BASE = {
    "0": "o",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
    "9": "g",
    "@": "a",
    "$": "s",
    "!": "i",
    "+": "t",
}
_LEET_I = str.maketrans({**_LEET_BASE, "1": "i"})
_LEET_L = str.maketrans({**_LEET_BASE, "1": "l"})

_HOMOGLYPH = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "у": "y",
        "і": "i",
        "ї": "i",
        "ѕ": "s",
        "ј": "j",
        "ԁ": "d",
        "ԍ": "g",
        "ɡ": "g",
        "һ": "h",
        "к": "k",
        "м": "m",
        "т": "t",
        "ο": "o",
        "α": "a",
        "ν": "v",
        "ρ": "p",
        "ι": "i",
        "κ": "k",
        "τ": "t",
        "ε": "e",
        "ѵ": "v",
    }
)


def norm_space(text: str) -> str:
    """Rapikan spasi berlebih menjadi satu spasi tunggal."""
    return RE_WHITESPACE.sub(" ", text or "").strip()


def norm_text(text: str) -> str:
    """Normalisasi Unicode NFKC agar huruf dekoratif (𝗦𝗟𝗢𝗧 / ｓｌｏｔ) kembali ke ASCII."""
    return unicodedata.normalize("NFKC", text or "")


def strip_tags(raw_html: str) -> str:
    """Hapus blok script/style dan tag HTML secara cepat untuk fallback teks polos."""
    cleaned = RE_SCRIPT_STYLE.sub(" ", raw_html or "")
    cleaned = RE_TAGS.sub(" ", cleaned)
    return norm_space(html.unescape(cleaned))


def _squash_spaced(match: re.Match[str]) -> str:
    return re.sub(r"[\s.\-_*/|•]+", "", match.group(0))


def _unleet_token(token: str, table: dict[int, str]) -> str:
    # Pertahankan angka murni (mis. tahun 2026 atau kode HTTP 404) agar tidak terdistorsi
    if any("a" <= ch <= "z" for ch in token):
        return token.translate(table)
    return token


def deobfuscate(text: str, max_len: int = 30_000) -> list[str]:
    """Bongkar teks yang disamarkan dengan zero-width, spasi/simbol pemisah, homoglyph, & leetspeak."""
    if not text:
        return []
    t = unicodedata.normalize("NFKD", text[:max_len])
    t = "".join(ch for ch in t if not unicodedata.combining(ch))
    t = unicodedata.normalize("NFKC", t).lower()
    t = RE_INVISIBLE.sub("", t).translate(_HOMOGLYPH)
    t = re.sub(r"\s{2,}", " \x00 ", t)

    out: list[str] = []
    for table in (_LEET_I, _LEET_L):
        squashed = RE_SPACED.sub(_squash_spaced, t)
        unleeted = RE_TOKEN.sub(lambda m: _unleet_token(m.group(0), table), squashed)
        cleaned = re.sub(r"[\s\x00]+", " ", unleeted).strip()
        if cleaned and cleaned not in out:
            out.append(cleaned)
    return out


def leet_variants(label: str) -> list[str]:
    """Hasilkan variasi leetspeak & homoglyph untuk nama domain atau merek."""
    low = (label or "").lower()
    out: list[str] = []
    for table in (_LEET_I, _LEET_L):
        variant = low.translate(_HOMOGLYPH).translate(table)
        if variant != low and variant not in out:
            out.append(variant)
    return out


def registrable_domain(host: str, multi_tlds: set[str]) -> str:
    """Ambil domain registrable (eTLD+1) dengan memperhitungkan TLD multi-bagian (mis. co.id)."""
    clean = (host or "").strip().lower().rstrip(".").removeprefix("www.")
    if not clean:
        return ""
    try:
        ipaddress.ip_address(clean)
        return ""
    except ValueError:
        pass
    parts = clean.split(".")
    if len(parts) < 2:
        return ""
    if len(parts) >= 3 and ".".join(parts[-2:]) in multi_tlds:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_subdomain_of(domain: str, candidates: Iterable[str]) -> bool:
    """Periksa apakah domain identik dengan atau merupakan subdomain dari daftar kandidat."""
    d = (domain or "").strip().lower().rstrip(".")
    if not d:
        return False
    for cand in candidates:
        c = (cand or "").strip().lower().rstrip(".")
        if not c:
            continue
        if d == c or d.endswith("." + c):
            return True
    return False


def safe_urljoin(base_url: str, raw_url: str) -> str:
    """Gabungkan URL relatif secara aman tanpa meledak karena ValueError pada URL rusak."""
    if not raw_url:
        return ""
    s = html.unescape(raw_url).strip().strip("\x00\r\n\t\"'")
    if not s or s.startswith(("#", "javascript:", "mailto:", "tel:", "data:", "blob:")):
        return ""
    try:
        return urllib.parse.urljoin(base_url, s)
    except ValueError:
        return ""


def normalize_url(raw_url: str) -> str:
    """Encode spasi/karakter ilegal & domain IDN agar valid di httpx maupun curl_cffi."""
    parts = urllib.parse.urlsplit((raw_url or "").strip())
    hostname = parts.hostname or ""
    if hostname:
        try:
            ascii_host = hostname.encode("idna").decode("ascii")
        except UnicodeError:
            ascii_host = hostname
        netloc = f"[{ascii_host}]" if ":" in ascii_host else ascii_host
        if parts.port:
            netloc = f"{netloc}:{parts.port}"
        if parts.username:
            userinfo = urllib.parse.quote(parts.username, safe="")
            if parts.password:
                userinfo += f":{urllib.parse.quote(parts.password, safe='')}"
            netloc = f"{userinfo}@{netloc}"
    else:
        netloc = parts.netloc

    safe_chars = "%/:@!$&'()*+,;=[]"
    path = urllib.parse.quote(parts.path, safe=safe_chars)
    query = urllib.parse.quote(parts.query, safe=safe_chars + "?")
    return urllib.parse.urlunsplit((parts.scheme, netloc, path, query, parts.fragment))


def extract_safe_domain(
    raw_host_or_url: str,
    *,
    protected_domains: set[str],
    protected_suffixes: tuple[str, ...],
    free_hosts: set[str],
    multi_tlds: set[str],
    allowlist: set[str] | frozenset[str] = frozenset(),
) -> str | None:
    """Ekstrak domain target yang aman diperiksa dan tidak melanggar pagar pengaman."""
    raw = (raw_host_or_url or "").strip()
    if "://" in raw:
        raw = urllib.parse.urlparse(raw).hostname or ""
    h = raw.lower().rsplit("@", 1)[-1].lstrip("*.")
    h = re.split(r"[/?#:^*\s]", h, maxsplit=1)[0].strip(".")
    if not h:
        return None
    try:
        h = h.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if not RE_DOMAIN.match(h) or h.endswith(protected_suffixes):
        return None

    parts = h.split(".")
    if len(parts) < 2:
        return None
    s2 = ".".join(parts[-2:])
    s3 = ".".join(parts[-3:]) if len(parts) >= 3 else ""

    if s2 in free_hosts:
        if len(parts) < 3 or parts[-3] in {"www", "m"}:
            return None
        target = ".".join(parts[-3:])
    elif s3 in free_hosts:
        if len(parts) < 4 or parts[-4] in {"www", "m"}:
            return None
        target = ".".join(parts[-4:])
    elif s2 in multi_tlds:
        if len(parts) < 3:
            return None
        target = ".".join(parts[-3:])
    else:
        target = s2

    guard = protected_domains | set(allowlist)
    if is_subdomain_of(target, guard):
        return None
    return target if RE_DOMAIN.match(target) else None
  

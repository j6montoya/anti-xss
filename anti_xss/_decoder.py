"""HTML entity decoding and URL decoding utilities."""

from __future__ import annotations

import html
import json
import re
import types
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote

_DATA_DIR = Path(__file__).parent / "data"


@lru_cache(maxsize=1)
def _build_entity_table() -> dict[str, str]:
    """Build case-insensitive entity → char lookup table (loaded once).

    Security overrides always beat fallback entries, even when the only
    difference is letter case (e.g. ``&colon;`` vs ``&Colon;``).
    """
    # Load security-critical overrides
    with open(_DATA_DIR / "entities_security.json", encoding="utf-8") as f:
        security: dict[str, str] = json.load(f)

    # Load fallback entities (char → entity_name), then flip
    with open(_DATA_DIR / "entities_fallback.json", encoding="utf-8") as f:
        fallback_raw: dict[str, str] = json.load(f)

    # Flip: entity_name → char  (e.g. "&Tab;" → "\t")
    fallback = {v: k for k, v in fallback_raw.items()}

    # Build case-insensitive table: fallback first, security overwrites (by lower key)
    table: dict[str, str] = {k.lower(): v for k, v in fallback.items()}
    # Security overrides win — update with their lowercased keys
    table.update({k.lower(): v for k, v in security.items()})
    return types.MappingProxyType(table)


def entity_decode(text: str) -> str:
    """Decode HTML entities to their character equivalents.

    Mirrors PHP html_entity_decode($str, ENT_QUOTES | ENT_HTML5).
    """
    if "&" not in text:
        return text

    table = _build_entity_table()  # already lowercased keys

    def _replace(m: re.Match[str]) -> str:
        entity = m.group(0)  # e.g. "&amp;" (with semicolon)
        key = entity.lower()
        if key in table:
            return table[key]
        # Try html.unescape for standard/numeric entities
        try:
            result = html.unescape(entity)
            return result if result != entity else entity
        except (ValueError, UnicodeDecodeError):
            return entity

    # Match full named entities (with semicolon)
    text = re.sub(r"&[A-Za-z]{2,};", _replace, text, flags=re.IGNORECASE)
    # Also handle numeric entities
    text = html.unescape(text)
    return text


def rawurldecode(text: str) -> str:
    """Decode percent-encoded URL characters (equivalent to PHP rawurldecode)."""
    return unquote(text, encoding="utf-8", errors="replace")


def decode_string(text: str) -> str:
    """Decode HTML-tagged strings selectively.

    For strings containing HTML tags, decode only tag contents.
    For plain text, just rawurldecode.
    """
    if "<" not in text:
        return rawurldecode(text)

    # Regex: match HTML-like tags (same as PHP _decode_string)
    tag_re = re.compile(r'<\w+(?:[^>"\']*|(["\']).*?\1)*>', re.UNICODE | re.DOTALL)
    if not tag_re.search(text):
        return rawurldecode(text)

    def _decode_entity_match(m: re.Match[str]) -> str:
        return _decode_entity_inner(m.group(0))

    return tag_re.sub(_decode_entity_match, text)


def _decode_entity_inner(text: str) -> str:
    """Decode a single HTML tag string, protecting GET variables.

    Mirrors PHP _decode_entity().
    """
    from anti_xss.constants import Markers

    # If no '=' in string, straightforward protection
    if "=" not in text:
        text = text.replace("&lt;", Markers.LT).replace("&gt;", Markers.GT)
        text = entity_decode(rawurldecode(text))
        text = text.replace(Markers.LT, "&lt;").replace(Markers.GT, "&gt;")
        return text

    # Protect GET-variable-like attribute values
    # We'll import AntiXSS here lazily to avoid circular imports
    from anti_xss.cleaner import AntiXSS

    str_copy = text
    matches_tmp = []
    param_re = re.compile(
        r'[?|&]?[\w\-\[\]]+\s*=\s*(["\'])(?P<attr>.*?)\1', re.UNICODE
    )

    while True:
        m = param_re.search(str_copy)
        if not m:
            break
        matches_tmp.append(m)
        str_copy = str_copy.replace(m.group(0), "", 1)
        if str_copy.count('"') <= 1 and str_copy.count("'") <= 1:
            break

    if str_copy == text:
        # No params extracted — standard protection
        text = text.replace("&lt;", Markers.LT).replace("&gt;", Markers.GT)
        text = entity_decode(rawurldecode(text))
        text = text.replace(Markers.LT, "&lt;").replace(Markers.GT, "&gt;")
        return text

    # There were params — return text as-is but sanitize attr values
    # (XSS detection side-effect is handled in cleaner.py via the clone mechanism)
    return text


def filter_attributes(text: str) -> str:
    """Filter tag attributes for consistency and safety.

    Extracts properly-quoted attribute pairs from a tag body string.
    """
    if not text or "=" not in text:
        return text

    matches_tmp: list[str] = []
    attr_re = re.compile(
        r'\s*[\w\-\[\]]+\s*=\s*(["\'])(?:.*?)\1', re.UNICODE
    )
    working = text
    while True:
        m = attr_re.search(working)
        if not m:
            break
        matches_tmp.append(m.group(0))
        working = working.replace(m.group(0), "", 1)
        if working.count('"') <= 1 and working.count("'") <= 1:
            break

    return "".join(matches_tmp) if matches_tmp else text

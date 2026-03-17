"""Naughty HTML sanitisation."""

from __future__ import annotations

import re

import regex  # type: ignore[import-untyped]

from anti_xss.config import XSSConfig

# Currency/number chars allowed after bare <
_SAFE_AFTER_LT = (
    r"[ .,\d=%€$₢₣£₤₶ℳ₥₦₧₨රුரூ௹रू₹૱₩₪₸₫֏₭₺₼₮₯₰₷₱﷼₲₾₳₴₽₵₡¢¥円৳元៛₠¤฿؋]"
)


def sanitize_naughty_html(text: str, config: XSSConfig, cache, xss_found: bool | None = None):
    """Replace evil HTML tags with entity-encoded equivalents.

    Returns (cleaned_text, xss_found).
    """
    str_end = ""

    while True:
        original = text

        if "<" not in text and ">" not in text:
            return text, xss_found

        # Build cached tag list pattern
        if not cache.evil_html_tags_str:
            cache.evil_html_tags_str = "|".join(re.escape(t) for t in config.evil_html_tags)

        tags_pattern = cache.evil_html_tags_str

        # Step 1: Replace known evil tags
        text = regex.sub(
            rf"<(?P<start>/*\s*)(?P<tagName>{tags_pattern})(?P<end>[^><]*)(?P<rest>[><]*)",
            lambda m: _naughty_html_callback(m, config),
            text,
            flags=regex.IGNORECASE | regex.UNICODE | regex.DOTALL,
        )

        if "<" not in text:
            return text, xss_found

        if xss_found and text.strip() == "<":
            return "", xss_found

        # Step 2: Close or encode unclosed / unknown tags
        do_not_close_lower = frozenset(t.lower() for t in config.do_not_close_html_tags)
        text = regex.sub(
            r"<(?!!--|!\[)((?P<start>/*\s*)((?P<tagName>[\p{L}:]+)(?=[^\p{L}]|$|)|.+)[^\s\"'\p{L}>/=]*[^>]*)(?P<closeTag>>)?",
            lambda m: _close_html_callback(m, do_not_close_lower),
            text,
            flags=regex.IGNORECASE | regex.UNICODE | regex.DOTALL,
        )

        if text == str_end:
            return text, xss_found

        str_end = text

        if original == text:
            break

    return text, xss_found


def _naughty_html_callback(m: re.Match[str], config: XSSConfig) -> str:
    """Encode a matched evil tag."""
    full = m.group(0)
    tag_name = m.group("tagName")

    # Skip edge-cases where it's not actually a tag
    if (
        "=" not in full
        and " " not in full
        and ":" not in full
        and "/" not in full
        and "\\" not in full
        and full.lower() != f"<{tag_name.lower()}>"
        and full.lower() != f"</{tag_name.lower()}>"
        and full.lower() != f"<{tag_name.lower()}<"
    ) or regex.search(rf"<\/?{re.escape(tag_name)}\p{{L}}+>", full, flags=regex.IGNORECASE | regex.UNICODE):
        return full

    rest = m.group("rest").replace(">", "&gt;")
    return "&lt;" + m.group("start") + tag_name + m.group("end") + rest


def _close_html_callback(m: re.Match[str], do_not_close_lower: frozenset[str]) -> str:
    """Close or encode tags without a proper close-brace, unless safe."""
    tag_name = m.group("tagName") or ""
    if tag_name and tag_name.lower() in do_not_close_lower:
        return m.group(0)

    close_tag = m.group("closeTag") or ""
    inner = m.group(1)

    if not close_tag:
        # Allow things like "< $2.20" or "< 1 year"
        safe_pattern = (
            rf"^{_SAFE_AFTER_LT}*$"
            rf"|^{_SAFE_AFTER_LT}+\p{{L}}*\s*$"
        )
        if regex.match(safe_pattern, inner, flags=regex.UNICODE):
            sanitized = inner.replace(">", "&gt;").replace("<", "&lt;")
            return "<" + sanitized

        sanitized = inner.replace(">", "&gt;").replace("<", "&lt;")
        return "&lt;" + sanitized

    sanitized = inner.replace(">", "&gt;").replace("<", "&lt;")
    return "<" + sanitized + ">"

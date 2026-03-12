"""Evil HTML attribute removal."""

from __future__ import annotations

import re

import regex  # type: ignore[import-untyped]

from anti_xss.config import XSSConfig


def _build_evil_attrs_str(config: XSSConfig) -> str:
    """Build the combined evil-attributes regex string (with event handlers)."""
    parts = list(config.evil_attributes_regex)
    # Append event handlers with optional trailing \w* for variations
    parts += [e + r"\w*" for e in config.never_allowed_on_events_afterwards]
    escaped = []
    for p in parts:
        if p.endswith(r"\w*"):
            # Keep the \w* unescaped, escape only the prefix
            escaped.append(re.escape(p[:-3]) + r"\w*")
        else:
            escaped.append(re.escape(p))
    return "|".join(escaped)


def remove_evil_attributes(text: str, config: XSSConfig, cache) -> str:
    """Remove evil HTML attributes (style, onclick, xmlns, etc.)."""

    # Step 1: handle style= specifically first (quoted values)
    if "style" in text.lower() and "style" in config.evil_attributes_regex:
        while True:
            result, count = regex.subn(
                r"(<[^>]+)(?<!\p{L})(style\s*=\s*\"(?:[^\"]*?)\"|style\s*=\s*'(?:[^']*?)')",
                r"\1" + config.replacement,
                text,
                flags=regex.IGNORECASE | regex.UNICODE,
            )
            text = result
            if count == 0:
                break

    # Build combined pattern string (cached)
    if not cache.evil_attributes_str:
        cache.evil_attributes_str = _build_evil_attrs_str(config)

    attrs_pattern = cache.evil_attributes_str

    # Step 2: loop until no more replacements
    while True:
        total = 0

        # Pattern A: inside a tag, evil-attr followed by quoted value
        # Groups: (1=leading)(2=tag-open) [attr=quoted] (3=trailing)
        pat_a = (
            rf"(.*)((?:<[^>]+)(?<!\p{{L}}))"
            rf"(?:{attrs_pattern})"
            rf"(?:\s*=\s*)(?:'(?:.*?)'|\"(?:.*?)\")"
            rf"(.*)"
        )
        try:
            result, c = regex.subn(
                pat_a,
                r"\1\2" + config.replacement + r"\3",
                text,
                flags=regex.IGNORECASE | regex.UNICODE | regex.DOTALL,
            )
            text = result
            total += c
        except regex._regex_core.error:
            # Fallback: no tag context, just remove the attr=val pair
            pat_a_fb = rf"(?:{attrs_pattern})(?:\s*=\s*)(?:'(?:.*?)'|\"(?:.*?)\")"
            result, c = regex.subn(
                pat_a_fb,
                config.replacement,
                text,
                flags=regex.IGNORECASE | regex.UNICODE | regex.DOTALL,
            )
            text = result
            total += c

        # Pattern B: inside a tag, evil-attr followed by unquoted value
        # Groups: (1=leading)(2=tag-open) [attr=unquoted]
        pat_b = (
            rf"(.*?)(<[^>]+)"
            rf"(?<!\p{{L}})(?:{attrs_pattern})"
            rf"\s*=\s*(?:[^\s>]*)"
        )
        try:
            result, c = regex.subn(
                pat_b,
                r"\1\2" + config.replacement,
                text,
                flags=regex.IGNORECASE | regex.UNICODE | regex.DOTALL,
            )
            text = result
            total += c
        except regex._regex_core.error:
            # Fallback: just remove attr=val
            pat_b_fb = rf"(?<!\p{{L}})(?:{attrs_pattern})\s*=\s*(?:[^\s>]*)"
            result, c = regex.subn(
                pat_b_fb,
                config.replacement,
                text,
                flags=regex.IGNORECASE | regex.UNICODE | regex.DOTALL,
            )
            text = result
            total += c

        if total == 0:
            break

    return text

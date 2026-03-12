"""JavaScript-specific sanitisation functions."""

from __future__ import annotations

import re

import regex  # type: ignore[import-untyped]  # for \p{L} support

from anti_xss.config import XSSConfig
from anti_xss.constants import EXPLODED_WORDS, NAUGHTY_JS_PATTERNS


# Cache for exploded-word patterns: (word, spacing_regex) → (chunk_pattern, chars)
_WORD_CHUNK_CACHE: dict[tuple[str, str], tuple[str, list[str]]] = {}


def compact_exploded_javascript(text: str, config: XSSConfig) -> str:
    """Compact exploded obfuscated words like 'j a v a s c r i p t' → 'javascript'."""
    sp = config.spacing_regex

    for word in EXPLODED_WORDS:
        cache_key = (word, sp)
        if cache_key not in _WORD_CHUNK_CACHE:
            # Build chunk pattern: each char separated by the spacing regex
            chunk = sp.join(re.escape(c) for c in word)
            _WORD_CHUNK_CACHE[cache_key] = (chunk, list(word))

        chunk_pattern, chars = _WORD_CHUNK_CACHE[cache_key]

        # Quick check: all chars must be present (case-insensitive)
        if len(text) <= 30:
            if any(c.lower() not in text.lower() for c in chars):
                continue

        pattern = (
            r"(?P<before>[^\p{L}]|^)"
            r"(?P<word>" + chunk_pattern + r")"
            r"(?P<after>[^\p{L}@.!?'\s]|$)"
        )

        def _callback(m: re.Match[str]) -> str:
            word_part = regex.sub(sp, "", m.group("word"), flags=regex.IGNORECASE | regex.UNICODE)
            return m.group("before") + word_part + m.group("after")

        text = regex.sub(
            pattern, _callback, text, flags=regex.IGNORECASE | regex.UNICODE | regex.MULTILINE
        )

    return text


def remove_disallowed_javascript(text: str, config: XSSConfig) -> str:
    """Remove disallowed javascript in links, images, audio, video and script tags."""
    while True:
        original = text

        if "<a" in text.lower():
            text = _process_tag(text, "a", "href", config)

        if "<img" in text.lower():
            text = _process_img_tag(text, config)

        if "<audio" in text.lower():
            text = _process_tag(text, "audio", "src", config)

        if "<video" in text.lower():
            text = _process_tag(text, "video", "src", config)

        if "<source" in text.lower():
            text = regex.sub(
                r"<source[^\p{L}@]+([^>]*)(?:\s?/?>|$)",
                lambda m: _js_removal_callback(m, "src", config),
                text,
                flags=regex.IGNORECASE | regex.UNICODE,
            )

        if "script" in text.lower():
            # Remove <script ...> tags (also handles %3C, ¼ for <)
            text = regex.sub(
                r"(?:%3C|¼|<)\s*script[^\p{L}@]+(?:[^>]*)(?:\s?/?(?:%3E|¾|>)|$)",
                config.replacement,
                text,
                flags=regex.IGNORECASE | regex.UNICODE,
            )
        if "script" in text.lower():
            text = regex.sub(
                r"(?:%3C|¼|<)[^\p{L}@]*/*[^\p{L}@]*(?:script[^\p{L}@]+).*(?:%3E|¾|>)?",
                config.replacement,
                text,
                flags=regex.IGNORECASE | regex.UNICODE | regex.DOTALL,
            )

        if original == text:
            break

    return text


def _process_tag(text: str, tag: str, attr: str, config: XSSConfig) -> str:
    """Process a media/link tag for disallowed JS."""
    pattern = rf"<{tag}[^\p{{L}}@>]+([^>]*?)(?:>|$)"
    return regex.sub(
        pattern,
        lambda m: _js_removal_callback(m, attr, config),
        text,
        flags=regex.IGNORECASE | regex.UNICODE,
    )


def _process_img_tag(text: str, config: XSSConfig) -> str:
    """Process img tags, allowing data:image/... base64."""

    def _img_callback(m: re.Match[str]) -> str:
        attrs = m.group(1)
        if "base64" in attrs and regex.search(
            r"""(["\'])?data\s*:\s*(?:image\s*\/.*)[^\1]*base64[^\1]*,[^\1]*\1?""",
            attrs,
            flags=regex.IGNORECASE | regex.UNICODE | regex.DOTALL,
        ):
            return m.group(0)
        return _js_removal_callback(m, "src", config)

    return regex.sub(
        r"<img[^\p{L}@]+([^>]*?)(?:\s?/?>|$)",
        _img_callback,
        text,
        flags=regex.IGNORECASE | regex.UNICODE,
    )


def _js_removal_callback(
    m: re.Match[str], search: str, config: XSSConfig, xss_found_setter=None
) -> str:
    """Sanitize a tag match for JS in a specific attribute.

    xss_found_setter is a callable(bool) passed from the cleaner to propagate
    XSS detection without circular imports.
    """
    if not m.group(0):
        return ""

    from anti_xss._decoder import filter_attributes

    replacer = filter_attributes(m.group(1))

    search_lower = search.lower()
    if f"{search}=" in m.group(1).lower():
        # Try to extract and validate the href/src value
        link_re = re.compile(
            rf"{search}=(?P<wrapper>['\"|])(?P<link>.*?)(?P=wrapper)",
            re.IGNORECASE | re.DOTALL,
        )
        inner = link_re.search(m.group(1))
        found_bad = False

        if inner:
            need_protection = True
            link_val = inner.group("link").replace(" ", "%20")

            # Check if it looks like a safe URL (no script, no colon except http/https)
            no_proto = inner.group(0).replace("http://", "").replace("https://", "")
            if "script" not in inner.group(0) and ":" not in no_proto:
                # Looks safe enough
                need_protection = False

            if need_protection:
                # Clone-and-test: create a sibling AntiXSS to check the value
                from anti_xss.cleaner import AntiXSS

                tmp = AntiXSS(_clone_config=config)
                tmp.xss_clean(inner.group(0))
                if tmp.is_xss_found() is True:
                    found_bad = True
                    if xss_found_setter:
                        xss_found_setter(True)
                    replacer = link_re.sub(
                        f'{search}="{config.replacement}"', replacer
                    )

        if not found_bad:
            # Check for JS callback patterns
            call_parts = [
                c + ":"
                for c in config.never_allowed_call_strings
                if c.lower() in m.group(0).lower()
            ]
            cb_pattern = re.compile(
                rf"{search}=.*(?:{'|'.join(call_parts + config.never_allowed_js_callback_regex)})",
                re.IGNORECASE | re.UNICODE | re.DOTALL,
            )
            if cb_pattern.search(m.group(1)):
                replacer = cb_pattern.sub(f'{search}="{config.replacement}"', replacer)

    # Preserve trailing slash
    orig = m.group(0)
    attrs_str = m.group(1)
    if orig.endswith(" />") and attrs_str.endswith(" /") and not replacer.endswith(" /"):
        replacer += " /"
    elif orig.endswith("/>") and attrs_str.endswith("/") and not replacer.endswith("/"):
        replacer += "/"

    return orig.replace(m.group(1), replacer, 1)


def sanitize_naughty_javascript(text: str, config: XSSConfig) -> str:
    """Encode parentheses of dangerous JS functions so they become non-executable."""
    if "(" not in text:
        return text

    patterns = NAUGHTY_JS_PATTERNS
    if not any(p.lower() in text.lower() for p in patterns):
        return text

    pat = r"(?<!\p{L})(" + "|".join(re.escape(p) for p in patterns) + r")(\s*)\((.*)\)"
    return regex.sub(
        pat,
        r"\1\2&#40;\3&#41;",
        text,
        flags=regex.IGNORECASE | regex.UNICODE | regex.DOTALL,
    )

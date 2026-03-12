"""AntiXSS — main cleaner class."""

from __future__ import annotations

import copy
import re
import warnings

import regex  # type: ignore[import-untyped]

from anti_xss._cache import RegexCache
from anti_xss._normalizer import (
    decode_utf7,
    remove_bom,
    remove_invisible_chars,
    replace_invalid_utf8,
    strip_4byte_chars,
)
from anti_xss._decoder import decode_string
from anti_xss._sanitizers.attributes import remove_evil_attributes
from anti_xss._sanitizers.html import sanitize_naughty_html
from anti_xss._sanitizers.javascript import (
    compact_exploded_javascript,
    remove_disallowed_javascript,
    sanitize_naughty_javascript,
)
from anti_xss.config import XSSConfig, default_config
from anti_xss.constants import Markers


class AntiXSS:
    """XSS sanitiser — Python port of voku/anti-xss (PHP)."""

    def __init__(self, _clone_config: XSSConfig | None = None) -> None:
        if _clone_config is not None:
            # Shallow clone for sub-checks (avoids mutating parent state)
            self._config = copy.copy(_clone_config)
        else:
            self._config = default_config()

        self._xss_found: bool | None = None
        self._cache = RegexCache()

    # ------------------------------------------------------------------
    # Public fluent API
    # ------------------------------------------------------------------

    def set_replacement(self, string: str) -> "AntiXSS":
        self._config.replacement = string
        # Re-init never_allowed_str / regex with new replacement
        fresh = default_config(string)
        self._config.never_allowed_str = fresh.never_allowed_str
        self._config.never_allowed_regex = fresh.never_allowed_regex
        self._cache.invalidate_all()
        return self

    def set_stripe_4byte_chars(self, value: bool) -> "AntiXSS":
        self._config.stripe_4byte_chars = value
        return self

    def set_strip_4byte_chars(self, value: bool) -> "AntiXSS":
        """Alias for set_stripe_4byte_chars (corrected spelling)."""
        return self.set_stripe_4byte_chars(value)

    def add_evil_html_tags(self, strings: list[str]) -> "AntiXSS":
        if strings:
            self._config.evil_html_tags = strings + self._config.evil_html_tags
            self._cache.invalidate_evil_html_tags()
        return self

    def remove_evil_html_tags(self, strings: list[str]) -> "AntiXSS":
        if strings:
            self._config.evil_html_tags = [
                t for t in self._config.evil_html_tags if t not in strings
            ]
            self._cache.invalidate_evil_html_tags()
        return self

    def add_evil_attributes(self, strings: list[str]) -> "AntiXSS":
        if strings:
            self._config.evil_attributes_regex = strings + self._config.evil_attributes_regex
            self._cache.invalidate_evil_attributes()
        return self

    def remove_evil_attributes(self, strings: list[str]) -> "AntiXSS":
        if strings:
            self._config.evil_attributes_regex = [
                a for a in self._config.evil_attributes_regex if a not in strings
            ]
            self._cache.invalidate_evil_attributes()
        return self

    def add_never_allowed_regex(self, strings: dict[str, str]) -> "AntiXSS":
        if strings:
            self._config.never_allowed_regex = {**strings, **self._config.never_allowed_regex}
            self._cache.invalidate_never_allowed_regex()
        return self

    def remove_never_allowed_regex(self, strings: list[str]) -> "AntiXSS":
        if strings:
            self._config.never_allowed_regex = {
                k: v for k, v in self._config.never_allowed_regex.items() if k not in strings
            }
            self._cache.invalidate_never_allowed_regex()
        return self

    def add_never_allowed_on_events_afterwards(self, strings: list[str]) -> "AntiXSS":
        if strings:
            self._config.never_allowed_on_events_afterwards = (
                strings + self._config.never_allowed_on_events_afterwards
            )
            self._cache.invalidate_evil_attributes()
        return self

    def remove_never_allowed_on_events_afterwards(self, strings: list[str]) -> "AntiXSS":
        if strings:
            self._config.never_allowed_on_events_afterwards = [
                e for e in self._config.never_allowed_on_events_afterwards if e not in strings
            ]
            self._cache.invalidate_evil_attributes()
        return self

    def add_never_allowed_str_afterwards(self, strings: list[str]) -> "AntiXSS":
        if strings:
            self._config.never_allowed_str_afterwards = (
                strings + self._config.never_allowed_str_afterwards
            )
        return self

    def remove_never_allowed_str_afterwards(self, strings: list[str]) -> "AntiXSS":
        if strings:
            self._config.never_allowed_str_afterwards = [
                s for s in self._config.never_allowed_str_afterwards if s not in strings
            ]
        return self

    def add_never_allowed_call_strings(self, strings: list[str]) -> "AntiXSS":
        if strings:
            self._config.never_allowed_call_strings = (
                strings + self._config.never_allowed_call_strings
            )
        return self

    def remove_never_allowed_call_strings(self, strings: list[str]) -> "AntiXSS":
        if strings:
            self._config.never_allowed_call_strings = [
                s for s in self._config.never_allowed_call_strings if s not in strings
            ]
        return self

    def add_never_allowed_js_callback_regex(self, strings: list[str]) -> "AntiXSS":
        if strings:
            self._config.never_allowed_js_callback_regex = (
                strings + self._config.never_allowed_js_callback_regex
            )
        return self

    def remove_never_allowed_js_callback_regex(self, strings: list[str]) -> "AntiXSS":
        if strings:
            self._config.never_allowed_js_callback_regex = [
                s for s in self._config.never_allowed_js_callback_regex if s not in strings
            ]
        return self

    def add_do_not_close_html_tags(self, strings: list[str]) -> "AntiXSS":
        if strings:
            self._config.do_not_close_html_tags = (
                strings + self._config.do_not_close_html_tags
            )
        return self

    def remove_do_not_close_html_tags(self, strings: list[str]) -> "AntiXSS":
        if strings:
            self._config.do_not_close_html_tags = [
                t for t in self._config.do_not_close_html_tags if t not in strings
            ]
        return self

    def is_xss_found(self) -> bool | None:
        """Return True/False/None depending on last xss_clean() run."""
        return self._xss_found

    # Alias for PHP compatibility
    def isXssFound(self) -> bool | None:  # noqa: N802
        return self._xss_found

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------

    def xss_clean(self, data: str | list[str]) -> str | list[str]:
        """Sanitize input data to prevent XSS.

        Accepts a string or list of strings. Returns same type.
        """
        self._xss_found = None

        if isinstance(data, list):
            result = []
            for item in data:
                already = self._xss_found is True
                cleaned = self.xss_clean(item)
                if already:
                    self._xss_found = True
                result.append(cleaned)
            return result

        old_backup = data

        while True:
            old = data
            data = self._do(data)
            if old == data:
                break

        if self._xss_found is not True:
            data = old_backup

        return data

    # ------------------------------------------------------------------
    # Internal pipeline
    # ------------------------------------------------------------------

    def _do(self, text: str) -> str:
        text = str(text)

        # Skip pure integers / floats
        try:
            if str(int(text)) == text or str(float(text)) == text:
                if self._xss_found is not True:
                    self._xss_found = False
                return text
        except (ValueError, OverflowError):
            pass

        if not text:
            if self._xss_found is not True:
                self._xss_found = False
            return text

        # Step 1: Remove BOM
        text = remove_bom(text)

        # Step 2: Replace invalid UTF-8 / replacement chars
        text = replace_invalid_utf8(text)

        # Step 3: Remove invisible characters
        text = remove_invisible_chars(text, replace_with_space=True)

        # Step 4: Decode UTF-7
        text = decode_utf7(text)

        # Step 5: Decode string (URL + HTML entities for tags)
        text = decode_string(text)

        # Step 6: Strip 4-byte chars if enabled
        if self._config.stripe_4byte_chars:
            text = strip_4byte_chars(text)

        backup = text

        # Loop until stable
        while True:
            prev = text

            # Step 7: Compact exploded javascript
            text = compact_exploded_javascript(text, self._config)

            # Step 8: Remove disallowed javascript
            text = remove_disallowed_javascript(text, self._config)

            # Step 9: Never-allowed strings/regex
            text = self._do_never_allowed(text)

            # Step 10: Remove evil attributes
            text = remove_evil_attributes(text, self._config, self._cache)

            # Step 11: Sanitize naughty javascript
            text = sanitize_naughty_javascript(text, self._config)

            # Step 12: Sanitize naughty HTML
            text, self._xss_found = sanitize_naughty_html(
                text, self._config, self._cache, self._xss_found
            )

            # Step 13: Afterwards cleanup
            text = self._do_never_allowed_afterwards(text)

            if prev == text:
                break

        if self._xss_found is not True:
            self._xss_found = text != backup

        return text

    def _do_never_allowed(self, text: str) -> str:
        """Apply never-allowed strings and regex patterns."""
        cfg = self._config

        # Case-insensitive string replacements
        for search, replace in cfg.never_allowed_str.items():
            if search.lower() in text.lower():
                text = re.sub(re.escape(search), replace, text, flags=re.IGNORECASE)

        # Protocol call strings: javascript:, vbscript:, etc.
        call_found = [c for c in cfg.never_allowed_call_strings if c.lower() in text.lower()]
        if call_found:
            call_pat = "|".join(re.escape(c) for c in call_found)
            text = regex.sub(
                rf"([^\p{{L}}]|^)(?:{call_pat})\s*:(?:.*?([/\\;()'\">]|$))",
                r"\1" + cfg.replacement + r"\2",
                text,
                flags=regex.IGNORECASE | regex.UNICODE | regex.DOTALL,
            )

        # Never-allowed regex patterns
        combined: list[str] = []
        individual: list[str] = []  # patterns with named groups → apply alone
        for pattern, replacement in cfg.never_allowed_regex.items():
            if replacement == cfg.replacement:
                if "(?P<" in pattern:
                    individual.append(pattern)
                else:
                    combined.append(pattern)
            else:
                try:
                    text = regex.sub(pattern, replacement, text, flags=regex.IGNORECASE | regex.DOTALL | regex.UNICODE)
                except regex.error as e:
                    warnings.warn(f"Invalid never_allowed_regex pattern {pattern!r}: {e}", stacklevel=2)

        for pattern in individual:
            try:
                text = regex.sub(pattern, cfg.replacement, text, flags=regex.IGNORECASE | regex.UNICODE | regex.DOTALL)
            except regex.error as e:
                warnings.warn(f"Invalid never_allowed_regex pattern {pattern!r}: {e}", stacklevel=2)

        if combined:
            if not self._cache.never_allowed_regex_str:
                self._cache.never_allowed_regex_str = "|".join(combined)
            try:
                text = regex.sub(
                    self._cache.never_allowed_regex_str,
                    cfg.replacement,
                    text,
                    flags=regex.IGNORECASE | regex.UNICODE | regex.DOTALL,
                )
            except regex.error as e:
                warnings.warn(f"Invalid never_allowed_regex combined pattern: {e}", stacklevel=2)

        return text

    def _do_never_allowed_afterwards(self, text: str) -> str:
        """Apply afterwards restrictions (event handlers + script tags)."""
        cfg = self._config

        if "on" in text.lower():
            # Group events by their first 3 chars for fast prefix checking
            chunks: dict[str, list[str]] = {}
            for event in cfg.never_allowed_on_events_afterwards:
                prefix = event[:3].lower()
                chunks.setdefault(prefix, []).append(event)

            for prefix, events in chunks.items():
                if prefix not in text.lower():
                    continue
                if not any(e.lower() in text.lower() for e in events):
                    continue

                escaped_events = "|".join(re.escape(e) for e in events)
                event_pat = (
                    r"(?P<before>[^\p{L}@.!?>]|^)"
                    rf"(?:{escaped_events})"
                    r"(?P<after>"
                    r"\(.*?\)"
                    r"|.*?>"
                    r"|(?:\s|\[.*?\])*?=(?:\s|\[.*?\])*?"
                    r"|(?:\s|\[.*?\])*?&equals;(?:\s|\[.*?\])*?"
                    r"|[^\p{L}]*?=[^\p{L}]*?"
                    r"|[^\p{L}]*?&equals;[^\p{L}]*?"
                    r"|$|\s*?>*?$)"
                )

                while True:
                    result, count = regex.subn(
                        event_pat,
                        r"\g<before>" + cfg.replacement + r"\g<after>",
                        text,
                        flags=regex.IGNORECASE | regex.UNICODE | regex.DOTALL,
                    )
                    text = result
                    if count == 0:
                        break

        # Also replace encoded script tags
        for s in cfg.never_allowed_str_afterwards:
            if s.lower() in text.lower():
                text = re.sub(re.escape(s), cfg.replacement, text, flags=re.IGNORECASE)

        return text

    def __copy__(self) -> "AntiXSS":
        """Shallow copy for sub-checking without polluting parent state."""
        new = AntiXSS.__new__(AntiXSS)
        new._config = copy.deepcopy(self._config)
        new._xss_found = None
        new._cache = RegexCache()
        return new

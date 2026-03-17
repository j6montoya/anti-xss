"""RegexCache: compiled re.Pattern cache with explicit invalidation."""

from __future__ import annotations

import re
import threading
from typing import Callable


class RegexCache:
    """Thread-safe cache of compiled regex patterns."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cache: dict[str, re.Pattern[str]] = {}

        # Derived combined-pattern strings (invalidated when source lists change)
        self.evil_attributes_str: str = ""
        self.never_allowed_regex_str: str = ""
        self.evil_html_tags_str: str = ""

    def get(self, pattern: str, flags: int = 0) -> re.Pattern[str]:
        key = f"{flags}:{pattern}"
        with self._lock:
            if key not in self._cache:
                self._cache[key] = re.compile(pattern, flags)
            return self._cache[key]

    def invalidate_evil_attributes(self) -> None:
        self.evil_attributes_str = ""

    def invalidate_never_allowed_regex(self) -> None:
        self.never_allowed_regex_str = ""

    def invalidate_evil_html_tags(self) -> None:
        self.evil_html_tags_str = ""

    def invalidate_all(self) -> None:
        self.evil_attributes_str = ""
        self.never_allowed_regex_str = ""
        self.evil_html_tags_str = ""
        with self._lock:
            self._cache.clear()

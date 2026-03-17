"""XSSConfig dataclass and default_config() factory."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

_DATA_DIR = Path(__file__).parent / "data"


@lru_cache(maxsize=None)
def _load(name: str) -> list | dict:
    with open(_DATA_DIR / f"{name}.json", encoding="utf-8") as f:
        return json.load(f)


@dataclass
class XSSConfig:
    replacement: str = ""
    stripe_4byte_chars: bool = False

    # Mutable lists/dicts — populated by default_config()
    evil_html_tags: list[str] = field(default_factory=list)
    evil_attributes_regex: list[str] = field(default_factory=list)
    never_allowed_str: dict[str, str] = field(default_factory=dict)
    never_allowed_regex: dict[str, str] = field(default_factory=dict)
    never_allowed_call_strings: list[str] = field(default_factory=list)
    never_allowed_js_callback_regex: list[str] = field(default_factory=list)
    never_allowed_on_events_afterwards: list[str] = field(default_factory=list)
    never_allowed_str_afterwards: list[str] = field(default_factory=list)
    do_not_close_html_tags: list[str] = field(default_factory=list)

    # Spacing regex used in compact_exploded_javascript
    spacing_regex: str = r'(?:\s|"|\'|\+|&#x0[9A-F];|%0[9a-f])*?'


def default_config(replacement: str = "") -> XSSConfig:
    """Build a default XSSConfig loading all data from JSON files."""
    never_allowed_str_raw: dict[str, str] = _load("never_allowed_str")  # type: ignore[assignment]
    # Replace __REPLACEMENT__ placeholder with actual replacement value
    never_allowed_str = {
        k: (replacement if v == "" else v)
        for k, v in never_allowed_str_raw.items()
    }

    never_allowed_regex_raw: dict[str, str] = _load("never_allowed_regex")  # type: ignore[assignment]
    never_allowed_regex = {
        k: (replacement if v == "__REPLACEMENT__" else v)
        for k, v in never_allowed_regex_raw.items()
    }

    return XSSConfig(
        replacement=replacement,
        evil_html_tags=list(_load("evil_tags")),  # type: ignore[arg-type]
        evil_attributes_regex=list(_load("evil_attrs")),  # type: ignore[arg-type]
        never_allowed_str=never_allowed_str,
        never_allowed_regex=never_allowed_regex,
        never_allowed_call_strings=list(_load("call_strings")),  # type: ignore[arg-type]
        never_allowed_js_callback_regex=list(_load("js_callback_regex")),  # type: ignore[arg-type]
        never_allowed_on_events_afterwards=list(_load("event_handlers")),  # type: ignore[arg-type]
        never_allowed_str_afterwards=["&lt;script&gt;", "&lt;/script&gt;"],
        do_not_close_html_tags=[],
    )

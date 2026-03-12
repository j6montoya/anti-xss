"""Shared constants for AntiXSS."""

from __future__ import annotations


class Markers:
    GT = "voku::anti-xss::gt"
    LT = "voku::anti-xss::lt"
    STYLE = "voku::anti-xss::STYLE"


# Words to check for exploded-character obfuscation (e.g. "j a v a s c r i p t")
EXPLODED_WORDS: list[str] = [
    "javascript",
    "<script",
    "</script>",
    "base64",
    "document",
    "eval",
]

# Naughty JS function names whose parentheses get encoded
NAUGHTY_JS_PATTERNS: list[str] = [
    "alert",
    "prompt",
    "confirm",
    "cmd",
    "passthru",
    "eval",
    "exec",
    "execScript",
    "setTimeout",
    "setInterval",
    "setImmediate",
    "expression",
    "system",
    "fopen",
    "fsockopen",
    "file",
    "file_get_contents",
    "readfile",
    "unlink",
]

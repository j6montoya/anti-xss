"""Pure normalisation functions: BOM, invalid UTF-8, invisible chars, UTF-7, 4-byte."""

from __future__ import annotations

import base64
import binascii
import re


def remove_bom(text: str) -> str:
    """Remove BOM characters from UTF-8/UTF-16/UTF-32 strings."""
    # UTF-8 BOM  U+FEFF  also handles UTF-16/32 representations already decoded
    return text.lstrip("\ufeff")


def replace_invalid_utf8(text: str) -> str:
    """Replace replacement character (U+FFFD) and encode/decode to strip bad bytes."""
    return text.replace("\ufffd", "")


def remove_invisible_chars(text: str, replace_with_space: bool = True) -> str:
    """Remove invisible / control characters.

    Removes: NUL-BS (\\x00-\\x08), VT (\\x0b), FF (\\x0c), SO-US (\\x0e-\\x1f).
    Tab (\\x09) and LF (\\x0a) and CR (\\x0d) are intentionally preserved.
    """
    replacement = " " if replace_with_space else ""
    # Control chars except \\t (0x09), \\n (0x0a), \\r (0x0d)
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", replacement, text)


def decode_utf7(text: str) -> str:
    """Decode UTF-7 escape sequences like +ADw- → <."""
    if "-" not in text:
        return text
    return re.sub(r"\+([\w]+)-", _repack_utf7_callback, text, flags=re.IGNORECASE)


def _repack_utf7_callback(m: re.Match[str]) -> str:
    encoded = m.group(1)
    try:
        # Add padding so base64 decode works
        padding = 4 - len(encoded) % 4
        padded = encoded + "=" * (padding % 4)
        decoded = base64.b64decode(padded)
    except (ValueError, binascii.Error):
        return m.group(0)

    # Integrity check: re-encode and compare (strip padding)
    reencoded = base64.b64encode(decoded).decode("ascii").rstrip("=")
    if reencoded != encoded.rstrip("="):
        return m.group(0)

    # Process: extract non-null bytes back to ASCII
    result = re.sub(
        rb"^((?:\x00.)*?)((?:[^\x00].)+)",
        _repack_utf7_back,
        decoded,
        flags=re.DOTALL,
    )
    # Remove null bytes (UTF-16 BE padding); try proper UTF-16 BE decode first
    stripped = re.sub(rb"\x00(.)", rb"\1", result)
    try:
        result_str = stripped.decode("utf-8")
    except UnicodeDecodeError:
        result_str = stripped.decode("latin-1")
    return result_str


def _repack_utf7_back(m: re.Match[bytes]) -> bytes:
    unicode_part = m.group(1)
    ascii_part = m.group(2)
    if not unicode_part:
        return ascii_part
    reenc = base64.b64encode(unicode_part).rstrip(b"=")
    return unicode_part + b"+" + reenc + b"-"


def strip_4byte_chars(text: str) -> str:
    """Remove 4-byte (supplementary plane) Unicode characters."""
    return re.sub(r"[\U00010000-\U0010FFFF]", "", text)

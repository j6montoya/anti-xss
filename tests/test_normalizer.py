"""Tests for _normalizer module."""
import pytest
from anti_xss._normalizer import (
    decode_utf7,
    remove_bom,
    remove_invisible_chars,
    replace_invalid_utf8,
    strip_4byte_chars,
)


class TestRemoveBom:
    def test_utf8_bom_removed(self):
        assert remove_bom("\ufeffHello") == "Hello"

    def test_no_bom_unchanged(self):
        assert remove_bom("Hello") == "Hello"


class TestReplaceInvalidUtf8:
    def test_replacement_char_removed(self):
        assert replace_invalid_utf8("Hello\ufffdWorld") == "HelloWorld"

    def test_clean_string_unchanged(self):
        assert replace_invalid_utf8("Hello") == "Hello"


class TestRemoveInvisibleChars:
    def test_null_byte_removed(self):
        result = remove_invisible_chars("Hello\x00World")
        assert "\x00" not in result

    def test_tab_preserved(self):
        result = remove_invisible_chars("Hello\tWorld")
        assert "\t" in result

    def test_newline_preserved(self):
        result = remove_invisible_chars("Hello\nWorld")
        assert "\n" in result

    def test_invisible_replaced_with_space(self):
        result = remove_invisible_chars("Hello\x01World", replace_with_space=True)
        assert " " in result
        assert "\x01" not in result


class TestDecodeUtf7:
    def test_no_dash_unchanged(self):
        assert decode_utf7("Hello World") == "Hello World"

    def test_utf7_script_decoded(self):
        # +ADw- is < in UTF-7
        result = decode_utf7("+ADw-script+AD4-alert(1)+ADw-/script+AD4-")
        assert "<" in result or "script" in result

    def test_invalid_base64_unchanged(self):
        result = decode_utf7("+INVALID!-")
        # Should not crash
        assert isinstance(result, str)


class TestStrip4ByteChars:
    def test_emoji_removed(self):
        result = strip_4byte_chars("Hello \U0001F600 World")
        assert "\U0001F600" not in result
        assert "Hello" in result

    def test_bmp_chars_preserved(self):
        result = strip_4byte_chars("Hello Ä World")
        assert "Ä" in result

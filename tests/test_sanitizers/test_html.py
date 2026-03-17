"""Tests for HTML sanitiser."""
import pytest
from anti_xss import AntiXSS


class TestSanitizeNaughtyHtml:
    def test_script_tag_encoded(self):
        xss = AntiXSS()
        result = xss.xss_clean("<script>alert(1)</script>")
        assert "<script>" not in result.lower()
        assert xss.is_xss_found() is True

    def test_iframe_encoded(self):
        xss = AntiXSS()
        result = xss.xss_clean('<iframe src="evil.html"></iframe>')
        assert "<iframe" not in result.lower()

    def test_img_onerror_cleaned(self):
        xss = AntiXSS()
        result = xss.xss_clean('<img src="x" onerror="alert(1)">')
        assert "onerror" not in result.lower()

    def test_safe_html_preserved(self):
        xss = AntiXSS()
        result = xss.xss_clean("<b>bold</b>")
        # <b> is not an evil tag
        assert "<b>" in result

    def test_svg_encoded(self):
        xss = AntiXSS()
        result = xss.xss_clean("<svg/onload=alert(1)>")
        assert "onload" not in result.lower() or "<svg" not in result.lower()

    def test_bare_lt_preserved(self):
        xss = AntiXSS()
        # "< $2.20" should not be touched
        result = xss.xss_clean("price < $2.20")
        assert "<" in result or "&lt;" in result

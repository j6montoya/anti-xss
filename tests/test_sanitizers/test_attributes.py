"""Tests for evil attribute sanitiser."""
import pytest
from anti_xss import AntiXSS


class TestRemoveEvilAttributes:
    def test_onclick_removed(self):
        xss = AntiXSS()
        result = xss.xss_clean('<div onclick="alert(1)">')
        assert "onclick" not in result.lower()

    def test_style_removed(self):
        xss = AntiXSS()
        result = xss.xss_clean('<div style="color:red">')
        assert 'style=' not in result.lower()

    def test_onerror_removed(self):
        xss = AntiXSS()
        result = xss.xss_clean('<img src="x" onerror="alert(1)">')
        assert "onerror" not in result.lower()

    def test_safe_attr_preserved(self):
        xss = AntiXSS()
        result = xss.xss_clean('<p class="safe">')
        # class is not evil
        assert "class" in result

    def test_formaction_removed(self):
        xss = AntiXSS()
        result = xss.xss_clean('<form action="http://evil.com" formaction="evil">')
        assert "formaction" not in result.lower()

    def test_add_custom_evil_attr(self):
        xss = AntiXSS().add_evil_attributes(["data-custom"])
        result = xss.xss_clean('<div data-custom="evil">')
        assert "data-custom" not in result

    def test_remove_evil_attr_allows_style(self):
        xss = AntiXSS().remove_evil_attributes(["style"])
        result = xss.xss_clean('<div style="color:red">')
        assert "style" in result

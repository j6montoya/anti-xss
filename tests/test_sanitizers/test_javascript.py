"""Tests for javascript sanitiser."""
import pytest
from anti_xss import AntiXSS
from anti_xss._sanitizers.javascript import (
    compact_exploded_javascript,
    sanitize_naughty_javascript,
)
from anti_xss.config import default_config


@pytest.fixture
def cfg():
    return default_config()


class TestCompactExploded:
    def test_compacts_javascript(self, cfg):
        result = compact_exploded_javascript("j a v a s c r i p t", cfg)
        assert "javascript" in result

    def test_normal_text_unchanged(self, cfg):
        text = "Hello World"
        assert compact_exploded_javascript(text, cfg) == text

    def test_compacts_eval(self, cfg):
        result = compact_exploded_javascript("e v a l(x)", cfg)
        assert "eval" in result


class TestSanitizeNaughtyJavascript:
    def test_alert_encoded(self, cfg):
        result = sanitize_naughty_javascript("alert(1)", cfg)
        assert "alert(" not in result or "&#40;" in result

    def test_eval_encoded(self, cfg):
        result = sanitize_naughty_javascript("eval('x')", cfg)
        assert "eval(" not in result or "&#40;" in result

    def test_no_parens_unchanged(self, cfg):
        assert sanitize_naughty_javascript("alert", cfg) == "alert"


class TestRemoveDisallowedJavascript:
    def test_javascript_href_removed(self):
        xss = AntiXSS()
        result = xss.xss_clean('<a href="javascript:alert(1)">click</a>')
        assert "javascript:" not in result.lower()

    def test_safe_href_preserved(self):
        xss = AntiXSS()
        inp = '<a href="https://example.com">link</a>'
        result = xss.xss_clean(inp)
        assert "https://example.com" in result

    def test_data_image_base64_preserved(self):
        xss = AntiXSS()
        inp = '<img src="data:image/png;base64,abc123">'
        result = xss.xss_clean(inp)
        # data:image should be preserved
        assert "data:image" in result or "base64" in result

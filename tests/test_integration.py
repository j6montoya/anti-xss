"""Integration tests — OWASP XSS vectors and equivalence checks."""
import pytest
from anti_xss import AntiXSS


@pytest.fixture
def xss():
    return AntiXSS()


# ---------------------------------------------------------------------------
# OWASP XSS filter evasion vectors
# ---------------------------------------------------------------------------
ATTACK_VECTORS = [
    # Classic script injection
    '<script>alert(1)</script>',
    '<SCRIPT>alert(1)</SCRIPT>',
    # Event handlers
    '<img src="x" onerror="alert(1)">',
    '<body onload="alert(1)">',
    '<svg/onload=alert(1)>',
    # javascript: protocol
    '<a href="javascript:alert(1)">click</a>',
    '<a href="JAVASCRIPT:alert(1)">click</a>',
    # Encoded variants
    '<img src=x onerror=alert&#40;1&#41;>',
    # Data URI attacks
    '<object data="data:text/html,<script>alert(1)</script>">',
    # Expression (IE)
    '<div style="width:expression(alert(1))">',
    # document.cookie
    'document.cookie',
    '(document).cookie',
    # Embedded newlines
    '<scr\nipt>alert(1)</scr\nipt>',
    # Null bytes
    '<scr\x00ipt>alert(1)</scr\x00ipt>',
    # Exploded javascript
    'j a v a s c r i p t:alert(1)',
    # VBScript
    '<img src="vbscript:msgbox(1)">',
    # iframe
    '<iframe src="javascript:alert(1)">',
    # eval with encoding
    'eval(atob("YWxlcnQoMSk="))',
]


@pytest.mark.parametrize("vector", ATTACK_VECTORS)
def test_attack_vector_sanitised(xss, vector):
    """All attack vectors should be detected and modified."""
    result = xss.xss_clean(vector)
    # Either the result changed OR xss_found is True
    detected = (result != vector) or (xss.is_xss_found() is True)
    assert detected, f"Vector not detected: {vector!r}"


# ---------------------------------------------------------------------------
# Safe content must pass through unchanged
# ---------------------------------------------------------------------------
SAFE_CONTENT = [
    "Hello, World!",
    "Price: $2.50",
    "a < b and b > c",
    "email@example.com",
    "Regular paragraph text.",
    "100% safe",
    "File size: 1.5 MB",
    "<b>bold text</b>",
    "<em>italic</em>",
    "<p>paragraph</p>",
    "<strong>strong</strong>",
    "42",
    "3.14",
    "",
]


@pytest.mark.parametrize("safe", SAFE_CONTENT)
def test_safe_content_preserved(safe):
    xss = AntiXSS()
    result = xss.xss_clean(safe)
    # Must not be marked as XSS attack
    assert xss.is_xss_found() is not True, (
        f"Safe content falsely flagged: {safe!r} → {result!r}"
    )


# ---------------------------------------------------------------------------
# Specific regression tests
# ---------------------------------------------------------------------------
class TestRegressions:
    def test_script_close_tag(self, xss):
        result = xss.xss_clean("</script>")
        assert "</script>" not in result.lower()

    def test_encoded_script(self, xss):
        result = xss.xss_clean("&lt;script&gt;alert(1)&lt;/script&gt;")
        assert xss.is_xss_found() is True

    def test_replacement_string(self):
        xss = AntiXSS().set_replacement("REMOVED")
        result = xss.xss_clean("document.cookie")
        assert "REMOVED" in result

    def test_multiple_attacks_in_list(self, xss):
        inputs = ['<script>x</script>', 'safe', '<iframe src="evil">']
        results = xss.xss_clean(inputs)
        assert isinstance(results, list)
        assert len(results) == 3
        assert xss.is_xss_found() is True

    def test_deeply_nested_script(self, xss):
        result = xss.xss_clean("<div><p><script>alert(1)</script></p></div>")
        assert "<script>" not in result.lower()

    def test_cdata_encoded(self, xss):
        result = xss.xss_clean("<![CDATA[<script>alert(1)</script>]]>")
        assert "<![CDATA[" not in result

    def test_doctype_encoded(self, xss):
        result = xss.xss_clean("<!DOCTYPE html>")
        assert "<!DOCTYPE" not in result

    def test_never_allowed_call_javascript(self, xss):
        result = xss.xss_clean("javascript:alert(1)")
        assert "javascript:" not in result.lower()

    def test_php_tag_encoded(self, xss):
        result = xss.xss_clean("<?php system('ls'); ?>")
        assert "<?" not in result

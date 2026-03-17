"""Tests for the public AntiXSS API."""
from anti_xss import AntiXSS


class TestBasicClean:
    def test_safe_string_unchanged(self, xss):
        assert xss.xss_clean("Hello World") == "Hello World"
        assert xss.is_xss_found() is False

    def test_none_initially(self):
        x = AntiXSS()
        assert x.is_xss_found() is None

    def test_integer_string_unchanged(self, xss):
        assert xss.xss_clean("42") == "42"
        assert xss.is_xss_found() is False

    def test_float_string_unchanged(self, xss):
        assert xss.xss_clean("3.14") == "3.14"
        assert xss.is_xss_found() is False

    def test_empty_string_unchanged(self, xss):
        assert xss.xss_clean("") == ""
        assert xss.is_xss_found() is False


class TestXssDetection:
    def test_script_tag_detected(self, xss):
        result = xss.xss_clean("<script>alert(1)</script>")
        assert "<script>" not in result.lower()
        assert xss.is_xss_found() is True

    def test_is_xss_found_true_on_attack(self, xss):
        xss.xss_clean('<img src="javascript:alert(1)">')
        assert xss.is_xss_found() is True

    def test_is_xss_found_false_on_safe(self, xss):
        xss.xss_clean("Just regular text.")
        assert xss.is_xss_found() is False

    def test_is_xss_found_reset_between_calls(self, xss):
        xss.xss_clean("<script>alert(1)</script>")
        assert xss.is_xss_found() is True
        xss.xss_clean("safe")
        assert xss.is_xss_found() is False


class TestListInput:
    def test_list_cleaned(self, xss):
        result = xss.xss_clean(["<script>x</script>", "safe"])
        assert isinstance(result, list)
        assert "<script>" not in result[0].lower()
        assert result[1] == "safe"

    def test_list_xss_found_propagates(self, xss):
        xss.xss_clean(["safe", "<script>x</script>"])
        assert xss.is_xss_found() is True

    def test_list_no_xss(self, xss):
        xss.xss_clean(["safe1", "safe2"])
        assert xss.is_xss_found() is False


class TestFluentInterface:
    def test_set_replacement(self):
        xss = AntiXSS().set_replacement("[removed]")
        result = xss.xss_clean("document.cookie")
        assert "[removed]" in result

    def test_set_stripe_4byte_chars_with_xss(self):
        # 4-byte chars are stripped only when XSS is also present.
        # (PHP: if no XSS found, original string is returned as-is.)
        xss = AntiXSS().set_stripe_4byte_chars(True)
        result = xss.xss_clean("Hello \U0001F600 <script>alert(1)</script>")
        assert "\U0001F600" not in result
        assert xss.is_xss_found() is True

    def test_stripe_4byte_pure_emoji_unchanged(self):
        # Pure emoji with no XSS: original returned unchanged (matches PHP behavior)
        xss = AntiXSS().set_stripe_4byte_chars(True)
        original = "Hello \U0001F600 World"
        result = xss.xss_clean(original)
        assert result == original
        assert xss.is_xss_found() is False

    def test_add_evil_html_tags(self):
        xss = AntiXSS().add_evil_html_tags(["marquee"])
        result = xss.xss_clean("<marquee>evil</marquee>")
        assert "<marquee>" not in result.lower()

    def test_add_evil_attributes(self):
        xss = AntiXSS().add_evil_attributes(["data-evil"])
        result = xss.xss_clean('<div data-evil="x">')
        assert "data-evil" not in result

    def test_chaining(self):
        result = (
            AntiXSS()
            .set_replacement("[x]")
            .add_evil_html_tags(["blink"])
            .xss_clean("<blink>test</blink>")
        )
        assert "<blink>" not in result.lower()


class TestNeverAllowedStr:
    def test_document_cookie_removed(self, xss):
        result = xss.xss_clean("document.cookie")
        assert "document.cookie" not in result

    def test_document_write_removed(self, xss):
        result = xss.xss_clean("document.write('x')")
        assert "document.write" not in result

    def test_innerhtml_removed(self, xss):
        result = xss.xss_clean("el.innerHTML = x")
        assert ".innerHTML" not in result

    def test_php_open_tag_encoded(self, xss):
        result = xss.xss_clean("<?php echo 'x'; ?>")
        assert "<?php" not in result
        assert "&lt;?" in result

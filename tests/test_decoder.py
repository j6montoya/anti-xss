"""Tests for _decoder module."""
import pytest
from anti_xss._decoder import entity_decode, filter_attributes, rawurldecode


class TestEntityDecode:
    def test_lt_decoded(self):
        assert "&lt;" not in entity_decode("&lt;")

    def test_amp_decoded(self):
        result = entity_decode("&amp;")
        assert result == "&"

    def test_numeric_entity_decoded(self):
        result = entity_decode("&#60;")
        assert "<" in result

    def test_no_entities_unchanged(self):
        assert entity_decode("Hello World") == "Hello World"

    def test_tab_entity(self):
        result = entity_decode("&Tab;")
        assert result == "\t"

    def test_colon_entity(self):
        assert entity_decode("&colon;") == ":"


class TestRawurldecode:
    def test_percent_encoded(self):
        assert rawurldecode("%3Cscript%3E") == "<script>"

    def test_space_encoded(self):
        assert rawurldecode("Hello%20World") == "Hello World"

    def test_no_encoding_unchanged(self):
        assert rawurldecode("Hello") == "Hello"


class TestFilterAttributes:
    def test_empty_string(self):
        assert filter_attributes("") == ""

    def test_no_equals_unchanged(self):
        assert filter_attributes("noequalssign") == "noequalssign"

    def test_extracts_quoted_attrs(self):
        result = filter_attributes(' href="http://example.com" class="foo"')
        assert "href" in result
        assert "class" in result

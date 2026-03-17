"""Shared fixtures for anti_xss tests."""
import pytest
from anti_xss import AntiXSS


@pytest.fixture
def xss():
    """Default AntiXSS instance."""
    return AntiXSS()


@pytest.fixture
def xss_with_replacement():
    """AntiXSS with a visible replacement string."""
    return AntiXSS().set_replacement("[removed]")

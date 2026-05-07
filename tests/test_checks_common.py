"""Unit tests for small URL / SCM validators shared across checks."""

from __future__ import annotations

import pytest

from healthguard.checks.common import is_https_public_url, is_prompt_template_ref


@pytest.mark.parametrize(
    "url,expected",
    [
        ("https://docs.example.com/x.pdf", True),
        ("http://insecure.example.com/x.pdf", False),
        ("", False),
        (None, False),
        ("https://x", False),
    ],
)
def test_is_https_public_url(url: str | None, expected: bool) -> None:
    assert is_https_public_url(url) is expected


@pytest.mark.parametrize(
    "ref,expected",
    [
        ("v1.4.0", True),
        ("abcdef0123456", True),
        ("releases/prod@abcdef0123456", True),
        ("latest", False),
        ("tip", False),
        ("short", False),
    ],
)
def test_is_prompt_template_ref(ref: str, expected: bool) -> None:
    assert is_prompt_template_ref(ref) is expected


def test_https_rejects_placeholder_suffix() -> None:
    assert is_https_public_url("https://example.org/evidence/policyCHANGE_ME") is False

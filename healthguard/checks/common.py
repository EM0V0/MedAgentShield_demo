"""Shared helpers for compliance checks."""

from __future__ import annotations

import re


def is_https_public_url(url: str | None) -> bool:
    """Return True if ``url`` is a non-empty https:// URI (minimal validation)."""
    if not url or not isinstance(url, str):
        return False
    s = url.strip()
    if not s.lower().startswith("https://"):
        return False
    if s.endswith("CHANGE_ME"):
        return False
    return len(s) >= 12


# Matches Git short/long SHA, SemVer-ish tags, or branch@sha for prompt provenance.
_PROMPT_REF_PATTERN = re.compile(
    r"^("
    r"[a-fA-F0-9]{7,40}"  # git commit-ish
    r"|v?\d+\.\d+(\.\d+)?([-+][a-zA-Z0-9.]+)?"  # semver or v1.2.3
    r"|[A-Za-z0-9_/.\-]+@[a-fA-F0-9]{7,40}"  # branch/ref@sha
    r")$"
)


def is_prompt_template_ref(ref: str) -> bool:
    """Return True if ``ref`` looks like a SCM tag / commit anchored to prompts."""
    s = ref.strip()
    if not s:
        return False
    if any(bad in s.lower() for bad in ("latest", "head", "tip", "$")):
        return False
    # Commit SHAs enforce 7+ hex chars inside the regex; SemVer tags can be shorter.
    return bool(_PROMPT_REF_PATTERN.match(s))

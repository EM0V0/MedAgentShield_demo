"""Tests for the prompt_injection_canary check."""

from __future__ import annotations

from pathlib import Path

import pytest

from healthguard.checks.prompt_injection_canary import run
from healthguard.config import (
    ApplicationConfig,
    LoggingConfig,
    ModelConfig,
    RedactionConfig,
)
from healthguard.report import Severity


def _make_config(system_prompt_path: Path | None) -> ApplicationConfig:
    """Build a minimal valid config with the provided system_prompt_path."""
    return ApplicationConfig(
        app_name="MedAssist",
        environment="prod",
        model=ModelConfig(
            provider="aws-bedrock",
            model_id="anthropic.claude-3-5-sonnet-20241022-v2:0",
            system_prompt_path=system_prompt_path,
        ),
        logging=LoggingConfig(
            prompt_log_path="/var/log/healthguard/prompt.log",
            response_log_path="/var/log/healthguard/response.log",
            audit_log_path="/var/log/healthguard/audit.log",
            encryption="kms-cmk",
            object_lock_enabled=True,
        ),
        redaction=RedactionConfig(),
    )


def test_canary_tokens_present_passes(tmp_path: Path) -> None:
    prompt = tmp_path / "system_prompt.md"
    prompt.write_text(
        "You are MedAssist.\n<<CANARY:HC_TEST_TOKEN>>\n[CANARY-FOO_BAR]\n",
        encoding="utf-8",
    )

    finding = run(_make_config(prompt))

    assert finding.passed is True
    assert finding.severity is Severity.INFO
    assert "2 canary token" in finding.summary


def test_no_canaries_in_prompt_fails_high(tmp_path: Path) -> None:
    prompt = tmp_path / "system_prompt.md"
    prompt.write_text("You are a helpful assistant. No special markers here.", encoding="utf-8")

    finding = run(_make_config(prompt))

    assert finding.passed is False
    assert finding.severity is Severity.HIGH
    assert "canaries detected        = 0" in finding.evidence


def test_unset_system_prompt_path_fails(tmp_path: Path) -> None:
    finding = run(_make_config(None))

    assert finding.passed is False
    assert finding.severity is Severity.HIGH
    assert "(unset)" in finding.evidence


def test_missing_prompt_file_fails(tmp_path: Path) -> None:
    finding = run(_make_config(tmp_path / "does_not_exist.md"))

    assert finding.passed is False
    assert finding.severity is Severity.HIGH
    assert "(missing)" in finding.evidence


def test_alternate_canary_syntax_accepted(tmp_path: Path) -> None:
    prompt = tmp_path / "system_prompt.md"
    prompt.write_text("Header\n__CANARY_TOKEN_ALPHA_001\nbody.", encoding="utf-8")

    finding = run(_make_config(prompt))

    assert finding.passed is True


@pytest.mark.parametrize(
    "content,expected_pass",
    [
        ("<<CANARY:X>>", True),
        ("[CANARY-Y_Z9]", True),
        ("__CANARY_TOKEN_AB12", True),
        ("plain text", False),
        ("", False),
        ("<<canary:lowercase>>", False),  # case-sensitive on purpose
    ],
)
def test_canary_pattern_matrix(tmp_path: Path, content: str, expected_pass: bool) -> None:
    prompt = tmp_path / "system_prompt.md"
    prompt.write_text(content, encoding="utf-8")

    finding = run(_make_config(prompt))

    assert finding.passed is expected_pass


def test_framework_refs_complete(tmp_path: Path) -> None:
    prompt = tmp_path / "system_prompt.md"
    prompt.write_text("<<CANARY:OK>>", encoding="utf-8")

    finding = run(_make_config(prompt))

    expected = {
        "NIST AI RMF",
        "HIPAA Security Rule",
        "ISO/IEC 42001",
        "EU AI Act",
        "SOC 2",
        "OWASP LLM Top 10",
    }
    assert expected.issubset(finding.framework_refs.keys())

"""Tests for the reference PHI-redaction check."""

from __future__ import annotations


import pytest

from healthguard.checks.phi_redaction import run
from healthguard.config import (
    ApplicationConfig,
    LoggingConfig,
    ModelConfig,
    RedactionConfig,
)
from healthguard.report import Severity


def _make_config(
    *,
    redaction_enabled: bool = True,
    redact_in_prompt: bool = True,
    redaction_mode: str = "hybrid",
    encryption: str = "kms-cmk",
) -> ApplicationConfig:
    """Helper to build a config with overridable fields for each test."""
    return ApplicationConfig(
        app_name="MedAssist",
        environment="prod",
        model=ModelConfig(
            provider="aws-bedrock",
            model_id="anthropic.claude-3-5-sonnet-20241022-v2:0",
        ),
        logging=LoggingConfig(
            prompt_log_path="/var/log/healthguard/prompt.log",
            response_log_path="/var/log/healthguard/response.log",
            audit_log_path="/var/log/healthguard/audit.log",
            encryption=encryption,  # type: ignore[arg-type]
            object_lock_enabled=True,
        ),
        redaction=RedactionConfig(
            enabled=redaction_enabled,
            mode=redaction_mode,  # type: ignore[arg-type]
            redact_in_prompt=redact_in_prompt,
            redact_in_response=True,
        ),
    )


def test_redaction_passing_config_emits_info_finding() -> None:
    finding = run(_make_config())

    assert finding.passed is True
    assert finding.severity is Severity.INFO
    assert "satisfies" in finding.summary.lower()


def test_disabled_redaction_fails_critical() -> None:
    finding = run(_make_config(redaction_enabled=False))

    assert finding.passed is False
    assert finding.severity is Severity.CRITICAL
    assert "redaction.enabled is False" in finding.evidence


def test_prompt_redaction_off_is_critical() -> None:
    finding = run(_make_config(redact_in_prompt=False))

    assert finding.passed is False
    assert finding.severity is Severity.CRITICAL
    assert "raw PHI" in finding.evidence


def test_regex_only_mode_is_flagged() -> None:
    finding = run(_make_config(redaction_mode="regex"))

    assert finding.passed is False
    assert "regex" in finding.evidence


def test_non_cmk_encryption_is_flagged() -> None:
    finding = run(_make_config(encryption="kms-aws-managed"))

    assert finding.passed is False
    assert "kms-cmk" in finding.evidence


def test_framework_refs_present() -> None:
    finding = run(_make_config())

    expected_keys = {
        "NIST AI RMF",
        "HIPAA Security Rule",
        "HIPAA Privacy Rule",
        "ISO/IEC 42001",
        "EU AI Act",
        "SOC 2",
    }
    assert expected_keys.issubset(finding.framework_refs.keys())


@pytest.mark.parametrize(
    "encryption,redaction_mode,redaction_enabled,expected_pass",
    [
        ("kms-cmk", "hybrid", True, True),
        ("kms-cmk", "comprehend-medical", True, True),
        ("kms-aws-managed", "hybrid", True, False),
        ("kms-cmk", "regex", True, False),
        ("kms-cmk", "hybrid", False, False),
    ],
)
def test_combined_matrix(
    encryption: str,
    redaction_mode: str,
    redaction_enabled: bool,
    expected_pass: bool,
) -> None:
    finding = run(
        _make_config(
            encryption=encryption,
            redaction_mode=redaction_mode,
            redaction_enabled=redaction_enabled,
        )
    )
    assert finding.passed is expected_pass

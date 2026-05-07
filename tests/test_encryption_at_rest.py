"""Tests for the encryption_at_rest check."""

from __future__ import annotations

from typing import Literal

import pytest

from healthguard.checks.encryption_at_rest import run
from healthguard.config import (
    ApplicationConfig,
    LoggingConfig,
    ModelConfig,
    RedactionConfig,
)
from healthguard.report import Severity


def _make_config(
    encryption: Literal["kms-cmk", "kms-aws-managed", "none"],
    object_lock: bool = True,
) -> ApplicationConfig:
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
            encryption=encryption,
            object_lock_enabled=object_lock,
        ),
        redaction=RedactionConfig(),
    )


def test_kms_cmk_passes() -> None:
    finding = run(_make_config("kms-cmk"))

    assert finding.passed is True
    assert finding.severity is Severity.INFO


def test_aws_managed_kms_is_medium() -> None:
    finding = run(_make_config("kms-aws-managed"))

    assert finding.passed is False
    assert finding.severity is Severity.MEDIUM
    # The evidence dump should reflect the actual mode under audit.
    assert "kms-aws-managed" in finding.evidence


def test_no_encryption_is_critical() -> None:
    finding = run(_make_config("none"))

    assert finding.passed is False
    assert finding.severity is Severity.CRITICAL


@pytest.mark.parametrize(
    "encryption,expected_pass",
    [
        ("kms-cmk", True),
        ("kms-aws-managed", False),
        ("none", False),
    ],
)
def test_encryption_matrix(
    encryption: Literal["kms-cmk", "kms-aws-managed", "none"],
    expected_pass: bool,
) -> None:
    finding = run(_make_config(encryption))

    assert finding.passed is expected_pass


def test_evidence_includes_all_log_paths() -> None:
    finding = run(_make_config("kms-cmk"))

    assert "prompt_log_path" in finding.evidence
    assert "response_log_path" in finding.evidence
    assert "audit_log_path" in finding.evidence


def test_framework_refs_complete() -> None:
    finding = run(_make_config("kms-cmk"))

    expected = {
        "NIST AI RMF",
        "HIPAA Security Rule",
        "HHS PHI Guidance",
        "ISO/IEC 42001",
        "EU AI Act",
        "SOC 2",
    }
    assert expected.issubset(finding.framework_refs.keys())

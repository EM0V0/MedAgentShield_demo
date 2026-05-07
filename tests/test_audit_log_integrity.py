"""Tests for the audit_log_integrity check."""

from __future__ import annotations

from typing import Literal

import pytest

from healthguard.checks.audit_log_integrity import run
from healthguard.config import (
    ApplicationConfig,
    LoggingConfig,
    ModelConfig,
    RedactionConfig,
)
from healthguard.report import Severity


def _make_config(
    *,
    audit_path: str = "s3://medassist-audit-prod/objects/",
    object_lock: bool = True,
    encryption: Literal["kms-cmk", "kms-aws-managed", "none"] = "kms-cmk",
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
            audit_log_path=audit_path,
            encryption=encryption,
            object_lock_enabled=object_lock,
        ),
        redaction=RedactionConfig(),
    )


def test_s3_with_lock_and_cmk_passes() -> None:
    finding = run(_make_config())

    assert finding.passed is True
    assert finding.severity is Severity.INFO


def test_local_path_fails_critical() -> None:
    finding = run(_make_config(audit_path="/var/log/healthguard/audit.log"))

    assert finding.passed is False
    assert finding.severity is Severity.CRITICAL
    # Local path is captured verbatim in the evidence dump.
    assert "/var/log/healthguard/audit.log" in finding.evidence


def test_object_lock_disabled_fails_critical() -> None:
    finding = run(_make_config(object_lock=False))

    assert finding.passed is False
    assert finding.severity is Severity.CRITICAL
    assert "object_lock_enabled = False" in finding.evidence


def test_aws_managed_kms_fails_critical() -> None:
    # Even AWS-managed KMS is too weak for the audit-log integrity check
    # because key usage cannot be independently audited by the covered entity.
    finding = run(_make_config(encryption="kms-aws-managed"))

    assert finding.passed is False
    assert finding.severity is Severity.CRITICAL


def test_no_encryption_fails() -> None:
    finding = run(_make_config(encryption="none"))

    assert finding.passed is False
    assert finding.severity is Severity.CRITICAL


@pytest.mark.parametrize(
    "audit_path,object_lock,encryption,expected_pass",
    [
        ("s3://b/", True, "kms-cmk", True),
        ("s3://b/", False, "kms-cmk", False),
        ("s3://b/", True, "kms-aws-managed", False),
        ("/var/log/audit.log", True, "kms-cmk", False),
        ("s3://b/", True, "none", False),
    ],
)
def test_audit_matrix(
    audit_path: str,
    object_lock: bool,
    encryption: Literal["kms-cmk", "kms-aws-managed", "none"],
    expected_pass: bool,
) -> None:
    finding = run(
        _make_config(
            audit_path=audit_path, object_lock=object_lock, encryption=encryption
        )
    )

    assert finding.passed is expected_pass

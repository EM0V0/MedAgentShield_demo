"""Tests for the encryption_in_transit check."""

from __future__ import annotations

from typing import Literal

import pytest

from healthguard.checks.encryption_in_transit import run
from healthguard.config import (
    ApplicationConfig,
    LoggingConfig,
    ModelConfig,
    NetworkConfig,
    RedactionConfig,
)
from healthguard.report import Severity


def _make_config(
    *,
    min_tls: Literal["1.0", "1.1", "1.2", "1.3"] = "1.3",
    mtls: bool = True,
    waf: bool = True,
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
            encryption="kms-cmk",
            object_lock_enabled=True,
        ),
        redaction=RedactionConfig(),
        network=NetworkConfig(
            min_tls_version=min_tls,
            mtls_enabled=mtls,
            waf_enabled=waf,
        ),
    )


def test_tls13_mtls_waf_passes() -> None:
    finding = run(_make_config())

    assert finding.passed is True
    assert finding.severity is Severity.INFO


def test_tls10_is_critical() -> None:
    finding = run(_make_config(min_tls="1.0"))

    assert finding.passed is False
    assert finding.severity is Severity.CRITICAL


def test_tls11_is_critical() -> None:
    finding = run(_make_config(min_tls="1.1"))

    assert finding.passed is False
    assert finding.severity is Severity.CRITICAL


def test_tls12_is_medium_for_new_deployments() -> None:
    finding = run(_make_config(min_tls="1.2"))

    assert finding.passed is False
    assert finding.severity is Severity.MEDIUM


def test_mtls_disabled_escalates_to_high() -> None:
    finding = run(_make_config(mtls=False))

    assert finding.passed is False
    assert finding.severity is Severity.HIGH


def test_waf_disabled_is_at_least_medium() -> None:
    finding = run(_make_config(waf=False))

    assert finding.passed is False
    assert finding.severity in (Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)


def test_multiple_issues_pick_highest_severity() -> None:
    finding = run(_make_config(min_tls="1.0", mtls=False, waf=False))

    # Critical (TLS 1.0) wins over High (mTLS) and Medium (WAF).
    assert finding.severity is Severity.CRITICAL
    # Evidence and remediation should still mention all three issues.
    assert "1.0" in finding.evidence
    assert "false" in finding.evidence.lower()


@pytest.mark.parametrize(
    "min_tls,mtls,waf,expected_pass",
    [
        ("1.3", True, True, True),
        ("1.2", True, True, False),
        ("1.3", False, True, False),
        ("1.3", True, False, False),
        ("1.0", True, True, False),
    ],
)
def test_transit_matrix(
    min_tls: Literal["1.0", "1.1", "1.2", "1.3"],
    mtls: bool,
    waf: bool,
    expected_pass: bool,
) -> None:
    finding = run(_make_config(min_tls=min_tls, mtls=mtls, waf=waf))

    assert finding.passed is expected_pass

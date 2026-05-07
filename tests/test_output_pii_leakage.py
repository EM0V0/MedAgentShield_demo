"""Tests for the output_pii_leakage check."""

from __future__ import annotations

from typing import Literal

import pytest

from healthguard.checks.output_pii_leakage import run
from healthguard.config import (
    ApplicationConfig,
    LoggingConfig,
    ModelConfig,
    RedactionConfig,
)
from healthguard.report import Severity


def _make_config(
    *,
    enabled: bool = True,
    mode: Literal["regex", "comprehend-medical", "hybrid"] = "hybrid",
    redact_in_response: bool = True,
    output_filter_enabled: bool = True,
) -> ApplicationConfig:
    return ApplicationConfig(
        app_name="MedAssist",
        environment="prod",
        model=ModelConfig(
            provider="aws-bedrock",
            model_id="anthropic.claude-3-5-sonnet-20241022-v2:0",
            output_filter_enabled=output_filter_enabled,
        ),
        logging=LoggingConfig(
            prompt_log_path="/var/log/healthguard/prompt.log",
            response_log_path="/var/log/healthguard/response.log",
            audit_log_path="/var/log/healthguard/audit.log",
            encryption="kms-cmk",
            object_lock_enabled=True,
        ),
        redaction=RedactionConfig(
            enabled=enabled,
            mode=mode,
            redact_in_response=redact_in_response,
        ),
    )


def test_full_defense_in_depth_passes() -> None:
    finding = run(_make_config())

    assert finding.passed is True
    assert finding.severity is Severity.INFO


def test_redaction_disabled_fails() -> None:
    finding = run(_make_config(enabled=False))

    assert finding.passed is False
    assert finding.severity is Severity.HIGH


def test_response_redaction_off_fails() -> None:
    finding = run(_make_config(redact_in_response=False))

    assert finding.passed is False
    assert finding.severity is Severity.HIGH


def test_regex_only_mode_fails() -> None:
    finding = run(_make_config(mode="regex"))

    assert finding.passed is False
    assert "regex" in finding.evidence


def test_output_filter_disabled_fails() -> None:
    finding = run(_make_config(output_filter_enabled=False))

    assert finding.passed is False
    assert "output_filter_enabled  = False" in finding.evidence


def test_comprehend_medical_passes() -> None:
    finding = run(_make_config(mode="comprehend-medical"))

    assert finding.passed is True


def test_multiple_issues_aggregated() -> None:
    finding = run(
        _make_config(mode="regex", redact_in_response=False, output_filter_enabled=False)
    )

    assert finding.passed is False
    # All three issues should be reported.
    assert "regex" in finding.evidence
    assert "redact_in_response = False" in finding.evidence
    assert "output_filter_enabled  = False" in finding.evidence


@pytest.mark.parametrize(
    "enabled,mode,redact_resp,filter_on,expected_pass",
    [
        (True, "hybrid", True, True, True),
        (True, "comprehend-medical", True, True, True),
        (True, "regex", True, True, False),
        (False, "hybrid", True, True, False),
        (True, "hybrid", False, True, False),
        (True, "hybrid", True, False, False),
    ],
)
def test_output_matrix(
    enabled: bool,
    mode: Literal["regex", "comprehend-medical", "hybrid"],
    redact_resp: bool,
    filter_on: bool,
    expected_pass: bool,
) -> None:
    finding = run(
        _make_config(
            enabled=enabled,
            mode=mode,
            redact_in_response=redact_resp,
            output_filter_enabled=filter_on,
        )
    )

    assert finding.passed is expected_pass

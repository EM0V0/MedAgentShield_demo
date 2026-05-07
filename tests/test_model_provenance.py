"""Tests for the model_provenance check."""

from __future__ import annotations

from typing import Literal

import pytest

from healthguard.checks.model_provenance import run
from healthguard.config import (
    ApplicationConfig,
    LoggingConfig,
    ModelConfig,
    RedactionConfig,
)
from healthguard.report import Severity


def _make_config(
    *,
    provider: Literal["aws-bedrock", "azure-openai", "self-hosted"],
    model_id: str,
    attestation_url: str | None = "https://example.com/model-card.md",
) -> ApplicationConfig:
    return ApplicationConfig(
        app_name="MedAssist",
        environment="prod",
        model=ModelConfig(
            provider=provider,
            model_id=model_id,
            attestation_url=attestation_url,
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


def test_pinned_bedrock_model_passes() -> None:
    finding = run(
        _make_config(
            provider="aws-bedrock",
            model_id="anthropic.claude-3-5-sonnet-20241022-v2:0",
        )
    )

    assert finding.passed is True
    assert finding.severity is Severity.INFO


def test_unversioned_bedrock_fails() -> None:
    finding = run(
        _make_config(provider="aws-bedrock", model_id="anthropic.claude-3-5-sonnet")
    )

    assert finding.passed is False
    assert finding.severity is Severity.MEDIUM


def test_pinned_azure_passes() -> None:
    finding = run(_make_config(provider="azure-openai", model_id="gpt-4o:2024-08-06"))

    assert finding.passed is True


def test_unversioned_azure_fails() -> None:
    finding = run(_make_config(provider="azure-openai", model_id="gpt-4o"))

    assert finding.passed is False


def test_self_hosted_sha_passes() -> None:
    finding = run(
        _make_config(
            provider="self-hosted",
            model_id="medassist-llama@" + "a" * 40,
        )
    )

    assert finding.passed is True


def test_self_hosted_unhashed_fails() -> None:
    finding = run(_make_config(provider="self-hosted", model_id="my-llama-latest"))

    assert finding.passed is False


def test_missing_attestation_url_fails() -> None:
    finding = run(
        _make_config(
            provider="aws-bedrock",
            model_id="anthropic.claude-3-5-sonnet-20241022-v2:0",
            attestation_url=None,
        )
    )

    assert finding.passed is False
    assert finding.severity is Severity.MEDIUM
    assert "attestation_url" in finding.evidence


@pytest.mark.parametrize(
    "provider,model_id,expected_pass",
    [
        ("aws-bedrock", "anthropic.claude-3-5-sonnet-20241022-v2:0", True),
        ("aws-bedrock", "anthropic.claude-3-5-sonnet-20241022", True),
        ("aws-bedrock", "anthropic.claude-3-5-sonnet", False),
        ("aws-bedrock", "claude", False),
        ("azure-openai", "gpt-4o:2024-08-06", True),
        ("azure-openai", "gpt-4o", False),
        ("self-hosted", "abcdef0123456789", True),  # 16-hex SHA prefix is OK
        ("self-hosted", "abc", False),  # too short
    ],
)
def test_provenance_matrix(
    provider: Literal["aws-bedrock", "azure-openai", "self-hosted"],
    model_id: str,
    expected_pass: bool,
) -> None:
    finding = run(_make_config(provider=provider, model_id=model_id))

    assert finding.passed is expected_pass

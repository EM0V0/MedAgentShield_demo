"""Tests for the iam_least_privilege check."""

from __future__ import annotations


import pytest

from healthguard.checks.iam_least_privilege import run
from healthguard.config import (
    ApplicationConfig,
    IamRole,
    LoggingConfig,
    ModelConfig,
    RedactionConfig,
)
from healthguard.report import Severity


def _make_config(roles: list[IamRole]) -> ApplicationConfig:
    """Build a minimal config with the supplied IAM roles."""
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
        iam_roles=roles,
    )


def _good_role() -> IamRole:
    """A role with narrow, defensible permissions."""
    return IamRole(
        name="medassist-lambda-orchestrator",
        actions=[
            "bedrock:InvokeModel",
            "kms:Decrypt",
            "s3:PutObject",
            "logs:PutLogEvents",
        ],
        resources=[
            "arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-3-5-sonnet-20241022-v2:0",
            "arn:aws:kms:us-east-1:000000000000:key/medassist-cmk",
            "arn:aws:s3:::medassist-audit-prod/*",  # object-level wildcard within one bucket — OK
            "arn:aws:logs:us-east-1:000000000000:log-group:/medassist/*",
        ],
    )


def test_narrow_role_passes() -> None:
    finding = run(_make_config([_good_role()]))

    assert finding.passed is True
    assert finding.severity is Severity.INFO


def test_no_roles_declared_is_medium() -> None:
    finding = run(_make_config([]))

    assert finding.passed is False
    assert finding.severity is Severity.MEDIUM
    assert "iam_roles = []" in finding.evidence


def test_bare_action_wildcard_fails() -> None:
    role = IamRole(name="bad-admin", actions=["*"], resources=["arn:aws:s3:::my-bucket"])

    finding = run(_make_config([role]))

    assert finding.passed is False
    assert finding.severity is Severity.HIGH
    assert "over-broad action '*'" in finding.evidence


def test_service_wide_wildcard_fails() -> None:
    role = IamRole(
        name="too-broad",
        actions=["s3:*"],
        resources=["arn:aws:s3:::medassist-audit-prod/*"],
    )

    finding = run(_make_config([role]))

    assert finding.passed is False
    assert "s3:*" in finding.evidence


def test_bare_resource_wildcard_fails() -> None:
    role = IamRole(name="too-broad", actions=["s3:GetObject"], resources=["*"])

    finding = run(_make_config([role]))

    assert finding.passed is False
    assert "over-broad resource '*'" in finding.evidence


def test_object_level_wildcard_within_bucket_is_allowed() -> None:
    role = IamRole(
        name="ok-narrow-bucket",
        actions=["s3:PutObject"],
        resources=["arn:aws:s3:::medassist-audit-prod/*"],
    )

    finding = run(_make_config([role]))

    assert finding.passed is True


def test_get_star_and_list_star_actions_are_tolerated() -> None:
    # Read-only service-wide wildcards (Get*, List*) are common in audit
    # roles and tolerated by the check.
    role = IamRole(
        name="audit-reader",
        actions=["s3:Get*", "s3:List*", "kms:DescribeKey"],
        resources=["arn:aws:s3:::medassist-audit-prod/*"],
    )

    finding = run(_make_config([role]))

    assert finding.passed is True


def test_multiple_violations_aggregated() -> None:
    bad_role_1 = IamRole(name="bad1", actions=["*"], resources=["*"])
    bad_role_2 = IamRole(name="bad2", actions=["iam:*"], resources=["arn:aws:iam::000:role/*"])
    good = _good_role()

    finding = run(_make_config([bad_role_1, bad_role_2, good]))

    assert finding.passed is False
    assert "bad1" in finding.evidence
    assert "bad2" in finding.evidence
    assert finding.evidence.count("- ") >= 3  # at least 3 issues listed


@pytest.mark.parametrize(
    "actions,resources,should_pass",
    [
        (["s3:GetObject"], ["arn:aws:s3:::b/*"], True),
        (["*"], ["arn:aws:s3:::b/*"], False),
        (["s3:GetObject"], ["*"], False),
        (["s3:*"], ["arn:aws:s3:::b/*"], False),
        (["s3:Get*"], ["arn:aws:s3:::b/*"], True),
    ],
)
def test_iam_matrix(actions: list[str], resources: list[str], should_pass: bool) -> None:
    role = IamRole(name="test", actions=actions, resources=resources)

    finding = run(_make_config([role]))

    assert finding.passed is should_pass

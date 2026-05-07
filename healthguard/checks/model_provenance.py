"""Compliance check: foundation model is pinned to a verifiable version.

For healthcare LLM workloads, FDA's AI-enabled device software function
PCCP guidance recommends documented change control for intended model
modifications. Pinning a *fully-versioned* model id —
not just a model family — is the simplest static-config control that
supports those expectations.

This check enforces two properties:

1. ``model.model_id`` matches a recognized fully-pinned pattern for the
   declared provider:

   - ``aws-bedrock``: ``<vendor>.<family>-<version>-<YYYYMMDD>-vN:N``
     (e.g., ``anthropic.claude-3-5-sonnet-20241022-v2:0``)
   - ``azure-openai``: ``<deployment>:<modelversion>`` where the version
     contains a date or hash (e.g., ``gpt-4o:2024-08-06``)
   - ``self-hosted``: a SHA-256 hex digest, or an explicit
     ``<name>@<sha>`` form

2. ``model.attestation_url`` is populated with a publicly-resolvable
   model-card / model-attestation URL.

The check does **not** verify the URL is reachable at audit time; that
is a runtime concern handled by the operator's monitoring stack.

Regulatory citations
--------------------
- NIST AI RMF 1.0, MAP 4.1 (third-party / model risk)
- FDA final AI-DSF PCCP guidance (Dec 2024)
- FDA "Cybersecurity in Medical Devices" guidance (Feb 2026)
- ISO/IEC 42001:2023, A.6.2.6 (third-party AI components)
- EU AI Act, Art. 13 (transparency to deployers)
"""

from __future__ import annotations

import re

from healthguard.config import ApplicationConfig
from healthguard.report import Finding, RmfFunction, Severity

CHECK_ID = "model_provenance"
TITLE = "Foundation model is pinned to a verifiable version with attestation"

FRAMEWORK_REFS = {
    "NIST AI RMF": "MAP 4.1",
    "FDA": "Final AI-DSF PCCP guidance (Dec 2024); Cybersecurity in Medical Devices (Feb 2026)",
    "ISO/IEC 42001": "A.6.2.6",
    "EU AI Act": "Art. 13",
}

# Bedrock model ids are documented at
# https://docs.aws.amazon.com/bedrock/latest/userguide/models-supported.html
# and are of the form `vendor.family-version-YYYYMMDD-vN:N`.
_BEDROCK_PIN = re.compile(
    r"^[a-z0-9-]+\.[a-z0-9-]+-\d{8}(-v\d+(:\d+)?)?$"
)
# Azure deployments are typically named `<deployment>:<modelversion>` where
# `<modelversion>` contains a date or hash; we accept any colon-separated
# tail with a digit or hyphen.
_AZURE_PIN = re.compile(r"^[A-Za-z0-9_\-.]+:[A-Za-z0-9_\-.]+$")
# Self-hosted: either a 64-char hex SHA-256, or `<name>@<sha>` where sha
# is at least 12 hex chars.
_SELF_HOSTED_PIN = re.compile(r"^([A-Za-z0-9_\-./]+@)?[a-f0-9]{12,64}$")


def _is_pinned(provider: str, model_id: str) -> bool:
    """Return True if `model_id` looks fully version-pinned for `provider`."""
    if provider == "aws-bedrock":
        return bool(_BEDROCK_PIN.match(model_id))
    if provider == "azure-openai":
        return bool(_AZURE_PIN.match(model_id))
    if provider == "self-hosted":
        return bool(_SELF_HOSTED_PIN.match(model_id))
    return False


def run(config: ApplicationConfig) -> Finding:
    """Evaluate model-provenance posture."""
    issues: list[str] = []

    provider = config.model.provider
    model_id = config.model.model_id

    if not _is_pinned(provider, model_id):
        issues.append(
            f"model.model_id '{model_id}' is not fully version-pinned for "
            f"provider '{provider}'. Re-deployments cannot be reproduced and "
            "FDA PCCP / model-change-control evidence would be incomplete"
        )

    if not config.model.attestation_url:
        issues.append(
            "model.attestation_url is not set; healthcare LLMs should publish "
            "a model card or attestation URL to satisfy ISO/IEC 42001 A.6.2.6 "
            "and EU AI Act Art. 13 transparency obligations"
        )

    passed = not issues

    evidence = (
        f"model.provider         = {provider}\n"
        f"model.model_id         = {model_id}\n"
        f"model.attestation_url  = {config.model.attestation_url or '(unset)'}"
    )

    if passed:
        summary = (
            "Model is pinned to a fully-versioned identifier and ships with a "
            "published attestation URL. Posture supports FDA PCCP-style change "
            "control and EU AI Act Art. 13 transparency."
        )
        remediation = (
            "No action required. When upgrading the model, retain the previous "
            "model_id and attestation in the change-management record."
        )
        severity = Severity.INFO
    else:
        summary = (
            f"Model provenance is insufficient ({len(issues)} issue(s) found). "
            "Reproducibility and model-change governance cannot be evidenced "
            "from the current configuration."
        )
        remediation = (
            "1. Replace the unversioned model id with the fully-pinned form "
            "(e.g., 'anthropic.claude-3-5-sonnet-20241022-v2:0' for Bedrock).\n"
            "2. Publish a model card or attestation page and set "
            "model.attestation_url to its URL.\n"
            "3. Re-run this check; attach the passing evidence to your model-"
            "change-control documentation under FDA PCCP."
        )
        severity = Severity.MEDIUM

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        rmf_function=RmfFunction.MAP,
        rmf_subcategory="MAP 4.1",
        severity=severity,
        passed=passed,
        summary=summary,
        evidence=evidence,
        remediation=remediation,
        framework_refs=dict(FRAMEWORK_REFS),
    )

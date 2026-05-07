"""Pydantic models for the LLM-application configuration consumed by the scanner.

A consumer of HealthGuard-AI describes their deployment in a YAML file
matching :class:`ApplicationConfig`. The scanner then runs each registered
check against this config and produces an evidence report.

Schema versioning policy
------------------------
Field additions are backwards-compatible (new fields default to safe
values). Removals or semantic changes require a major version bump.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator


class HealthGuardModel(BaseModel):
    """Base model shared by config schemas.

    HealthGuard uses domain fields such as ``model_id`` and ``model_card``.
    They are ordinary user-facing schema names, not Pydantic internals.
    """

    model_config = ConfigDict(protected_namespaces=())


class IamRole(HealthGuardModel):
    """Description of an IAM role attached to a runtime component.

    Wildcards in ``actions`` (e.g. ``"*"``, ``"s3:*"``) or ``resources``
    (``"*"``) are evaluated by :mod:`healthguard.checks.iam_least_privilege`
    and produce a finding when present.
    """

    name: str
    actions: list[str] = Field(default_factory=list)
    resources: list[str] = Field(default_factory=list)


class NetworkConfig(HealthGuardModel):
    """Network-layer security posture for the application's edge and ingress.

    Maps to HIPAA Security Rule §164.312(e)(1) (Transmission Security) and
    NIST AI RMF MAP 4.1.
    """

    min_tls_version: Literal["1.0", "1.1", "1.2", "1.3"] = "1.3"
    mtls_enabled: bool = True
    waf_enabled: bool = True


class LoggingConfig(HealthGuardModel):
    """How prompts, responses, and control-plane events are persisted.

    The three ``*_log_path`` fields accept either a local filesystem path
    or a URI scheme (``s3://``, ``file://``, ``cloudwatch://``). They are
    typed as ``str`` rather than ``Path`` to preserve URI integrity on
    Windows, where ``pathlib`` would mangle the second slash of
    ``s3://bucket/key`` into ``s3:\\bucket\\key``.
    """

    prompt_log_path: str
    response_log_path: str
    audit_log_path: str
    encryption: Literal["kms-cmk", "kms-aws-managed", "none"]
    object_lock_enabled: bool = False


class RedactionConfig(HealthGuardModel):
    """How PHI is removed before/after model invocation."""

    enabled: bool = True
    mode: Literal["regex", "comprehend-medical", "hybrid"] = "hybrid"
    redact_in_prompt: bool = True
    redact_in_response: bool = True
    placeholder: str = "[PHI_REDACTED]"


class ModelConfig(HealthGuardModel):
    """Foundation-model invocation parameters.

    The optional ``attestation_url`` and ``output_filter_enabled`` fields
    feed the :mod:`healthguard.checks.model_provenance` and
    :mod:`healthguard.checks.output_pii_leakage` checks, respectively.
    """

    provider: Literal["aws-bedrock", "azure-openai", "self-hosted"]
    model_id: str
    system_prompt_path: Path | None = None
    max_tokens: int = 1024
    temperature: float = 0.2
    attestation_url: str | None = None
    output_filter_enabled: bool = True


class ModelSafetyAttestations(HealthGuardModel):
    """Posture attestations evaluated by MEASURE checks (toxicity, bias, red team).

    Operators assert completion of evaluations; URIs optionally anchor external
    evidence reports. HIPAA columns are marked *n/a* in the README checklist
    rows for these purely technical AI-safety evaluations.
    """

    output_toxicity_baseline_completed: bool = False
    toxicity_eval_report_https_url: str | None = None
    bias_evaluation_completed: bool = False
    bias_eval_report_https_url: str | None = None
    safety_red_team_completed: bool = False
    safety_red_team_report_https_url: str | None = None


class OrgComplianceAttestations(HealthGuardModel):
    """Governance attestations keyed to HIPAA Security/Privacy citations.

    Mirrors the procedural rows (checks 11–13, 14–17, 19–20) in README's
    20-check table. Booleans declare policy enforcement; HTTPS URLs ought
    to resolve to immutable policy / runbook artifacts for auditors.
    """

    human_oversight_procedure_documented: bool = False
    human_oversight_policy_https_url: str | None = None

    incident_response_runbook_https_url: str | None = None

    data_lineage_document_https_url: str | None = None

    model_card_https_url: str | None = None

    vendor_risk_phi_processors_reviewed_annually: bool = False
    vendor_baa_obligations_reviewed: bool = False

    cab_approval_required_for_production_ai_changes: bool = False

    prompt_template_git_ref_or_semver: str = ""

    hipaa_breach_notification_runbook_https_url: str | None = None

    access_review_cycle_max_days: int | None = None


class ApplicationConfig(HealthGuardModel):
    """Top-level configuration describing the LLM application under audit."""

    app_name: str
    environment: Literal["dev", "staging", "prod"] = "prod"
    model: ModelConfig
    logging: LoggingConfig
    redaction: RedactionConfig
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    iam_roles: list[IamRole] = Field(default_factory=list)

    model_safety_attestations: ModelSafetyAttestations = Field(
        default_factory=ModelSafetyAttestations,
    )
    org_compliance_attestations: OrgComplianceAttestations = Field(
        default_factory=OrgComplianceAttestations,
    )

    @field_validator("environment")
    @classmethod
    def warn_on_dev(cls, v: str) -> str:
        # The scanner is designed for prod evaluation; dev configs are tolerated
        # but findings are not authoritative.
        return v

    @classmethod
    def from_yaml(cls, path: Path) -> "ApplicationConfig":
        """Load and validate a config from a YAML file."""
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh)
        return cls.model_validate(raw)

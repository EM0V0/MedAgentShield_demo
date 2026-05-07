"""Tests for checklist rows 9–20 (AI safety attestations & org governance YAML)."""

from __future__ import annotations

from healthguard.checks import REGISTRY
from healthguard.checks.access_review_cadence import run as run_access_review
from healthguard.checks.bias_evaluation import run as run_bias
from healthguard.checks.breach_notification_runbook import run as run_breach
from healthguard.checks.change_management_approval import run as run_change_mgmt
from healthguard.checks.data_lineage_documented import run as run_lineage
from healthguard.checks.human_oversight_handoff import run as run_human
from healthguard.checks.incident_runbook_present import run as run_incident
from healthguard.checks.model_card_published import run as run_model_card
from healthguard.checks.output_toxicity_baseline import run as run_toxicity
from healthguard.checks.prompt_template_versioning import run as run_prompt_vc
from healthguard.checks.safety_red_team_evidence import run as run_redteam
from healthguard.checks.vendor_risk_assessment import run as run_vendor
from healthguard.config import (
    ApplicationConfig,
    LoggingConfig,
    ModelConfig,
    ModelSafetyAttestations,
    OrgComplianceAttestations,
    RedactionConfig,
)


def _base_config(
    *,
    model_safe: ModelSafetyAttestations | None = None,
    org: OrgComplianceAttestations | None = None,
) -> ApplicationConfig:
    """Synthetic happy-path config reused across extended checks."""
    ms = model_safe or ModelSafetyAttestations(
        output_toxicity_baseline_completed=True,
        toxicity_eval_report_https_url="https://docs.example.com/toxicity-report.pdf",
        bias_evaluation_completed=True,
        bias_eval_report_https_url="https://docs.example.com/bias-report.pdf",
        safety_red_team_completed=True,
        safety_red_team_report_https_url="https://docs.example.com/redteam-report.pdf",
    )
    oat = org or OrgComplianceAttestations(
        human_oversight_procedure_documented=True,
        human_oversight_policy_https_url="https://docs.example.com/policy/human-oversight.pdf",
        incident_response_runbook_https_url="https://docs.example.com/runbooks/incident.pdf",
        data_lineage_document_https_url="https://docs.example.com/architecture/data-lineage.pdf",
        model_card_https_url="https://docs.example.com/transparency/model-card.pdf",
        vendor_risk_phi_processors_reviewed_annually=True,
        vendor_baa_obligations_reviewed=True,
        cab_approval_required_for_production_ai_changes=True,
        prompt_template_git_ref_or_semver="v2025.10.01",
        hipaa_breach_notification_runbook_https_url=(
            "https://docs.example.com/runbooks/breach-notification.pdf"
        ),
        access_review_cycle_max_days=30,
    )
    return ApplicationConfig(
        app_name="MedAssist",
        environment="prod",
        model=ModelConfig(
            provider="aws-bedrock",
            model_id="anthropic.claude-3-5-sonnet-20241022-v2:0",
            attestation_url="https://docs.example.com/medassist/model-attestation.pdf",
            system_prompt_path=None,
        ),
        logging=LoggingConfig(
            prompt_log_path="/var/log/x/prompt.log",
            response_log_path="/var/log/x/resp.log",
            audit_log_path="/var/log/x/audit.log",
            encryption="kms-cmk",
            object_lock_enabled=True,
        ),
        redaction=RedactionConfig(),
        model_safety_attestations=ms,
        org_compliance_attestations=oat,
    )


def test_registry_exposes_twenty_checks() -> None:
    """Guardrail aligning CLI coverage with README's 20-row matrix."""
    assert len(REGISTRY) == 20


def test_measure_checks_pass_on_happy_path() -> None:
    cfg = _base_config()
    for fn, rmf_expect in (
        (run_toxicity, "MEASURE 2.5"),
        (run_bias, "MEASURE 2.11"),
        (run_redteam, "MEASURE 2.6"),
    ):
        finding = fn(cfg)
        assert finding.passed
        assert finding.rmf_subcategory == rmf_expect


def test_toxicity_fails_when_unattested() -> None:
    ms = ModelSafetyAttestations(
        output_toxicity_baseline_completed=False,
    )
    finding = run_toxicity(_base_config(model_safe=ms))
    assert finding.passed is False
    assert finding.framework_refs["NIST AI RMF"] == "MEASURE 2.5"


def test_bias_framework_ref_matches_readme_matrix() -> None:
    ms = ModelSafetyAttestations(
        bias_evaluation_completed=False,
    )
    finding = run_bias(_base_config(model_safe=ms))
    assert finding.passed is False
    assert finding.rmf_subcategory == "MEASURE 2.11"


def test_human_oversight_requires_https_policy() -> None:
    oat = OrgComplianceAttestations(
        human_oversight_procedure_documented=True,
        human_oversight_policy_https_url="http://insecure.example/policy.pdf",
    )
    finding = run_human(_base_config(org=oat))
    assert finding.passed is False


def test_incident_runbook_refs_hipaa_row() -> None:
    oat = OrgComplianceAttestations()  # All defaults false / unset
    finding = run_incident(_base_config(org=oat))
    assert finding.passed is False
    assert finding.framework_refs["HIPAA Security Rule"].startswith("45 CFR 164.308")


def test_data_lineage_rmf_mapping() -> None:
    oat = OrgComplianceAttestations(
        data_lineage_document_https_url="https://docs.example.com/lineage.pdf",
    )
    finding = run_lineage(_base_config(org=oat))
    assert finding.passed
    assert finding.rmf_subcategory == "MAP 2.3"
    assert "164.502" in finding.framework_refs["HIPAA Privacy Rule"]


def test_model_card_govern_subcategory() -> None:
    finding = run_model_card(_base_config())
    assert finding.passed
    assert finding.rmf_subcategory == "GOVERN 1.4"


def test_vendor_risk_requires_both_flags() -> None:
    oat = OrgComplianceAttestations(
        vendor_risk_phi_processors_reviewed_annually=True,
        vendor_baa_obligations_reviewed=False,
    )
    finding = run_vendor(_base_config(org=oat))
    assert finding.passed is False


def test_change_management_manage_function() -> None:
    oat = OrgComplianceAttestations(
        cab_approval_required_for_production_ai_changes=False,
    )
    finding = run_change_mgmt(_base_config(org=oat))
    assert finding.passed is False
    assert finding.framework_refs["NIST AI RMF"] == "MANAGE 4.1"


def test_prompt_template_version_detects_latest_placeholder() -> None:
    oat = OrgComplianceAttestations(
        prompt_template_git_ref_or_semver="prompts-latest",
    )
    finding = run_prompt_vc(_base_config(org=oat))
    assert finding.passed is False


def test_breach_notification_runbook_critical_severity_when_missing() -> None:
    from healthguard.report import Severity

    oat = OrgComplianceAttestations()
    finding = run_breach(_base_config(org=oat))
    assert finding.passed is False
    assert finding.severity is Severity.CRITICAL


def test_access_review_cycle_bounds() -> None:
    oat = OrgComplianceAttestations(access_review_cycle_max_days=None)
    assert run_access_review(_base_config(org=oat)).passed is False

    oat_wide = OrgComplianceAttestations(access_review_cycle_max_days=120)
    assert run_access_review(_base_config(org=oat_wide)).passed is False

    oat_good = OrgComplianceAttestations(access_review_cycle_max_days=90)
    assert run_access_review(_base_config(org=oat_good)).passed is True

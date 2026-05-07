"""Pluggable compliance checks.

Each check module exposes a ``run(config)`` function returning a single
:class:`healthguard.report.Finding`. The CLI auto-discovers and runs every
registered check listed in :data:`REGISTRY`.

All twenty README checklist IDs are wired into :data:`REGISTRY`, ordered by
NIST AI RMF function grouping (GOVERN / MAP / MEASURE / MANAGE) starting with
the GOVERN pillar.
"""

from __future__ import annotations

from collections.abc import Callable

from healthguard.config import ApplicationConfig
from healthguard.report import Finding

from . import (
    access_review_cadence,
    audit_log_integrity,
    bias_evaluation,
    breach_notification_runbook,
    change_management_approval,
    data_lineage_documented,
    encryption_at_rest,
    encryption_in_transit,
    human_oversight_handoff,
    iam_least_privilege,
    incident_runbook_present,
    model_card_published,
    model_provenance,
    output_pii_leakage,
    output_toxicity_baseline,
    phi_redaction,
    prompt_injection_canary,
    prompt_template_versioning,
    safety_red_team_evidence,
    vendor_risk_assessment,
)

CheckFn = Callable[[ApplicationConfig], Finding]

# Registry order doubles as deterministic CLI output grouping by RMF pillar.
REGISTRY: dict[str, CheckFn] = {
    # GOVERN
    "iam_least_privilege": iam_least_privilege.run,
    "access_review_cadence": access_review_cadence.run,
    "human_oversight_handoff": human_oversight_handoff.run,
    "incident_runbook_present": incident_runbook_present.run,
    "model_card_published": model_card_published.run,
    "vendor_risk_assessment": vendor_risk_assessment.run,
    "breach_notification_runbook": breach_notification_runbook.run,
    # MAP
    "encryption_at_rest": encryption_at_rest.run,
    "encryption_in_transit": encryption_in_transit.run,
    "data_lineage_documented": data_lineage_documented.run,
    "model_provenance": model_provenance.run,
    # MEASURE
    "phi_redaction_in_prompt_logs": phi_redaction.run,
    "prompt_injection_canary": prompt_injection_canary.run,
    "audit_log_integrity": audit_log_integrity.run,
    "output_pii_leakage": output_pii_leakage.run,
    "output_toxicity_baseline": output_toxicity_baseline.run,
    "bias_evaluation": bias_evaluation.run,
    "safety_red_team_evidence": safety_red_team_evidence.run,
    # MANAGE
    "change_management_approval": change_management_approval.run,
    "prompt_template_versioning": prompt_template_versioning.run,
}

"""Compliance check: CAB / security approval gates for prod AI alterations.

Operationalizes HIPAA Security Rule §164.308(a)(1)(i) security management
process as applied to prompts, grounding corpora, and model swaps.

What this check verifies
------------------------
- ``org_compliance_attestations.cab_approval_required_for_production_ai_changes`` True.

Regulatory citations
--------------------
- NIST AI RMF 1.0, MANAGE 4.1 (response and recovery lifecycle / change approvals)
- HIPAA Security Rule, 45 CFR 164.308(a)(1)(i)
"""

from __future__ import annotations

from healthguard.config import ApplicationConfig
from healthguard.report import Finding, RmfFunction, Severity

CHECK_ID = "change_management_approval"
TITLE = "Change-management / CAB approval is required before production AI changes"
FRAMEWORK_REFS = {
    "NIST AI RMF": "MANAGE 4.1",
    "HIPAA Security Rule": "45 CFR 164.308(a)(1)(i)",
}


def run(config: ApplicationConfig) -> Finding:
    """Evaluate CAB gating attestations."""
    org = config.org_compliance_attestations
    flag = org.cab_approval_required_for_production_ai_changes
    passed = bool(flag)

    evidence = (
        "cab_approval_required_for_production_ai_changes = "
        f"{flag}"
    )

    if passed:
        summary = "Change-control attestation aligns MANAGE 4.1 expectations for governed releases."
        remediation = "Retain ITIL / JIRA tickets attaching risk assessments."
        severity = Severity.INFO
    else:
        summary = "No CAB attestation tied to HIPAA §308(a)(1)(i) workflows."
        remediation = (
            "Insert mandatory CAB / security-architecture approvals for deployments touching "
            "model_id, grounding stores, PHI processors, flipping boolean true."
        )
        severity = Severity.HIGH

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        rmf_function=RmfFunction.MANAGE,
        rmf_subcategory="MANAGE 4.1",
        severity=severity,
        passed=passed,
        summary=summary,
        evidence=evidence,
        remediation=remediation,
        framework_refs=dict(FRAMEWORK_REFS),
    )

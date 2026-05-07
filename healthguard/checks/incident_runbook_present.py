"""Compliance check: HIPAA-contingency style incident-response runbook.

Maps to HIPAA Security Rule §164.308(a)(6) contingency planning / disaster
recovery expectations as implemented through actionable IR playbooks tuned
for LLM-mediated incidents.

What this check verifies
------------------------
- ``org_compliance_attestations.incident_response_runbook_https_url`` resolves
  to HTTPS with minimum length heuristic (see ``common.is_https_public_url``).

Regulatory citations
--------------------
- NIST AI RMF 1.0, GOVERN 1.2 (integrate AI resilience into contingency plans)
- HIPAA Security Rule, 45 CFR 164.308(a)(6) (security incident procedures)
"""

from __future__ import annotations

from healthguard.checks.common import is_https_public_url
from healthguard.config import ApplicationConfig
from healthguard.report import Finding, RmfFunction, Severity

CHECK_ID = "incident_runbook_present"
TITLE = "AI-aware security incident-response runbook is published"
FRAMEWORK_REFS = {
    "NIST AI RMF": "GOVERN 1.2",
    "HIPAA Security Rule": "45 CFR 164.308(a)(6)",
}


def run(config: ApplicationConfig) -> Finding:
    """Evaluate incident-response documentation anchor."""
    org = config.org_compliance_attestations
    uri = org.incident_response_runbook_https_url
    passed = is_https_public_url(uri)

    evidence = (
        "incident_response_runbook_https_url = "
        f"{uri if uri else '(unset)'}"
    )

    if passed:
        summary = (
            "IR runbook hyperlink present; align exercises with HIPAA annual testing "
            "obligations and EU AI incident reporting where applicable."
        )
        remediation = "Version-control runbook deltas alongside production rollouts."
        severity = Severity.INFO
    else:
        summary = "No HTTPS incident playbook link is configured; HIPAA §308(a)(6) readiness unknown."
        remediation = (
            "Publish an HTTPS-stored playbook covering model rollback, KMS key revocation, "
            "CloudWatch escalation, PHI breach escalation, populate "
            "incident_response_runbook_https_url accordingly."
        )
        severity = Severity.HIGH

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        rmf_function=RmfFunction.GOVERN,
        rmf_subcategory="GOVERN 1.2",
        severity=severity,
        passed=passed,
        summary=summary,
        evidence=evidence,
        remediation=remediation,
        framework_refs=dict(FRAMEWORK_REFS),
    )

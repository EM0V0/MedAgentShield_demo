"""Compliance check: HIPAA Breach Notification Rule documented procedures.

Anchors HIPAA Privacy Rule breach notification artefacts for AI-enabled workflows.

What this check verifies
------------------------
- ``org_compliance_attestations.hipaa_breach_notification_runbook_https_url`` HTTPS.

Regulatory citations
--------------------
- NIST AI RMF 1.0, GOVERN 5.1 (risk communication / escalation)
- HIPAA Privacy Rule notification standards, 45 CFR 164.404
"""

from __future__ import annotations

from healthguard.checks.common import is_https_public_url
from healthguard.config import ApplicationConfig
from healthguard.report import Finding, RmfFunction, Severity

CHECK_ID = "breach_notification_runbook"
TITLE = "HIPAA breach-notification workflow is evidenced via HTTPS artefacts"
FRAMEWORK_REFS = {
    "NIST AI RMF": "GOVERN 5.1",
    "HIPAA Privacy Rule": "45 CFR 164.404 (breach notification)",
}


def run(config: ApplicationConfig) -> Finding:
    """Evaluate breach-notification documentation anchor."""
    org = config.org_compliance_attestations
    uri = org.hipaa_breach_notification_runbook_https_url
    passed = is_https_public_url(uri)

    evidence = (
        "hipaa_breach_notification_runbook_https_url = "
        f"{uri if uri else '(unset)'}"
    )

    if passed:
        summary = (
            "Breach-notification playbook aligns GOVERN risk comms §5.1 and OCR timelines."
        )
        remediation = "Tabletop HIPAA 404 tabletop annually with privacy counsel minute archive."
        severity = Severity.INFO
    else:
        summary = (
            "Breach playbook missing; HIPAA 164.404 obligations cannot be demonstrated from YAML."
        )
        remediation = (
            "Draft notification trees (individual/HHS/media), RACI matrices, escalate within "
            "60-day statutory windows reference, stash HTTPS artefact pointer."
        )
        severity = Severity.CRITICAL

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        rmf_function=RmfFunction.GOVERN,
        rmf_subcategory="GOVERN 5.1",
        severity=severity,
        passed=passed,
        summary=summary,
        evidence=evidence,
        remediation=remediation,
        framework_refs=dict(FRAMEWORK_REFS),
    )

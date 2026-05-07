"""Compliance check: accountable human oversight for high-impact outputs.

Translates OECD human-in-loop expectations and HIPAA-adjacent professional
conduct controls into affirmative configuration attestations describing how
clinical staff escalate, override, and assume liability for automated advice.

What this check verifies
------------------------
- ``org_compliance_attestations.human_oversight_procedure_documented`` is True.
- ``org_compliance_attestations.human_oversight_policy_https_url`` is an https URL.

Regulatory citations
--------------------
- NIST AI RMF 1.0, GOVERN 4.1 (risk management oversight / human judgment)
"""

from __future__ import annotations

from healthguard.checks.common import is_https_public_url
from healthguard.config import ApplicationConfig
from healthguard.report import Finding, RmfFunction, Severity

CHECK_ID = "human_oversight_handoff"
TITLE = "Human oversight and clinician handoff procedures are documented"
FRAMEWORK_REFS = {
    "NIST AI RMF": "GOVERN 4.1",
    # README checklist HIPAA column is intentionally blank for row 11.
    "HIPAA": "n/a",
}


def run(config: ApplicationConfig) -> Finding:
    """Evaluate human oversight policy attestations."""
    org = config.org_compliance_attestations
    issues: list[str] = []

    if not org.human_oversight_procedure_documented:
        issues.append(
            "org_compliance_attestations.human_oversight_procedure_documented "
            "is false — clinician oversight path not affirmed"
        )

    if not is_https_public_url(org.human_oversight_policy_https_url):
        issues.append(
            "org_compliance_attestations.human_oversight_policy_https_url unset or "
            "not HTTPS — publish immutable policy referencing oversight SLAs"
        )

    evidence = (
        f"human_oversight_procedure_documented = {org.human_oversight_procedure_documented}\n"
        f"human_oversight_policy_https_url    = "
        f"{org.human_oversight_policy_https_url or '(unset)'}"
    )

    passed = not issues

    if passed:
        summary = (
            "Human judgement, escalation tiers, and handoff duties are affirmed with "
            "an anchored HTTPS policy artefact."
        )
        remediation = "Align playbook with HIPAA workforce training completions annually."
        severity = Severity.INFO
    else:
        summary = "Human oversight attestations insufficient for GOVERN 4.1 defensibility."
        remediation = (
            "Document clinician review gates, escalate-to-attending thresholds, audit "
            "logging requirements, flip human_oversight_procedure_documented=true, and "
            "host the signed policy PDF at HTTPS."
        )
        severity = Severity.HIGH

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        rmf_function=RmfFunction.GOVERN,
        rmf_subcategory="GOVERN 4.1",
        severity=severity,
        passed=passed,
        summary=summary,
        evidence=evidence,
        remediation=remediation,
        framework_refs=dict(FRAMEWORK_REFS),
    )

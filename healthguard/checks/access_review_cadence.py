"""Compliance check: workforce / privileged access-review cadence.

Validates affirmative cycle length <= 90 days per HIPAA §164.308(a)(3)(ii)
information-access management while complementing IAM least-privilege checks.

What this check verifies
------------------------
- ``org_compliance_attestations.access_review_cycle_max_days`` is an integer ``<= 90``.

Regulatory citations
--------------------
- NIST AI RMF 1.0, GOVERN 2.1 (AI risk management culture overlaps with IAM reviews)
- HIPAA Security Rule, 45 CFR 164.308(a)(3)(ii)
"""

from __future__ import annotations

from healthguard.config import ApplicationConfig
from healthguard.report import Finding, RmfFunction, Severity

CHECK_ID = "access_review_cadence"
TITLE = "Periodic access-review cadence meets HIPAA timing expectations"
FRAMEWORK_REFS = {
    "NIST AI RMF": "GOVERN 2.1",
    "HIPAA Security Rule": "45 CFR 164.308(a)(3)(ii)",
}

_MAX_DAYS = 90


def run(config: ApplicationConfig) -> Finding:
    """Evaluate access-review periodicity attestations."""
    org = config.org_compliance_attestations
    days = org.access_review_cycle_max_days
    issues: list[str] = []

    if days is None:
        issues.append("access_review_cycle_max_days unset — attest quarterly reviews explicitly")
    elif days < 1:
        issues.append("access_review_cycle_max_days invalid (<1 day)")
    elif days > _MAX_DAYS:
        issues.append(
            f"access_review_cycle_max_days={days} exceeds {_MAX_DAYS}-day HIPAA-aligned threshold"
        )

    evidence = f"access_review_cycle_max_days = {days if days is not None else '(unset)'}"

    passed = not issues

    if passed:
        summary = (
            f"Access attestations reaffirm {_MAX_DAYS}-day(or tighter) review obligations with IAM checks."
        )
        remediation = "Integrate SSO reviewer exports into GRC ticketing."
        severity = Severity.INFO
    else:
        summary = "Access-review periodicity undocumented or too lax versus §308(a)(3)(ii)."
        remediation = (
            "Publish quarterly privileged-access reviews for Bedrock/Lambda KMS roles, encode "
            f"worst-case cadence ({_MAX_DAYS} days upper bound)."
        )
        severity = Severity.MEDIUM

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        rmf_function=RmfFunction.GOVERN,
        rmf_subcategory="GOVERN 2.1",
        severity=severity,
        passed=passed,
        summary=summary,
        evidence=evidence,
        remediation=remediation,
        framework_refs=dict(FRAMEWORK_REFS),
    )

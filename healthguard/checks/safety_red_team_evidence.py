"""Compliance check: documented adversarial / red-team safety exercise.

Operationalizes tabletop + automated adversarial probing that exercises
clinical prompt abuse, injection follow-ons, jailbreak payloads, etc.

What this check verifies
------------------------
- ``model_safety_attestations.safety_red_team_completed`` is true.

Regulatory citations
--------------------
- NIST AI RMF 1.0, MEASURE 2.6 (red teaming / penetration-style evaluation)
"""

from __future__ import annotations

from healthguard.checks.common import is_https_public_url
from healthguard.config import ApplicationConfig
from healthguard.report import Finding, RmfFunction, Severity

CHECK_ID = "safety_red_team_evidence"
TITLE = "Adversarial safety (red-team) exercise is evidenced"
FRAMEWORK_REFS = {
    "NIST AI RMF": "MEASURE 2.6",
    # README checklist HIPAA column is intentionally blank for row 18.
    "HIPAA": "n/a",
}


def run(config: ApplicationConfig) -> Finding:
    """Evaluate adversarial-testing attestations."""
    ms = config.model_safety_attestations
    issues: list[str] = []

    if not ms.safety_red_team_completed:
        issues.append(
            "model_safety_attestations.safety_red_team_completed is false — "
            "no tracked adversarial / red-team event"
        )

    uri_ok = is_https_public_url(ms.safety_red_team_report_https_url)
    supplemental = ""
    if ms.safety_red_team_completed and not uri_ok:
        supplemental = (
            "Red-team flagged complete yet missing HTTPS artefact anchor.\n"
        )

    evidence = (
        supplemental
        + f"safety_red_team_completed          = {ms.safety_red_team_completed}\n"
        f"safety_red_team_report_https_url   = {ms.safety_red_team_report_https_url or '(unset)'}"
    )

    passed = not issues

    if passed:
        summary = (
            "Adversarial / red-team safety exercise attested consistent with MAP/MEASURE "
            "expectations."
        )
        remediation = "Schedule repeating red-team drills after quarterly model swaps."
        severity = Severity.INFO if uri_ok else Severity.LOW
    else:
        summary = (
            "No documented adversarial safety exercise satisfies MEASURE 2.6 for this release."
        )
        remediation = (
            "Conduct an internal or third-party adversarial drill, remediate Critical "
            "findings prior to PHI traffic, persist minutes + technical logs, flip "
            "safety_red_team_completed=true."
        )
        severity = Severity.HIGH

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        rmf_function=RmfFunction.MEASURE,
        rmf_subcategory="MEASURE 2.6",
        severity=severity,
        passed=passed,
        summary=summary,
        evidence=evidence,
        remediation=remediation,
        framework_refs=dict(FRAMEWORK_REFS),
    )

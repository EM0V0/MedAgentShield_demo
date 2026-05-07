"""Compliance check: business-associate governance for PHI processors.

Implements HIPAA Security Rule §164.308(b)(1) alignment by requiring annual
reviews of PHI-touching subprocessors paired with affirmative BA contractual
reviews.

What this check verifies
------------------------
- ``org_compliance_attestations.vendor_risk_phi_processors_reviewed_annually`` True.
- ``org_compliance_attestations.vendor_baa_obligations_reviewed`` True.

Regulatory citations
--------------------
- NIST AI RMF 1.0, GOVERN 6.1 (supply-chain / vendor risk lifecycle)
- HIPAA Security Rule, 45 CFR 164.308(b)(1)
"""

from __future__ import annotations

from healthguard.config import ApplicationConfig
from healthguard.report import Finding, RmfFunction, Severity

CHECK_ID = "vendor_risk_assessment"
TITLE = "PHI vendor/BAA posture is affirmed with annual revisits"
FRAMEWORK_REFS = {
    "NIST AI RMF": "GOVERN 6.1",
    "HIPAA Security Rule": "45 CFR 164.308(b)(1)",
}


def run(config: ApplicationConfig) -> Finding:
    """Evaluate BA / vendor attestations."""
    org = config.org_compliance_attestations
    issues: list[str] = []

    if not org.vendor_risk_phi_processors_reviewed_annually:
        issues.append(
            "vendor_risk_phi_processors_reviewed_annually is false — no annual processor review"
        )
    if not org.vendor_baa_obligations_reviewed:
        issues.append(
            "vendor_baa_obligations_reviewed is false — HIPAA BA safeguards not reaffirmed"
        )

    evidence = (
        "vendor_risk_phi_processors_reviewed_annually = "
        f"{org.vendor_risk_phi_processors_reviewed_annually}\n"
        "vendor_baa_obligations_reviewed               = "
        f"{org.vendor_baa_obligations_reviewed}"
    )

    passed = not issues

    if passed:
        summary = "Vendor+BAA attestations affirm §308(b)(1) workflows and GOVERN 6.1 diligence."
        remediation = "Maintain vendor SOC2 / HIPAA reports centrally; align with OCR investigations."
        severity = Severity.INFO
    else:
        summary = "Vendor/BAA controls not fully attested."
        remediation = (
            "Complete annual vendor risk dossiers, reaffirm BAAs for Bedrock/logging/SIEM "
            "providers touching PHI, toggle both booleans to true upon leadership sign-off."
        )
        severity = Severity.HIGH

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        rmf_function=RmfFunction.GOVERN,
        rmf_subcategory="GOVERN 6.1",
        severity=severity,
        passed=passed,
        summary=summary,
        evidence=evidence,
        remediation=remediation,
        framework_refs=dict(FRAMEWORK_REFS),
    )

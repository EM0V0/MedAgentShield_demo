"""Compliance check: authoritative model-card publication for transparency.

Separate from MAP 4.1 provenance attestation URLs, GOVERN 1.4 emphasises board-
level oversight of AI documentation; this gate ensures a broadly consumable model
card is hosted at HTTPS separately from infra-level attestation.

What this check verifies
------------------------
- ``org_compliance_attestations.model_card_https_url`` resolves to HTTPS.

Regulatory citations
--------------------
- NIST AI RMF 1.0, GOVERN 1.4 (establish transparent policies & stakeholder comms)
- EU AI Act, Art. 11 & Annex IV-ish documentation expectations when applicable
"""

from __future__ import annotations

from healthguard.checks.common import is_https_public_url
from healthguard.config import ApplicationConfig
from healthguard.report import Finding, RmfFunction, Severity

CHECK_ID = "model_card_published"
TITLE = "Model card for transparency obligations is reachable via HTTPS"
FRAMEWORK_REFS = {
    "NIST AI RMF": "GOVERN 1.4",
    # README checklist HIPAA column is intentionally blank for row 14.
    "HIPAA": "n/a",
}


def run(config: ApplicationConfig) -> Finding:
    """Evaluate published model-card URL."""
    org = config.org_compliance_attestations
    uri = org.model_card_https_url
    passed = is_https_public_url(uri)

    evidence_lines = [
        f"model_card_https_url                   = {uri or '(unset)'}",
        f"model.attestation_url                  = {config.model.attestation_url or '(unset)'}",
    ]

    supplemental = ""
    if uri and config.model.attestation_url and uri == config.model.attestation_url:
        supplemental = (
            "NOTE: Identical URLs for model-card + MAP attestation is acceptable "
            "if the artefact fulfills both intents.\n"
        )

    evidence = supplemental + "\n".join(evidence_lines)

    if passed:
        summary = "Model-card URL satisfies GOVERN 1.4 publication expectations alongside MAP attestation flows."
        remediation = "Update card after hyperparameter jumps or PCCP deltas."
        severity = Severity.INFO
    else:
        summary = "No distinct / verified model-card hyperlink is configured for governance transparency."
        remediation = (
            "Publish clinician-facing facts (limitations, biases, misuse, maintenance) "
            "and cite HTTPS location in model_card_https_url."
        )
        severity = Severity.MEDIUM

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        rmf_function=RmfFunction.GOVERN,
        rmf_subcategory="GOVERN 1.4",
        severity=severity,
        passed=passed,
        summary=summary,
        evidence=evidence,
        remediation=remediation,
        framework_refs=dict(FRAMEWORK_REFS),
    )

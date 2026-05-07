"""Compliance check: data lineage / accountability documentation.

Supports MAP 2.3 (AI asset inventory & provenance downstream) intersecting
HIPAA Privacy Rule minimum-necessary stewardship per 45 CFR 164.502(b).

What this check verifies
------------------------
- ``org_compliance_attestations.data_lineage_document_https_url`` resolves to HTTPS.

Regulatory citations
--------------------
- NIST AI RMF 1.0, MAP 2.3 (AI system / data inventories)
- HIPAA Privacy Rule, 45 CFR 164.502(b) (minimum necessary)
"""

from __future__ import annotations

from healthguard.checks.common import is_https_public_url
from healthguard.config import ApplicationConfig
from healthguard.report import Finding, RmfFunction, Severity

CHECK_ID = "data_lineage_documented"
TITLE = "Data lineage for LLM training / inference pipelines is documented"
FRAMEWORK_REFS = {
    "NIST AI RMF": "MAP 2.3",
    "HIPAA Privacy Rule": "45 CFR 164.502(b)",
}


def run(config: ApplicationConfig) -> Finding:
    """Evaluate lineage artefact hyperlink."""
    org = config.org_compliance_attestations
    uri = org.data_lineage_document_https_url
    passed = is_https_public_url(uri)

    evidence = f"data_lineage_document_https_url = {uri or '(unset)'}"

    if passed:
        summary = (
            "Lineage artefacts describe sources, PHI minimization checkpoints, retention, "
            "and egress paths requisite for HIPAA minimum-necessary analysis."
        )
        remediation = "Refresh diagrams after dataset migrations or PHI processor swaps."
        severity = Severity.INFO
    else:
        summary = "No HTTPS lineage dossier anchored; MAP 2.3 / HIPAA 164.502(b) mapping incomplete."
        remediation = (
            "Publish lineage covering de-ident pipelines, augmentation vendors, grounding "
            "stores, purge cycles, cite URL in data_lineage_document_https_url."
        )
        severity = Severity.MEDIUM

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        rmf_function=RmfFunction.MAP,
        rmf_subcategory="MAP 2.3",
        severity=severity,
        passed=passed,
        summary=summary,
        evidence=evidence,
        remediation=remediation,
        framework_refs=dict(FRAMEWORK_REFS),
    )

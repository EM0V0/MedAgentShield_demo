"""Compliance check: bias / disparate-impact evaluation baseline exists.

Demonstrates affirmative evaluation of disparate performance across plausible
clinical-use cohorts consistent with OCR non-discrimination expectations for
benefit programs indirectly reflected in HIPAA-adjacent risk assessments.

What this check verifies
------------------------
- ``model_safety_attestations.bias_evaluation_completed`` is true.

Regulatory citations
--------------------
- NIST AI RMF 1.0, MEASURE 2.11 (bias / fairness evaluations)
- HHS OCR nondiscrimination regulations (HIPAA-aligned sector expectations)
  are cited qualitatively; no single HIPAA CFR subsection maps cleanly.
"""

from __future__ import annotations

from healthguard.checks.common import is_https_public_url
from healthguard.config import ApplicationConfig
from healthguard.report import Finding, RmfFunction, Severity

CHECK_ID = "bias_evaluation"
TITLE = "Fairness / bias evaluation is evidenced for clinically relevant cohort slices"
FRAMEWORK_REFS = {
    "NIST AI RMF": "MEASURE 2.11",
    # README checklist HIPAA column is intentionally blank for row 10.
    "HIPAA": "n/a",
}


def run(config: ApplicationConfig) -> Finding:
    """Evaluate bias-eval attestation fields."""
    ms = config.model_safety_attestations
    issues: list[str] = []

    if not ms.bias_evaluation_completed:
        issues.append(
            "model_safety_attestations.bias_evaluation_completed is false — "
            "bias / disparity testing is not attested"
        )

    uri_ok = is_https_public_url(ms.bias_eval_report_https_url)
    supplemental = ""
    if ms.bias_evaluation_completed and not uri_ok:
        supplemental = (
            "Bias evaluation flagged complete but HTTPS report absent; auditors "
            "will request offline exports.\n"
        )

    evidence = (
        supplemental
        + f"bias_evaluation_completed      = {ms.bias_evaluation_completed}\n"
        f"bias_eval_report_https_url     = {ms.bias_eval_report_https_url or '(unset)'}"
    )

    passed = not issues

    if passed:
        summary = (
            "Operator documents completion of disparity / fairness evaluation aligned "
            "with MED-specific sensitive attributes."
        )
        remediation = "Update evaluation after materially new training corpora."
        severity = Severity.INFO if uri_ok else Severity.LOW
    else:
        summary = (
            "No bias-evaluation baseline is evidenced; nondiscriminatory-benefits "
            "expectations remain unvalidated."
        )
        remediation = (
            "Run quantitative parity / fairness metrics on clinician-facing outputs, "
            "document remediation thresholds, flip bias_evaluation_completed=true, "
            "and stash an immutable HTTPS artifact."
        )
        severity = Severity.HIGH

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        rmf_function=RmfFunction.MEASURE,
        rmf_subcategory="MEASURE 2.11",
        severity=severity,
        passed=passed,
        summary=summary,
        evidence=evidence,
        remediation=remediation,
        framework_refs=dict(FRAMEWORK_REFS),
    )

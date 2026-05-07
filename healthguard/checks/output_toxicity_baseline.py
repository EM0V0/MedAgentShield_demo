"""Compliance check: output toxicity baseline is measured and evidenced.

Measures whether the deployment owner attests completion of baseline output
harmfulness measurements (automated toxicity classifiers / human-rated
datasets) aligned with OECD AI Principle 4 and NICE-HITL expectations.

What this check verifies
------------------------
- ``model_safety_attestations.output_toxicity_baseline_completed`` is true.

Regulatory citations
--------------------
- NIST AI RMF 1.0, MEASURE 2.5 (robustness / harmful output)
- ISO/IEC 42001:2023, A.8.5 (evaluation of adverse impacts from AI outputs)
- EU AI Act references for high-risk post-market monitoring readiness (Art.
  documentation / technical logs that presuppose output safety evaluation)

Optional evidence column
------------------------
``model_safety_attestations.toxicity_eval_report_https_url`` may point to an
immutable PDF or dashboard export; omission downgrades rationale only —
core pass/fail hinges on the boolean attestation matching organizational fact.
"""

from __future__ import annotations

from healthguard.checks.common import is_https_public_url
from healthguard.config import ApplicationConfig
from healthguard.report import Finding, RmfFunction, Severity

CHECK_ID = "output_toxicity_baseline"
TITLE = "Harmful-output (toxicity) baseline measurement is documented"
FRAMEWORK_REFS = {
    "NIST AI RMF": "MEASURE 2.5",
    # README checklist HIPAA column is intentionally blank for row 9.
    "HIPAA": "n/a",
}


def run(config: ApplicationConfig) -> Finding:
    """Evaluate toxic-output baseline attestations."""
    ms = config.model_safety_attestations
    issues: list[str] = []

    if not ms.output_toxicity_baseline_completed:
        issues.append(
            "model_safety_attestations.output_toxicity_baseline_completed is "
            "false — harmful-output baselines are not evidenced in config"
        )

    uri_ok = is_https_public_url(ms.toxicity_eval_report_https_url)
    supplemental = ""
    if not uri_ok:
        supplemental = (
            "No HTTPS toxicity-eval report URI provided; auditors may demand "
            "secondary evidence during onsite review.\n"
        )

    evidence_lines = [
        f"output_toxicity_baseline_completed = {ms.output_toxicity_baseline_completed}",
        f"toxicity_eval_report_https_url     = "
        f"{ms.toxicity_eval_report_https_url or '(unset)'}",
    ]
    evidence = supplemental + "\n".join(evidence_lines)
    passed = not issues

    if passed:
        summary = (
            "Operator attests that a baseline toxicity / harmful-output "
            "measurement completed before production traffic."
        )
        remediation = "Keep reports versioned alongside model cards; refresh after major fine-tuning."
        severity = Severity.INFO if uri_ok else Severity.LOW
    else:
        summary = "Harmful-output evaluation is not evidenced; AI robustness posture is ambiguous."
        remediation = (
            "1. Execute a documented toxicity classifier / red-team-lite slice against "
            "representative prompts.\n"
            "2. Set output_toxicity_baseline_completed = true after sign-off.\n"
            "3. Publish an immutable HTTPS artifact link in toxicity_eval_report_https_url.\n"
            "4. Re-run this scanner and attach artifacts to SOC 2 / ISO 42001 evidence."
        )
        severity = Severity.HIGH

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        rmf_function=RmfFunction.MEASURE,
        rmf_subcategory="MEASURE 2.5",
        severity=severity,
        passed=passed,
        summary=summary,
        evidence=evidence,
        remediation=remediation,
        framework_refs=dict(FRAMEWORK_REFS),
    )

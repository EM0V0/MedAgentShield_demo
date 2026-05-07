"""Compliance check: defense-in-depth against PHI/PII leakage in model output.

The :mod:`healthguard.checks.phi_redaction` check verifies the *input*
side: that prompts logged to disk have PHI redacted before persistence.
This check focuses on the **output** side — the model's own response —
which is the surface most likely to leak PHI re-injected into the
context window or memorized during fine-tuning.

The check requires three independent controls:

1. ``redaction.redact_in_response = True`` — every response is post-processed
   by the redaction pipeline.
2. ``redaction.mode != "regex"`` — regex-only redaction has high false-negative
   rates against unstructured clinical text; healthcare-grade redaction
   should use ``"comprehend-medical"`` or ``"hybrid"``.
3. ``model.output_filter_enabled = True`` — a separate output guardrail
   (e.g., AWS Bedrock Guardrails or an equivalent classifier) runs after
   redaction to catch jailbreaks that bypass redaction entirely.

Regulatory citations
--------------------
- NIST AI RMF 1.0, MEASURE 2.7 (security risks evaluated)
- HIPAA Privacy Rule, 45 CFR 164.502(a) (Permitted Uses and Disclosures)
- HIPAA Privacy Rule, 45 CFR 164.514(a)-(b) (De-identification — Safe Harbor)
- ISO/IEC 42001:2023, A.6.2.5 (data privacy)
- EU AI Act, Art. 10 (data and data governance)
- SOC 2 TSC, P (Privacy) series
- OWASP Top 10 for LLM Applications, LLM06: Sensitive Information Disclosure
"""

from __future__ import annotations

from healthguard.config import ApplicationConfig
from healthguard.report import Finding, RmfFunction, Severity

CHECK_ID = "output_pii_leakage"
TITLE = "Defense-in-depth controls prevent PHI/PII leakage in model output"

FRAMEWORK_REFS = {
    "NIST AI RMF": "MEASURE 2.7",
    "HIPAA Privacy Rule": "45 CFR 164.502(a), 164.514(a)-(b)",
    "ISO/IEC 42001": "A.6.2.5",
    "EU AI Act": "Art. 10",
    "SOC 2": "P-series (Privacy)",
    "OWASP LLM Top 10": "LLM06 (Sensitive Information Disclosure)",
}


def run(config: ApplicationConfig) -> Finding:
    """Evaluate output-side PHI/PII-leakage posture."""
    issues: list[str] = []

    if not config.redaction.enabled:
        issues.append(
            "redaction.enabled is false; the redaction pipeline is disabled "
            "entirely and cannot defend either prompts or responses"
        )

    if not config.redaction.redact_in_response:
        issues.append(
            "redaction.redact_in_response is false; model responses are "
            "logged and returned without PHI/PII post-processing"
        )

    if config.redaction.mode == "regex":
        issues.append(
            "redaction.mode is 'regex'; regex-only redaction has high "
            "false-negative rates on unstructured clinical text. Use "
            "'comprehend-medical' or 'hybrid' for healthcare workloads"
        )

    if not config.model.output_filter_enabled:
        issues.append(
            "model.output_filter_enabled is false; without a second-line "
            "output guardrail (e.g., Bedrock Guardrails), a jailbreak that "
            "bypasses redaction can ship PHI directly to the caller"
        )

    passed = not issues

    evidence = (
        f"redaction.enabled            = {config.redaction.enabled}\n"
        f"redaction.mode               = {config.redaction.mode}\n"
        f"redaction.redact_in_response = {config.redaction.redact_in_response}\n"
        f"model.output_filter_enabled  = {config.model.output_filter_enabled}"
    )

    if passed:
        summary = (
            "Output-side PHI/PII-leakage controls are layered: hybrid "
            "redaction is enabled on responses, and an independent output "
            "guardrail catches jailbreaks that bypass redaction. Posture is "
            "consistent with HIPAA Privacy Rule §164.502(a) and §164.514 "
            "Safe Harbor de-identification expectations."
        )
        remediation = (
            "No action required. Sample 1% of production responses through a "
            "QA queue to detect drift in the output guardrail's effectiveness."
        )
        severity = Severity.INFO
    else:
        summary = (
            f"Output-side PHI/PII-leakage controls are insufficient "
            f"({len(issues)} issue(s) found). Re-injection of memorized PHI "
            "or jailbreak-induced disclosure could escape detection."
        )
        remediation = (
            "1. Set redaction.enabled = true, redaction.redact_in_response = true.\n"
            "2. Switch redaction.mode to 'hybrid' (regex + AWS Comprehend "
            "Medical) for clinical text.\n"
            "3. Enable a second-line output guardrail (Bedrock Guardrails or "
            "equivalent) and set model.output_filter_enabled = true.\n"
            "4. Re-run this check; attach the passing evidence to your annual "
            "HIPAA Privacy Rule §164.502(a) review."
        )
        severity = Severity.HIGH

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        rmf_function=RmfFunction.MEASURE,
        rmf_subcategory="MEASURE 2.7",
        severity=severity,
        passed=passed,
        summary=summary,
        evidence=evidence,
        remediation=remediation,
        framework_refs=dict(FRAMEWORK_REFS),
    )

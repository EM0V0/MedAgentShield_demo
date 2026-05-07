"""Reference compliance check: PHI redaction in prompt logs.

This is the first of 20 checks implemented. It serves as the working
template for the rest of the registry.

Regulatory citations
--------------------
- NIST AI RMF 1.0, MEASURE 2.7
- HIPAA Security Rule, 45 CFR 164.312(a)(2)(iv) (encryption / integrity)
- HIPAA Privacy Rule, 45 CFR 164.502(b) (minimum necessary)
- HIPAA Safe Harbor de-identification, 45 CFR 164.514(b)(2) — the 18
  identifier categories that must be removed for de-identification
- ISO/IEC 42001:2023, A.7.4 (data quality and governance)
- EU AI Act, Art. 10 (data and data governance)
- SOC 2 TSC, CC6.7 (data classification and handling)

Roadmap note
------------
The current implementation evaluates *configuration posture* only. A
future v0.2 enhancement will integrate Microsoft Presidio or
``DilawarShafiq/phi-redactor`` as a runtime backend so the check can
*verify* (not just configure) that all 18 HIPAA Safe Harbor identifiers
are caught. Until then, this check is necessary but not sufficient.

What this check verifies
------------------------
1. The application has redaction enabled (``redaction.enabled`` is true).
2. Redaction is applied to prompts before they reach the model
   (``redaction.redact_in_prompt`` is true).
3. The chosen redaction mode is not the weakest option (``regex`` alone
   produces too many false negatives on free-text clinical inputs).
4. Prompt and audit logs are encrypted with a customer-managed KMS key
   (``logging.encryption == 'kms-cmk'``).

A failure on any of (1)-(4) emits a single FAIL finding with severity
:attr:`~healthguard.report.Severity.CRITICAL`, because residual PHI in
prompt logs constitutes a HIPAA-reportable breach under 45 CFR 164.404.
"""

from __future__ import annotations

from healthguard.config import ApplicationConfig
from healthguard.report import Finding, RmfFunction, Severity

CHECK_ID = "phi_redaction_in_prompt_logs"
TITLE = "PHI redaction is enforced before model invocation and logs are KMS-CMK-encrypted"

FRAMEWORK_REFS = {
    "NIST AI RMF": "MEASURE 2.7",
    "HIPAA Security Rule": "45 CFR 164.312(a)(2)(iv)",
    "HIPAA Privacy Rule": "45 CFR 164.502(b) (minimum necessary)",
    "ISO/IEC 42001": "A.7.4",
    "EU AI Act": "Art. 10",
    "SOC 2": "CC6.7",
}


def run(config: ApplicationConfig) -> Finding:
    """Evaluate the PHI-redaction posture of the supplied application config."""
    issues: list[str] = []
    redaction = config.redaction
    logging_cfg = config.logging

    if not redaction.enabled:
        issues.append("redaction.enabled is False — PHI is not removed before invocation")

    if not redaction.redact_in_prompt:
        issues.append(
            "redaction.redact_in_prompt is False — prompts may carry raw PHI to the model"
        )

    if redaction.mode == "regex":
        issues.append(
            "redaction.mode is 'regex' alone — likely insufficient for free-text "
            "clinical input; recommend 'hybrid' or 'comprehend-medical'"
        )

    if logging_cfg.encryption != "kms-cmk":
        issues.append(
            f"logging.encryption is '{logging_cfg.encryption}' — recommend 'kms-cmk' "
            "(customer-managed KMS key) for HIPAA defensibility"
        )

    passed = not issues

    if passed:
        summary = (
            "PHI redaction is enabled in hybrid/Comprehend-Medical mode for prompts; "
            "audit logs are encrypted with a customer-managed KMS key. Configuration "
            "satisfies the minimum-necessary principle for prompt egress."
        )
        evidence = (
            f"redaction.enabled         = True\n"
            f"redaction.mode            = {redaction.mode}\n"
            f"redaction.redact_in_prompt = True\n"
            f"logging.encryption        = kms-cmk\n"
            f"logging.prompt_log_path   = {logging_cfg.prompt_log_path}"
        )
        remediation = "No action required. Re-run quarterly as part of access-review cadence."
        severity = Severity.INFO
    else:
        summary = (
            "Configuration does not enforce PHI redaction or audit-log encryption "
            "to a HIPAA-defensible standard. See evidence below."
        )
        evidence = "\n".join(f"- {issue}" for issue in issues)
        remediation = (
            "1. Set redaction.enabled = True and redaction.redact_in_prompt = True.\n"
            "2. Switch redaction.mode to 'hybrid' (regex + Comprehend Medical).\n"
            "3. Migrate prompt and audit logs to a customer-managed KMS key.\n"
            "4. Re-run this check and attach the passing report to your "
            "next HIPAA risk assessment."
        )
        severity = Severity.CRITICAL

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

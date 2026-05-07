"""Compliance check: log artifacts are encrypted at rest with a CMK.

The check verifies that the application's prompt log, response log, and
audit log are configured for encryption at rest using a customer-managed
KMS key (``kms-cmk``). AWS-managed keys (``kms-aws-managed``) are
flagged as MEDIUM because they satisfy HIPAA at the encryption-algorithm
layer but do not give the covered entity sole control of the key
material — a control auditors increasingly expect for PHI workloads.

Regulatory citations
--------------------
- NIST AI RMF 1.0, MAP 4.1 (third-party / runtime risk)
- HIPAA Security Rule, 45 CFR 164.312(a)(2)(iv) (Encryption / Decryption)
- HIPAA Security Rule, 45 CFR 164.312(c)(1) (Integrity)
- HHS Guidance to Render Unsecured PHI Unusable, Unreadable, or Indecipherable
- ISO/IEC 42001:2023, A.7.4 (data integrity)
- EU AI Act, Art. 15
- SOC 2 TSC, CC6.1 (logical access — at-rest encryption)
"""

from __future__ import annotations

from healthguard.config import ApplicationConfig
from healthguard.report import Finding, RmfFunction, Severity

CHECK_ID = "encryption_at_rest"
TITLE = "Log artifacts are encrypted at rest with a customer-managed KMS key"

FRAMEWORK_REFS = {
    "NIST AI RMF": "MAP 4.1",
    "HIPAA Security Rule": "45 CFR 164.312(a)(2)(iv), 164.312(c)(1)",
    "HHS PHI Guidance": "Encryption at Rest",
    "ISO/IEC 42001": "A.7.4",
    "EU AI Act": "Art. 15",
    "SOC 2": "CC6.1",
}


def run(config: ApplicationConfig) -> Finding:
    """Evaluate at-rest encryption posture for application log artifacts."""
    issues: list[str] = []

    encryption = config.logging.encryption

    if encryption == "none":
        issues.append(
            "logging.encryption is set to 'none' — log artifacts containing "
            "prompt/response data are stored in cleartext"
        )
        severity = Severity.CRITICAL
    elif encryption == "kms-aws-managed":
        # AWS-managed keys satisfy the algorithmic requirement but do not let
        # the covered entity rotate, audit usage, or revoke independently.
        issues.append(
            "logging.encryption uses AWS-managed KMS keys; HIPAA-regulated "
            "workloads should use customer-managed keys (CMK) so that the "
            "covered entity controls rotation, key usage logging, and key "
            "deletion windows"
        )
        severity = Severity.MEDIUM
    else:
        # kms-cmk path — strongest posture supported by the schema.
        severity = Severity.INFO

    passed = not issues

    evidence = (
        f"logging.encryption        = {encryption}\n"
        f"logging.object_lock       = {config.logging.object_lock_enabled}\n"
        f"logging.audit_log_path    = {config.logging.audit_log_path}\n"
        f"logging.prompt_log_path   = {config.logging.prompt_log_path}\n"
        f"logging.response_log_path = {config.logging.response_log_path}"
    )

    if passed:
        summary = (
            "Log artifacts are encrypted at rest with a customer-managed KMS "
            "key (CMK), satisfying HIPAA encryption guidance and giving the "
            "covered entity sole control of key material."
        )
        remediation = (
            "No action required. Confirm the KMS key has annual rotation "
            "enabled and that key-usage CloudTrail events are routed to the "
            "audit log destination."
        )
    else:
        summary = (
            f"At-rest encryption posture is insufficient ({len(issues)} issue(s) found). "
            "Log artifacts may contain PHI in cleartext or under a key the "
            "covered entity does not exclusively control."
        )
        remediation = (
            "1. Provision a dedicated customer-managed KMS key (CMK) for this "
            "workload with `EnableKeyRotation = true`.\n"
            "2. Re-target every prompt-, response-, and audit-log destination "
            "to use the CMK (S3 SSE-KMS / CloudWatch Logs KMS).\n"
            "3. Update logging.encryption to 'kms-cmk' and re-run this check.\n"
            "4. Attach the passing evidence to your HIPAA Security Rule "
            "documentation under §164.312(a)(2)(iv)."
        )

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        rmf_function=RmfFunction.MAP,
        rmf_subcategory="MAP 4.1",
        severity=severity,
        passed=passed,
        summary=summary,
        evidence=evidence,
        remediation=remediation,
        framework_refs=dict(FRAMEWORK_REFS),
    )

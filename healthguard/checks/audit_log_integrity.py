"""Compliance check: audit log is tamper-evident (WORM) and CMK-encrypted.

HIPAA §164.312(b) requires covered entities to "implement hardware,
software, and/or procedural mechanisms that record and examine activity
in information systems that contain or use ePHI." For a cloud-hosted
healthcare LLM, the strongest defensible control is to write the audit
log to an object store with **Write-Once-Read-Many (WORM)** semantics —
typically S3 with Object Lock in compliance mode — under a
customer-managed KMS key.

This check validates that:

1. ``logging.audit_log_path`` points to an S3 location (``s3://...``).
   Local file paths cannot offer cryptographic tamper-evidence.
2. ``logging.object_lock_enabled`` is ``True`` (Object Lock provides
   the WORM property).
3. ``logging.encryption == "kms-cmk"`` so that key-usage events
   themselves can be audited via CloudTrail.

Regulatory citations
--------------------
- NIST AI RMF 1.0, MEASURE 2.8 (TEVV / monitoring)
- HIPAA Security Rule, 45 CFR 164.312(b) (Audit Controls)
- HIPAA Security Rule, 45 CFR 164.312(c)(1) (Integrity)
- ISO/IEC 42001:2023, A.6.2.8 (audit logging)
- EU AI Act, Art. 12 (record-keeping)
- SOC 2 TSC, CC7.2, CC7.3 (system monitoring and incident detection)
"""

from __future__ import annotations

from healthguard.config import ApplicationConfig
from healthguard.report import Finding, RmfFunction, Severity

CHECK_ID = "audit_log_integrity"
TITLE = "Audit log is WORM-protected (S3 Object Lock) and CMK-encrypted"

FRAMEWORK_REFS = {
    "NIST AI RMF": "MEASURE 2.8",
    "HIPAA Security Rule": "45 CFR 164.312(b), 164.312(c)(1)",
    "ISO/IEC 42001": "A.6.2.8",
    "EU AI Act": "Art. 12",
    "SOC 2": "CC7.2, CC7.3",
}


def run(config: ApplicationConfig) -> Finding:
    """Evaluate audit-log integrity posture."""
    issues: list[str] = []

    audit_path = config.logging.audit_log_path

    if not audit_path.startswith("s3://"):
        issues.append(
            f"logging.audit_log_path is '{audit_path}'; HIPAA §164.312(b) "
            "audit controls require tamper-evident storage. Local filesystem "
            "paths cannot provide cryptographic WORM guarantees — point this "
            "to an S3 location with Object Lock enabled"
        )

    if not config.logging.object_lock_enabled:
        issues.append(
            "logging.object_lock_enabled is false; without S3 Object Lock "
            "(compliance mode), an attacker with bucket-write privileges can "
            "delete or overwrite audit records and defeat §164.312(b)"
        )

    if config.logging.encryption != "kms-cmk":
        issues.append(
            f"logging.encryption is '{config.logging.encryption}'; audit logs "
            "should be encrypted with a customer-managed KMS key so that "
            "key-usage events are themselves auditable via CloudTrail"
        )

    passed = not issues

    evidence = (
        f"logging.audit_log_path     = {audit_path}\n"
        f"logging.object_lock_enabled = {config.logging.object_lock_enabled}\n"
        f"logging.encryption          = {config.logging.encryption}"
    )

    if passed:
        summary = (
            "Audit log is stored in S3 with Object Lock enabled and encrypted "
            "with a customer-managed KMS key. Posture is consistent with "
            "HIPAA §164.312(b) audit controls and §164.312(c)(1) integrity "
            "requirements."
        )
        remediation = (
            "No action required. Confirm a documented retention period is "
            "configured on the bucket (recommended minimum 6 years for HIPAA)."
        )
        severity = Severity.INFO
    else:
        summary = (
            f"Audit log integrity controls are insufficient ({len(issues)} "
            "issue(s) found). Tampering with the audit trail would be "
            "difficult to detect under the current configuration."
        )
        remediation = (
            "1. Create a dedicated S3 bucket with Object Lock enabled in "
            "Compliance mode and a default retention of 6 years.\n"
            "2. Configure SSE-KMS using a customer-managed key on the bucket.\n"
            "3. Update logging.audit_log_path to the s3:// URI, set "
            "object_lock_enabled = true, and encryption = kms-cmk.\n"
            "4. Re-run this check; attach the passing report to your annual "
            "HIPAA Security Rule audit-controls review."
        )
        severity = Severity.CRITICAL

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        rmf_function=RmfFunction.MEASURE,
        rmf_subcategory="MEASURE 2.8",
        severity=severity,
        passed=passed,
        summary=summary,
        evidence=evidence,
        remediation=remediation,
        framework_refs=dict(FRAMEWORK_REFS),
    )

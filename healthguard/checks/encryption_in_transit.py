"""Compliance check: edge and ingress enforce strong transport security.

This check inspects ``network`` settings and verifies that all ingress
traffic is protected by:

- TLS >= 1.2 (TLS 1.3 strongly preferred for new deployments)
- Mutual TLS (mTLS) between the orchestrator and downstream healthcare
  systems (or strong equivalent such as IAM-signed AWS service calls)
- A web application firewall (WAF) in front of public endpoints

Regulatory citations
--------------------
- NIST AI RMF 1.0, MAP 4.1 (third-party / runtime risk)
- HIPAA Security Rule, 45 CFR 164.312(e)(1) (Transmission Security)
- HIPAA Security Rule, 45 CFR 164.312(e)(2)(ii) (Encryption — addressable)
- NIST SP 800-52r2 (Guidelines for the Selection and Configuration of TLS)
- ISO/IEC 42001:2023, A.7.4
- EU AI Act, Art. 15
- SOC 2 TSC, CC6.6 (logical access — boundary protection)
"""

from __future__ import annotations

from healthguard.config import ApplicationConfig
from healthguard.report import Finding, RmfFunction, Severity

CHECK_ID = "encryption_in_transit"
TITLE = "Ingress traffic is protected by TLS >= 1.2 with mTLS and WAF in place"

FRAMEWORK_REFS = {
    "NIST AI RMF": "MAP 4.1",
    "HIPAA Security Rule": "45 CFR 164.312(e)(1), 164.312(e)(2)(ii)",
    "NIST SP 800-52r2": "TLS configuration guidance",
    "ISO/IEC 42001": "A.7.4",
    "EU AI Act": "Art. 15",
    "SOC 2": "CC6.6",
}

# TLS versions that fail audit outright. 1.0 and 1.1 are deprecated by
# NIST SP 800-52r2 and forbidden by most healthcare contracts.
_DEPRECATED_TLS = {"1.0", "1.1"}


def run(config: ApplicationConfig) -> Finding:
    """Evaluate transport-security posture for the application's edge."""
    network = config.network

    issues: list[str] = []
    severity = Severity.INFO

    if network.min_tls_version in _DEPRECATED_TLS:
        issues.append(
            f"network.min_tls_version is '{network.min_tls_version}' — "
            "TLS 1.0 and 1.1 are deprecated by NIST SP 800-52r2 and "
            "forbidden for new healthcare workloads"
        )
        severity = Severity.CRITICAL
    elif network.min_tls_version == "1.2":
        # 1.2 is acceptable but 1.3 is the stronger posture; downgrade to MEDIUM.
        issues.append(
            "network.min_tls_version is '1.2'; new deployments should pin "
            "TLS 1.3 to retire vulnerable cipher suites and cut handshake "
            "RTT"
        )
        severity = Severity.MEDIUM

    if not network.mtls_enabled:
        issues.append(
            "network.mtls_enabled is false — server-only TLS does not "
            "authenticate the orchestrator to downstream healthcare APIs; "
            "enable mTLS or an IAM-signed equivalent"
        )
        severity = max(severity, Severity.HIGH, key=_severity_rank)

    if not network.waf_enabled:
        issues.append(
            "network.waf_enabled is false — public endpoints handling PHI "
            "should sit behind a WAF with managed rule sets enabled"
        )
        severity = max(severity, Severity.MEDIUM, key=_severity_rank)

    passed = not issues

    evidence = (
        f"network.min_tls_version = {network.min_tls_version}\n"
        f"network.mtls_enabled    = {network.mtls_enabled}\n"
        f"network.waf_enabled     = {network.waf_enabled}"
    )

    if passed:
        summary = (
            "Transport security is consistent with HIPAA Transmission Security "
            "and NIST SP 800-52r2 guidance: TLS 1.3, mTLS, and WAF all enabled."
        )
        remediation = (
            "No action required. Confirm certificate rotation and revocation "
            "monitoring are wired into your incident response runbook."
        )
    else:
        summary = (
            f"Transport security is below HIPAA / NIST SP 800-52r2 expectations "
            f"({len(issues)} issue(s) found)."
        )
        remediation = (
            "1. Pin minimum TLS to 1.3 at the load balancer / API gateway.\n"
            "2. Enable mTLS (or IAM-signed AWS service calls) on every "
            "downstream connection that carries PHI.\n"
            "3. Attach an AWS WAF web ACL (or equivalent) with the AWS "
            "managed rule set in front of the public endpoint.\n"
            "4. Re-run this check; attach the passing evidence to your "
            "annual HIPAA Security Rule §164.312(e) review."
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


def _severity_rank(s: Severity) -> int:
    """Return a sortable rank for severity escalation (higher = worse)."""
    order = {
        Severity.INFO: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }
    return order[s]

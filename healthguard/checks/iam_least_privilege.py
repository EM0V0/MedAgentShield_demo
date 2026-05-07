"""Compliance check: IAM roles follow the principle of least privilege.

This check inspects every role declared under ``iam_roles`` and flags
patterns that violate least privilege:

- Action-level wildcards: ``"*"`` (full admin) or service-wide
  wildcards like ``"s3:*"``, ``"iam:*"``, ``"kms:*"``, etc.
- Resource-level wildcards: ``"*"`` as the entire resource string.

Resource ARNs that contain trailing wildcards (e.g.,
``arn:aws:s3:::bucket-name/*``) are accepted, because object-level
wildcards within a single bucket are a routine and defensible pattern.

Regulatory citations
--------------------
- NIST AI RMF 1.0, GOVERN 2.1 (roles and responsibilities documented)
- HIPAA Security Rule, 45 CFR 164.312(a)(1) (Access Control)
- HIPAA Security Rule, 45 CFR 164.308(a)(4) (Information Access Management)
- ISO/IEC 42001:2023, A.6.2.4 (AI system access control)
- EU AI Act, Art. 15 (cybersecurity)
- SOC 2 TSC, CC6.3 (logical access — least privilege)
"""

from __future__ import annotations

from healthguard.config import ApplicationConfig, IamRole
from healthguard.report import Finding, RmfFunction, Severity

CHECK_ID = "iam_least_privilege"
TITLE = "IAM roles do not contain action or resource wildcards"

FRAMEWORK_REFS = {
    "NIST AI RMF": "GOVERN 2.1",
    "HIPAA Security Rule": "45 CFR 164.312(a)(1), 164.308(a)(4)",
    "ISO/IEC 42001": "A.6.2.4",
    "EU AI Act": "Art. 15",
    "SOC 2": "CC6.3",
}

# Bare wildcard or service-wide wildcards (e.g., "s3:*").
def _is_overbroad_action(action: str) -> bool:
    """Return True if the action grants more privilege than necessary."""
    stripped = action.strip()
    if stripped == "*":
        return True
    # Service-wide wildcards (e.g., "s3:*", "iam:*"). Trailing-only.
    if stripped.endswith(":*") and not stripped.endswith(":Get*") and not stripped.endswith(":List*"):
        return True
    return False


def _is_overbroad_resource(resource: str) -> bool:
    """Return True if the resource grants more breadth than necessary."""
    stripped = resource.strip()
    # The single most dangerous case: resource = "*" (any resource in any account).
    return stripped == "*"


def _audit_role(role: IamRole) -> list[str]:
    """Return a list of human-readable issues found in this role."""
    issues: list[str] = []
    for action in role.actions:
        if _is_overbroad_action(action):
            issues.append(f"role '{role.name}' grants over-broad action '{action}'")
    for resource in role.resources:
        if _is_overbroad_resource(resource):
            issues.append(f"role '{role.name}' grants over-broad resource '{resource}'")
    return issues


def run(config: ApplicationConfig) -> Finding:
    """Evaluate IAM-role least-privilege posture."""
    if not config.iam_roles:
        # Treat absence of IAM declarations as a Medium finding rather than a
        # pass — auditors expect to see roles documented even if AWS Access
        # Analyzer is the runtime authority on actual permissions.
        return Finding(
            check_id=CHECK_ID,
            title=TITLE,
            rmf_function=RmfFunction.GOVERN,
            rmf_subcategory="GOVERN 2.1",
            severity=Severity.MEDIUM,
            passed=False,
            summary=(
                "No IAM roles are declared in the application config. The check "
                "cannot evaluate least privilege against an empty set."
            ),
            evidence="iam_roles = []",
            remediation=(
                "Declare each Lambda execution role (and any other runtime "
                "principal) under iam_roles, listing its actions and resources. "
                "Re-run this check once roles are populated."
            ),
            framework_refs=dict(FRAMEWORK_REFS),
        )

    all_issues: list[str] = []
    for role in config.iam_roles:
        all_issues.extend(_audit_role(role))

    passed = not all_issues
    role_count = len(config.iam_roles)

    if passed:
        summary = (
            f"All {role_count} declared IAM role(s) avoid action and resource "
            "wildcards. Posture is consistent with least-privilege guidance."
        )
        evidence_lines = [
            f"{role.name}: {len(role.actions)} action(s), {len(role.resources)} resource(s)"
            for role in config.iam_roles
        ]
        evidence = "\n".join(evidence_lines)
        remediation = (
            "No action required. Continue using AWS IAM Access Analyzer to "
            "verify these declarations match runtime grants."
        )
        severity = Severity.INFO
    else:
        summary = (
            f"Detected {len(all_issues)} least-privilege violation(s) across "
            f"{role_count} declared IAM role(s)."
        )
        evidence = "\n".join(f"- {issue}" for issue in all_issues)
        remediation = (
            "1. Replace wildcard actions with the narrowest set of actions "
            "the workload genuinely requires (e.g., 's3:PutObject' instead of 's3:*').\n"
            "2. Replace bare '*' resources with specific ARNs.\n"
            "3. Validate the new policies with AWS IAM Access Analyzer.\n"
            "4. Re-run this check; attach the passing report to your next "
            "quarterly access review."
        )
        severity = Severity.HIGH

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        rmf_function=RmfFunction.GOVERN,
        rmf_subcategory="GOVERN 2.1",
        severity=severity,
        passed=passed,
        summary=summary,
        evidence=evidence,
        remediation=remediation,
        framework_refs=dict(FRAMEWORK_REFS),
    )

"""Compliance check: prompt templates governed under immutable revision IDs.

Translates MANAGE 1.2 configuration-management expectations into affirmative
presence of semver / git-hash references for clinician-facing prompts.

What this check verifies
------------------------
- ``org_compliance_attestations.prompt_template_git_ref_or_semver`` conforms to SCM
  heuristics enforced by ``common.is_prompt_template_ref``.

Regulatory citations
--------------------
- NIST AI RMF 1.0, MANAGE 1.2 (AI configuration management maturity)
"""

from __future__ import annotations

from healthguard.checks.common import is_prompt_template_ref
from healthguard.config import ApplicationConfig
from healthguard.report import Finding, RmfFunction, Severity

CHECK_ID = "prompt_template_versioning"
TITLE = "Production prompt artefacts are anchored to SCM tags/commits"
FRAMEWORK_REFS = {
    "NIST AI RMF": "MANAGE 1.2",
    # README checklist HIPAA column is intentionally blank for row 17.
    "HIPAA": "n/a",
}


def run(config: ApplicationConfig) -> Finding:
    """Evaluate prompt-template versioning string."""
    org = config.org_compliance_attestations
    ref = org.prompt_template_git_ref_or_semver
    model_path = config.model.system_prompt_path
    issues: list[str] = []

    if not is_prompt_template_ref(ref):
        issues.append(
            "prompt_template_git_ref_or_semver missing or insecure (e.g. 'latest'); "
            "anchor to semver/tag/commit digest"
        )

    evidence_lines = [
        f"prompt_template_git_ref_or_semver = {ref or '(empty)'}",
        f"model.system_prompt_path           = {model_path or '(unset)'}",
    ]

    supplemental = ""
    if ref and model_path:
        supplemental = (
            "Tip: annotate Git tag in pipeline job that uploads prompt bundle to artefact repo.\n"
        )

    evidence = supplemental + "\n".join(evidence_lines)

    passed = not issues

    if passed:
        summary = (
            "Prompt templates reference immutable identifiers enabling rollback & audit reproducibility."
        )
        remediation = "Mirror commit metadata into CMDB nightly."
        severity = Severity.INFO
    else:
        summary = "Prompt templates lack MANAGE-grade revision anchoring."
        remediation = (
            "Tag prompts in GitOps (e.g. v2025.10.03 or abc1234), embed ref in Helm values, "
            "populate YAML field accordingly."
        )
        severity = Severity.MEDIUM

    return Finding(
        check_id=CHECK_ID,
        title=TITLE,
        rmf_function=RmfFunction.MANAGE,
        rmf_subcategory="MANAGE 1.2",
        severity=severity,
        passed=passed,
        summary=summary,
        evidence=evidence,
        remediation=remediation,
        framework_refs=dict(FRAMEWORK_REFS),
    )

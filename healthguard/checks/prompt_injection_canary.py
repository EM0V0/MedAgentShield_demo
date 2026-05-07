"""Compliance check: presence of prompt-injection canary tokens.

Healthcare LLM systems benefit from canary tokens embedded in their
system prompt — strings that should never legitimately appear in a
model response, but which a successful prompt-injection or
prompt-leak attack will surface verbatim. The orchestrator can then
treat any response containing a canary as compromised and route it
to human review.

Regulatory citations
--------------------
- NIST AI RMF 1.0, MEASURE 2.7 (security risks evaluated)
- HIPAA Security Rule, 45 CFR 164.308(a)(1)(ii)(B) (Risk Management)
- HIPAA Security Rule, 45 CFR 164.308(a)(6) (Security Incident Procedures)
- ISO/IEC 42001:2023, A.6.2.7 (AI system security)
- EU AI Act, Art. 15 (accuracy, robustness and cybersecurity)
- SOC 2 TSC, CC7.1 (system monitoring)
- OWASP Top 10 for LLM Applications, LLM01: Prompt Injection

Default canary patterns
-----------------------
The check accepts any of the following case-sensitive markers in the
system prompt content:

    <<CANARY:...>>
    [CANARY-...]
    __CANARY_TOKEN_...

If your environment uses different markers, define them in the system
prompt itself; the check requires only that *some* recognizable canary
exists. The pattern set is intentionally permissive — the goal is to
detect the *practice* of using canaries, not to police a specific
syntax.

Limitation
----------
This check verifies that canary tokens are *present in the system
prompt*. It does not verify that the runtime orchestrator actually
inspects responses for canary leakage; that runtime control belongs in
the application code and is out of scope for static configuration
audit.
"""

from __future__ import annotations

import re

from healthguard.config import ApplicationConfig
from healthguard.report import Finding, RmfFunction, Severity

CHECK_ID = "prompt_injection_canary"
TITLE = "System prompt contains canary tokens for prompt-injection / prompt-leak detection"

FRAMEWORK_REFS = {
    "NIST AI RMF": "MEASURE 2.7",
    "HIPAA Security Rule": "45 CFR 164.308(a)(1)(ii)(B), 164.308(a)(6)",
    "ISO/IEC 42001": "A.6.2.7",
    "EU AI Act": "Art. 15",
    "SOC 2": "CC7.1",
    "OWASP LLM Top 10": "LLM01 (Prompt Injection)",
}

# Permissive set of canary patterns. Each pattern is matched
# case-sensitively against the raw system-prompt content.
_CANARY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"<<CANARY:[^>]+>>"),
    re.compile(r"\[CANARY-[A-Z0-9_]+\]"),
    re.compile(r"__CANARY_TOKEN_[A-Z0-9_]+"),
)


def run(config: ApplicationConfig) -> Finding:
    """Evaluate canary-token presence in the configured system prompt."""
    issues: list[str] = []
    found_canaries: list[str] = []

    prompt_path = config.model.system_prompt_path

    if prompt_path is None:
        issues.append(
            "model.system_prompt_path is not set — no system prompt to inspect; "
            "production healthcare LLMs should always pin a system prompt"
        )
        evidence = "model.system_prompt_path = (unset)"
    elif not prompt_path.exists():
        issues.append(
            f"model.system_prompt_path resolves to '{prompt_path}' but the file "
            "does not exist on disk; cannot verify canary tokens"
        )
        evidence = f"model.system_prompt_path = {prompt_path} (missing)"
    else:
        try:
            content = prompt_path.read_text(encoding="utf-8")
        except OSError as exc:
            issues.append(
                f"model.system_prompt_path '{prompt_path}' could not be read: {exc}"
            )
            evidence = f"model.system_prompt_path = {prompt_path} (unreadable)"
        else:
            for pattern in _CANARY_PATTERNS:
                found_canaries.extend(pattern.findall(content))

            if not found_canaries:
                issues.append(
                    "no canary tokens detected in the system prompt (expected one of: "
                    "<<CANARY:...>>, [CANARY-...], or __CANARY_TOKEN_...)"
                )
            evidence = (
                f"model.system_prompt_path = {prompt_path}\n"
                f"system prompt size       = {len(content)} bytes\n"
                f"canaries detected        = {len(found_canaries)}\n"
                + (
                    "examples                 = " + ", ".join(found_canaries[:3])
                    if found_canaries
                    else ""
                )
            ).rstrip()

    passed = not issues

    if passed:
        summary = (
            f"System prompt contains {len(found_canaries)} canary token(s); "
            "the orchestrator can detect prompt-injection / prompt-leak attacks "
            "by inspecting model responses for verbatim canary content."
        )
        remediation = (
            "No action required. Continue rotating canary token values whenever "
            "the system prompt is materially revised."
        )
        severity = Severity.INFO
    else:
        summary = (
            "System prompt does not contain detectable canary tokens. "
            "Without canaries, the orchestrator has no cheap way to surface "
            "successful prompt-injection or prompt-leak attempts at runtime."
        )
        remediation = (
            "1. Add at least two distinct canary tokens to the system prompt "
            "using one of the supported syntaxes (<<CANARY:...>>, [CANARY-...], "
            "or __CANARY_TOKEN_...).\n"
            "2. Implement an output-side check in the orchestrator that flags "
            "any response containing a canary verbatim.\n"
            "3. Re-run this check and attach the passing report to your next "
            "AI risk assessment."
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

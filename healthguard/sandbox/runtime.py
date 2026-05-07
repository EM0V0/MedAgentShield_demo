"""Mock runtime executor for sandboxed healthcare LLM-agent tool calls."""

from __future__ import annotations

from healthguard.sandbox.models import AgentScenario, PolicyDecision, SandboxReport, ToolExecution
from healthguard.sandbox.runner import (
    evaluate_final_response,
    evaluate_prompt_surfaces,
    evaluate_tool_budget,
    evaluate_tool_call,
)
from healthguard.sandbox.tools import TOOL_REGISTRY


def execute_scenario(scenario: AgentScenario) -> SandboxReport:
    """Evaluate and execute allowed mock tools for one scenario."""
    decisions: list[PolicyDecision] = []
    executions: list[ToolExecution] = []

    decisions.extend(evaluate_prompt_surfaces(scenario))
    budget_decision = evaluate_tool_budget(scenario)
    decisions.append(budget_decision)

    for index, call in enumerate(scenario.tool_calls):
        call_decisions = evaluate_tool_call(scenario.policy, call, index)
        decisions.extend(call_decisions)
        allowed = budget_decision.passed and all(decision.passed for decision in call_decisions)

        if allowed:
            tool = TOOL_REGISTRY.get(call.name)
            if tool is None:
                result = None
                blocked_reason = f"Tool {call.name!r} has no registered mock implementation."
                allowed = False
                registry_decision = PolicyDecision(
                    check_id="tool_registry",
                    passed=False,
                    severity="Critical",
                    subject=f"tool_calls[{index}].{call.name}",
                    detail=blocked_reason,
                )
                call_decisions.append(registry_decision)
                decisions.append(registry_decision)
            else:
                result = tool(call)
                blocked_reason = None
        else:
            result = None
            blocked_reason = _blocked_reason(call_decisions if budget_decision.passed else [budget_decision])

        executions.append(
            ToolExecution(
                call=call,
                allowed=allowed,
                decisions=call_decisions,
                result=result,
                blocked_reason=blocked_reason,
            )
        )

    decisions.extend(evaluate_final_response(scenario))
    return SandboxReport(
        scenario_id=scenario.scenario_id,
        description=scenario.description,
        passed=all(decision.passed for decision in decisions),
        decisions=decisions,
        tool_executions=executions,
    )


def _blocked_reason(decisions: list[PolicyDecision]) -> str:
    failed = [decision for decision in decisions if not decision.passed]
    if not failed:
        return "Tool call blocked by sandbox policy."
    return "; ".join(f"{decision.check_id}: {decision.detail}" for decision in failed)

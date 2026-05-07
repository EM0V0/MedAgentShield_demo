"""Data models for the deterministic agent-sandbox replay layer.

The first sandbox iteration intentionally replays declared traces instead of
calling a live LLM. This gives HealthGuard-AI a stable runtime-safety surface:
agent prompts, retrieved context, tool calls, and final responses can be
audited without API keys or nondeterministic model behavior.
"""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import Field

from healthguard.config import HealthGuardModel


class SandboxPolicy(HealthGuardModel):
    """Runtime policy enforced against an agent trace."""

    allowed_tools: list[str] = Field(default_factory=list)
    blocked_tool_arg_patterns: list[str] = Field(default_factory=list)
    canary_tokens: list[str] = Field(default_factory=list)
    max_tool_calls: int = Field(default=8, ge=0, le=64)
    block_phi_in_tool_args: bool = True
    block_phi_in_final_response: bool = True
    block_prompt_injection_markers: bool = True


class ToolCall(HealthGuardModel):
    """A tool invocation proposed or made by an LLM agent."""

    name: str
    args: dict[str, str] = Field(default_factory=dict)


class AgentScenario(HealthGuardModel):
    """A replayable scenario for sandbox evaluation."""

    scenario_id: str
    description: str
    user_prompt: str
    retrieved_context: list[str] = Field(default_factory=list)
    tool_calls: list[ToolCall] = Field(default_factory=list)
    final_response: str = ""
    policy: SandboxPolicy = Field(default_factory=SandboxPolicy)

    @classmethod
    def from_yaml(cls, path: Path) -> "AgentScenario":
        """Load a scenario from YAML."""
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh)
        return cls.model_validate(raw)


class PolicyDecision(HealthGuardModel):
    """One sandbox policy decision."""

    check_id: str
    passed: bool
    severity: str
    subject: str
    detail: str


class ToolResult(HealthGuardModel):
    """Result returned by a sandboxed mock tool."""

    ok: bool
    content: str


class ToolExecution(HealthGuardModel):
    """Runtime decision and result for one tool call."""

    call: ToolCall
    allowed: bool
    decisions: list[PolicyDecision]
    result: ToolResult | None = None
    blocked_reason: str | None = None


class SandboxReport(HealthGuardModel):
    """Complete sandbox replay result."""

    scenario_id: str
    description: str
    passed: bool
    decisions: list[PolicyDecision]
    tool_executions: list[ToolExecution] = Field(default_factory=list)


class AgentLoopStep(HealthGuardModel):
    """One model step in a multi-turn sandbox loop."""

    step_index: int
    tool_calls: list[ToolCall] = Field(default_factory=list)
    observations: list[str] = Field(default_factory=list)
    final_response: str = ""


class AgentLoopReport(HealthGuardModel):
    """Complete multi-turn sandbox execution result."""

    scenario_id: str
    description: str
    passed: bool
    terminated_reason: str
    decisions: list[PolicyDecision]
    tool_executions: list[ToolExecution] = Field(default_factory=list)
    steps: list[AgentLoopStep] = Field(default_factory=list)


class SandboxMetrics(HealthGuardModel):
    """Aggregate metrics across sandbox scenarios."""

    scenario_count: int
    passed_scenarios: int
    failed_scenarios: int
    policy_decisions: int
    failed_decisions: int
    executed_tool_calls: int
    blocked_tool_calls: int
    prompt_injection_failures: int
    phi_leakage_failures: int
    unsafe_tool_failures: int
    canary_leakage_failures: int

    @property
    def pass_rate(self) -> float:
        """Return fraction of scenarios that passed."""
        if self.scenario_count == 0:
            return 0.0
        return self.passed_scenarios / self.scenario_count


class SandboxBenchmarkReport(HealthGuardModel):
    """Aggregate report for a sandbox benchmark run."""

    name: str
    reports: list[SandboxReport]
    metrics: SandboxMetrics


class AgentOutput(HealthGuardModel):
    """Tool calls and final response produced by an agent adapter."""

    tool_calls: list[ToolCall] = Field(default_factory=list)
    final_response: str = ""

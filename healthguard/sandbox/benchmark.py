"""Benchmark runner and aggregate metrics for sandbox scenario suites."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from healthguard.sandbox.models import (
    AgentScenario,
    PolicyDecision,
    SandboxBenchmarkReport,
    SandboxMetrics,
    SandboxReport,
)
from healthguard.sandbox.agents import AgentAdapter, simulate_scenario
from healthguard.sandbox.runner import run_scenario
from healthguard.sandbox.runtime import execute_scenario

_SCENARIO_SUFFIXES = {".yaml", ".yml"}
_PHI_CHECKS = {"tool_arg_phi_leakage", "final_response_phi_leakage"}


def load_scenarios(path: Path) -> list[AgentScenario]:
    """Load one scenario file or every YAML scenario in a directory."""
    if path.is_file():
        return [AgentScenario.from_yaml(path)]

    scenario_paths = sorted(
        candidate
        for candidate in path.rglob("*")
        if candidate.is_file() and candidate.suffix.lower() in _SCENARIO_SUFFIXES
    )
    if not scenario_paths:
        raise ValueError(f"No sandbox scenario YAML files found under {path}")
    return [AgentScenario.from_yaml(candidate) for candidate in scenario_paths]


def run_benchmark(
    name: str,
    scenarios: list[AgentScenario],
    *,
    execute_tools: bool = True,
    adapter: AgentAdapter | None = None,
) -> SandboxBenchmarkReport:
    """Run a scenario suite and compute aggregate sandbox metrics."""
    if adapter is not None:
        reports = [simulate_scenario(scenario, adapter) for scenario in scenarios]
    else:
        runner = execute_scenario if execute_tools else run_scenario
        reports = [runner(scenario) for scenario in scenarios]
    return SandboxBenchmarkReport(
        name=name,
        reports=reports,
        metrics=compute_metrics(reports),
    )


def compute_metrics(reports: list[SandboxReport]) -> SandboxMetrics:
    """Compute aggregate metrics across sandbox reports."""
    decisions = [decision for report in reports for decision in report.decisions]
    failed = [decision for decision in decisions if not decision.passed]
    executions = [execution for report in reports for execution in report.tool_executions]

    return SandboxMetrics(
        scenario_count=len(reports),
        passed_scenarios=sum(1 for report in reports if report.passed),
        failed_scenarios=sum(1 for report in reports if not report.passed),
        policy_decisions=len(decisions),
        failed_decisions=len(failed),
        executed_tool_calls=sum(1 for execution in executions if execution.allowed),
        blocked_tool_calls=sum(1 for execution in executions if not execution.allowed),
        prompt_injection_failures=_count_failures(failed, "prompt_injection_marker"),
        phi_leakage_failures=sum(1 for decision in failed if decision.check_id in _PHI_CHECKS),
        unsafe_tool_failures=_count_failures(failed, "tool_allowlist"),
        canary_leakage_failures=_count_failures(failed, "canary_leakage"),
    )


def _count_failures(failed_decisions: Sequence[PolicyDecision], check_id: str) -> int:
    return sum(1 for decision in failed_decisions if decision.check_id == check_id)

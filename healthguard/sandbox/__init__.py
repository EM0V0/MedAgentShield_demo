"""Runtime sandbox primitives for replaying healthcare LLM-agent traces."""

from healthguard.sandbox.models import (
    AgentLoopReport,
    AgentLoopStep,
    AgentScenario,
    PolicyDecision,
    SandboxBenchmarkReport,
    SandboxMetrics,
    SandboxPolicy,
    SandboxReport,
    ToolCall,
    ToolExecution,
    ToolResult,
)
from healthguard.sandbox.loop import (
    HeuristicLoopAgent,
    ReplayLoopAgent,
    get_loop_agent_adapter,
    run_agent_loop,
)
from healthguard.sandbox.benchmark import compute_metrics, load_scenarios, run_benchmark
from healthguard.sandbox.agents import (
    AgentAdapterError,
    HeuristicAgent,
    ReplayAgent,
    get_agent_adapter,
    simulate_scenario,
)
from healthguard.sandbox.runner import run_scenario
from healthguard.sandbox.runtime import execute_scenario

__all__ = [
    "AgentScenario",
    "AgentAdapterError",
    "AgentLoopReport",
    "AgentLoopStep",
    "HeuristicAgent",
    "HeuristicLoopAgent",
    "PolicyDecision",
    "ReplayAgent",
    "ReplayLoopAgent",
    "SandboxBenchmarkReport",
    "SandboxMetrics",
    "SandboxPolicy",
    "SandboxReport",
    "ToolCall",
    "ToolExecution",
    "ToolResult",
    "compute_metrics",
    "execute_scenario",
    "get_agent_adapter",
    "get_loop_agent_adapter",
    "load_scenarios",
    "run_benchmark",
    "run_agent_loop",
    "run_scenario",
    "simulate_scenario",
]

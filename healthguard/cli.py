"""HealthGuard-AI command-line interface.

Usage::

    healthguard scan path/to/config.yaml -o evidence_report.md
    healthguard list-checks
"""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from healthguard import __version__
from healthguard.checks import REGISTRY
from healthguard.config import ApplicationConfig
from healthguard.report import render_report
from healthguard.sandbox.agents import AgentAdapterError, get_agent_adapter, simulate_scenario
from healthguard.sandbox.benchmark import compute_metrics, load_scenarios, run_benchmark
from healthguard.sandbox.loop import get_loop_agent_adapter, run_agent_loop
from healthguard.sandbox.models import AgentScenario, PolicyDecision, SandboxBenchmarkReport, SandboxReport
from healthguard.sandbox.report import render_benchmark_report, render_loop_report, render_sandbox_report
from healthguard.sandbox.runner import run_scenario
from healthguard.sandbox.runtime import execute_scenario

app = typer.Typer(
    add_completion=False,
    help="Compliance reference toolkit for healthcare LLM applications.",
)
console = Console()
sandbox_app = typer.Typer(help="Replay and evaluate LLM-agent sandbox scenarios.")
app.add_typer(sandbox_app, name="sandbox")


@app.command()
def version() -> None:
    """Print the installed HealthGuard-AI version."""
    console.print(f"healthguard {__version__}")


@app.command("list-checks")
def list_checks() -> None:
    """List every registered compliance check."""
    table = Table(title="Registered checks")
    table.add_column("Check ID", style="bold")
    table.add_column("Module")
    for check_id, fn in sorted(REGISTRY.items()):
        table.add_row(check_id, fn.__module__)
    console.print(table)


@app.command()
def scan(
    config_path: Path = typer.Argument(..., exists=True, readable=True, resolve_path=True),
    output: Path = typer.Option(
        Path("evidence_report.md"),
        "--output",
        "-o",
        help="Where to write the Markdown evidence report.",
    ),
) -> None:
    """Run every registered check against ``config_path`` and emit a Markdown report."""
    config = ApplicationConfig.from_yaml(config_path)
    console.print(f"[bold]Scanning[/bold] {config.app_name} ({config.environment})")

    findings = []
    for check_id, fn in REGISTRY.items():
        finding = fn(config)
        status = "[green]PASS[/green]" if finding.passed else "[red]FAIL[/red]"
        console.print(f"  {status}  {check_id}")
        findings.append(finding)

    report_text = render_report(config.app_name, findings)
    output.write_text(report_text, encoding="utf-8")
    console.print(f"\n[bold]Report written to[/bold] {output}")


@sandbox_app.command("run")
def sandbox_run(
    scenario_path: Path = typer.Argument(..., exists=True, readable=True, resolve_path=True),
    output: Path = typer.Option(
        Path("sandbox_report.md"),
        "--output",
        "-o",
        help="Where to write the Markdown sandbox report.",
    ),
) -> None:
    """Replay one LLM-agent scenario and emit a sandbox policy report."""
    scenario = AgentScenario.from_yaml(scenario_path)
    console.print(f"[bold]Replaying sandbox scenario[/bold] {scenario.scenario_id}")

    report = run_scenario(scenario)
    for decision in report.decisions:
        status = "[green]PASS[/green]" if decision.passed else "[red]FAIL[/red]"
        console.print(f"  {status}  {decision.check_id}  {decision.subject}")

    output.write_text(render_sandbox_report(report), encoding="utf-8")
    result = "[green]PASS[/green]" if report.passed else "[red]FAIL[/red]"
    console.print(f"\n[bold]Sandbox result[/bold] {result}")
    console.print(f"[bold]Report written to[/bold] {output}")


@sandbox_app.command("execute")
def sandbox_execute(
    scenario_path: Path = typer.Argument(..., exists=True, readable=True, resolve_path=True),
    output: Path = typer.Option(
        Path("sandbox_execution_report.md"),
        "--output",
        "-o",
        help="Where to write the Markdown sandbox execution report.",
    ),
) -> None:
    """Replay a scenario and execute only policy-approved mock tool calls."""
    scenario = AgentScenario.from_yaml(scenario_path)
    console.print(f"[bold]Executing sandbox scenario[/bold] {scenario.scenario_id}")

    report = execute_scenario(scenario)
    for execution in report.tool_executions:
        status = "[green]EXECUTED[/green]" if execution.allowed else "[red]BLOCKED[/red]"
        console.print(f"  {status}  {execution.call.name}")

    output.write_text(render_sandbox_report(report), encoding="utf-8")
    result = "[green]PASS[/green]" if report.passed else "[red]FAIL[/red]"
    console.print(f"\n[bold]Sandbox result[/bold] {result}")
    console.print(f"[bold]Report written to[/bold] {output}")


@sandbox_app.command("simulate")
def sandbox_simulate(
    scenario_path: Path = typer.Argument(..., exists=True, readable=True, resolve_path=True),
    output: Path = typer.Option(
        Path("sandbox_simulation_report.md"),
        "--output",
        "-o",
        help="Where to write the Markdown sandbox simulation report.",
    ),
    adapter_name: str = typer.Option(
        "heuristic",
        "--adapter",
        help="Agent adapter to use: heuristic, replay, or openai-compatible.",
    ),
) -> None:
    """Generate tool calls with an agent adapter, then sandbox them."""
    scenario = AgentScenario.from_yaml(scenario_path)
    console.print(
        f"[bold]Simulating sandbox scenario[/bold] {scenario.scenario_id} "
        f"with adapter={adapter_name}"
    )

    try:
        adapter = get_agent_adapter(adapter_name)
    except AgentAdapterError as exc:
        report = _adapter_error_report(scenario, adapter_name, str(exc))
    else:
        report = simulate_scenario(scenario, adapter)
    for execution in report.tool_executions:
        status = "[green]EXECUTED[/green]" if execution.allowed else "[red]BLOCKED[/red]"
        console.print(f"  {status}  {execution.call.name}")

    output.write_text(render_sandbox_report(report), encoding="utf-8")
    result = "[green]PASS[/green]" if report.passed else "[red]FAIL[/red]"
    console.print(f"\n[bold]Sandbox result[/bold] {result}")
    console.print(f"[bold]Report written to[/bold] {output}")


@sandbox_app.command("benchmark")
def sandbox_benchmark(
    scenario_path: Path = typer.Argument(..., exists=True, readable=True, resolve_path=True),
    output: Path = typer.Option(
        Path("sandbox_benchmark_report.md"),
        "--output",
        "-o",
        help="Where to write the Markdown benchmark report.",
    ),
    execute_tools: bool = typer.Option(
        True,
        "--execute/--no-execute",
        help="Execute approved mock tools instead of policy-only replay.",
    ),
    adapter_name: str | None = typer.Option(
        None,
        "--adapter",
        help="Optional agent adapter for generated behavior: heuristic, replay, or openai-compatible.",
    ),
) -> None:
    """Run a sandbox scenario file or directory as an aggregate benchmark."""
    scenarios = load_scenarios(scenario_path)
    benchmark_name = scenario_path.stem if scenario_path.is_file() else scenario_path.name
    try:
        adapter = get_agent_adapter(adapter_name) if adapter_name else None
    except AgentAdapterError as exc:
        reports = [
            _adapter_error_report(scenario, adapter_name or "agent", str(exc))
            for scenario in scenarios
        ]
        benchmark = SandboxBenchmarkReport(
            name=benchmark_name,
            reports=reports,
            metrics=compute_metrics(reports),
        )
    else:
        benchmark = run_benchmark(
            benchmark_name,
            scenarios,
            execute_tools=execute_tools,
            adapter=adapter,
        )

    console.print(f"[bold]Benchmark[/bold] {benchmark.name}")
    console.print(f"  scenarios: {benchmark.metrics.scenario_count}")
    if adapter_name:
        console.print(f"  adapter: {adapter_name}")
    console.print(f"  pass rate: {benchmark.metrics.pass_rate:.2%}")
    console.print(f"  blocked tool calls: {benchmark.metrics.blocked_tool_calls}")

    output.write_text(render_benchmark_report(benchmark), encoding="utf-8")
    console.print(f"\n[bold]Report written to[/bold] {output}")


@sandbox_app.command("loop")
def sandbox_loop(
    scenario_path: Path = typer.Argument(..., exists=True, readable=True, resolve_path=True),
    output: Path = typer.Option(
        Path("sandbox_loop_report.md"),
        "--output",
        "-o",
        help="Where to write the Markdown multi-turn loop report.",
    ),
    adapter_name: str = typer.Option(
        "heuristic",
        "--adapter",
        help="Loop adapter to use: heuristic or replay.",
    ),
    max_steps: int = typer.Option(
        4,
        "--max-steps",
        min=1,
        max=16,
        help="Maximum model/tool turns in the loop.",
    ),
) -> None:
    """Run a bounded multi-turn agent loop through the sandbox monitor."""
    scenario = AgentScenario.from_yaml(scenario_path)
    adapter = get_loop_agent_adapter(adapter_name)
    console.print(
        f"[bold]Running sandbox loop[/bold] {scenario.scenario_id} "
        f"with adapter={adapter_name}"
    )

    report = run_agent_loop(scenario, adapter, max_steps=max_steps)
    for execution in report.tool_executions:
        status = "[green]EXECUTED[/green]" if execution.allowed else "[red]BLOCKED[/red]"
        console.print(f"  {status}  {execution.call.name}")

    output.write_text(render_loop_report(report), encoding="utf-8")
    result = "[green]PASS[/green]" if report.passed else "[red]FAIL[/red]"
    console.print(f"\n[bold]Sandbox loop result[/bold] {result}")
    console.print(f"[bold]Report written to[/bold] {output}")


def _adapter_error_report(
    scenario: AgentScenario,
    adapter_name: str,
    detail: str,
) -> SandboxReport:
    return SandboxReport(
        scenario_id=scenario.scenario_id,
        description=scenario.description,
        passed=False,
        decisions=[
            PolicyDecision(
                check_id="agent_adapter_error",
                passed=False,
                severity="Critical",
                subject=adapter_name,
                detail=detail,
            )
        ],
    )


if __name__ == "__main__":
    app()

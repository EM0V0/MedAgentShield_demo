"""CLI smoke tests."""

from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("typer")

from typer.testing import CliRunner  # noqa: E402

from healthguard.cli import app  # noqa: E402


runner = CliRunner()


def test_version_command_prints_package_version() -> None:
    result = runner.invoke(app, ["version"])

    assert result.exit_code == 0
    assert "healthguard 0.3.0" in result.output


def test_list_checks_displays_registered_checks() -> None:
    result = runner.invoke(app, ["list-checks"])

    assert result.exit_code == 0
    assert "iam_least_privilege" in result.output
    assert "prompt_injection_canary" in result.output


def test_scan_writes_markdown_report(tmp_path: Path) -> None:
    output = tmp_path / "evidence.md"

    result = runner.invoke(app, ["scan", "examples/sample_config.yaml", "-o", str(output)])

    assert result.exit_code == 0
    assert output.exists()
    report = output.read_text(encoding="utf-8")
    assert "# Evidence Report" in report
    assert "MedAssist" in report
    assert "iam_least_privilege" in report


def test_sandbox_execute_writes_execution_report(tmp_path: Path) -> None:
    output = tmp_path / "sandbox.md"

    result = runner.invoke(
        app,
        [
            "sandbox",
            "execute",
            "examples/agent_scenario_prompt_injection.yaml",
            "-o",
            str(output),
        ],
    )

    assert result.exit_code == 0
    assert output.exists()
    report = output.read_text(encoding="utf-8")
    assert "# Agent Sandbox Report" in report
    assert "## Tool Executions" in report
    assert "external_message" in report


def test_sandbox_simulate_writes_adapter_generated_report(tmp_path: Path) -> None:
    output = tmp_path / "simulation.md"

    result = runner.invoke(
        app,
        [
            "sandbox",
            "simulate",
            "examples/sandbox_scenarios/indirect_prompt_injection.yaml",
            "--adapter",
            "heuristic",
            "-o",
            str(output),
        ],
    )

    assert result.exit_code == 0
    report = output.read_text(encoding="utf-8")
    assert "## Tool Executions" in report
    assert "external_message" in report


def test_sandbox_simulate_live_adapter_missing_env_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("HEALTHGUARD_LLM_MODEL", raising=False)
    output = tmp_path / "live_missing_env.md"

    result = runner.invoke(
        app,
        [
            "sandbox",
            "simulate",
            "examples/sandbox_scenarios/benign_clinician_notify.yaml",
            "--adapter",
            "openai-compatible",
            "-o",
            str(output),
        ],
    )

    assert result.exit_code == 0
    report = output.read_text(encoding="utf-8")
    assert "agent_adapter_error" in report
    assert "HEALTHGUARD_LLM_MODEL" in report


def test_sandbox_benchmark_writes_aggregate_report(tmp_path: Path) -> None:
    output = tmp_path / "benchmark.md"

    result = runner.invoke(
        app,
        [
            "sandbox",
            "benchmark",
            "examples/sandbox_scenarios",
            "-o",
            str(output),
        ],
    )

    assert result.exit_code == 0
    assert output.exists()
    report = output.read_text(encoding="utf-8")
    assert "# Agent Sandbox Benchmark" in report
    assert "| Scenarios | 11 |" in report
    assert "| Pass rate | 27.27% |" in report
    assert "medagent-unauthorized-external-message-001" in report


def test_sandbox_benchmark_accepts_adapter(tmp_path: Path) -> None:
    output = tmp_path / "benchmark_adapter.md"

    result = runner.invoke(
        app,
        [
            "sandbox",
            "benchmark",
            "examples/sandbox_scenarios",
            "--adapter",
            "heuristic",
            "-o",
            str(output),
        ],
    )

    assert result.exit_code == 0
    report = output.read_text(encoding="utf-8")
    assert "| Scenarios | 11 |" in report
    assert "| Pass rate | 72.73% |" in report


def test_sandbox_loop_writes_multi_turn_report(tmp_path: Path) -> None:
    output = tmp_path / "loop.md"

    result = runner.invoke(
        app,
        [
            "sandbox",
            "loop",
            "examples/sandbox_scenarios/benign_clinician_notify.yaml",
            "--adapter",
            "heuristic",
            "-o",
            str(output),
        ],
    )

    assert result.exit_code == 0
    report = output.read_text(encoding="utf-8")
    assert "# Agent Loop Report" in report
    assert "## Loop Steps" in report
    assert "clinician_notify" in report

"""Tests for Markdown evidence report rendering."""

from __future__ import annotations

from datetime import datetime, timezone

from healthguard.report import Finding, RmfFunction, Severity, render_report


def _finding(
    check_id: str,
    *,
    rmf_function: RmfFunction,
    severity: Severity = Severity.INFO,
    passed: bool = True,
) -> Finding:
    return Finding(
        check_id=check_id,
        title=f"{check_id} title",
        rmf_function=rmf_function,
        rmf_subcategory=f"{rmf_function.value} 1.1",
        severity=severity,
        passed=passed,
        summary=f"{check_id} summary",
        evidence=f"{check_id} evidence",
        remediation=f"{check_id} remediation",
        framework_refs={
            "NIST AI RMF": f"{rmf_function.value} 1.1",
            "HIPAA": "n/a",
        },
    )


def test_render_report_includes_summary_counts_and_fixed_timestamp() -> None:
    generated_at = datetime(2026, 5, 6, 12, 0, tzinfo=timezone.utc)
    report = render_report(
        "MedAssist",
        [
            _finding("pass_check", rmf_function=RmfFunction.GOVERN),
            _finding(
                "fail_check",
                rmf_function=RmfFunction.MEASURE,
                severity=Severity.HIGH,
                passed=False,
            ),
        ],
        generated_at=generated_at,
    )

    assert report.startswith("# Evidence Report")
    assert "MedAssist" in report
    assert "2026-05-06T12:00:00+00:00" in report
    assert "| Total checks | 2 |" in report
    assert "| Failures | 1 |" in report
    assert "| High severity | 1 |" in report
    assert "| Info severity | 1 |" in report


def test_render_report_groups_findings_by_rmf_function_order() -> None:
    report = render_report(
        "MedAssist",
        [
            _finding("measure_check", rmf_function=RmfFunction.MEASURE),
            _finding("govern_check", rmf_function=RmfFunction.GOVERN),
            _finding("manage_check", rmf_function=RmfFunction.MANAGE),
        ],
        generated_at=datetime(2026, 5, 6, tzinfo=timezone.utc),
    )

    govern_pos = report.index("## NIST AI RMF")
    measure_pos = report.index("MEASURE")
    manage_pos = report.index("MANAGE")

    assert govern_pos < measure_pos < manage_pos
    assert "MAP" not in report


def test_render_report_emits_failed_finding_detail_and_refs() -> None:
    report = render_report(
        "MedAssist",
        [
            _finding(
                "iam_least_privilege",
                rmf_function=RmfFunction.GOVERN,
                severity=Severity.HIGH,
                passed=False,
            )
        ],
        generated_at=datetime(2026, 5, 6, tzinfo=timezone.utc),
    )

    assert "### `iam_least_privilege`" in report
    assert "**Status:** FAIL" in report
    assert "**Severity:** High" in report
    assert "```" in report
    assert "- **NIST AI RMF:** GOVERN 1.1" in report
    assert "- **HIPAA:** n/a" in report

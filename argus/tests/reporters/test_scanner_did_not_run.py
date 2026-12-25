"""A scan where a tool did not run never reads as a pass, in any report (ADR-037)."""

from __future__ import annotations

import json
import subprocess
import xml.etree.ElementTree as ET
from unittest.mock import patch

import pytest

from argus import cli
from argus.cli import _write_output_vars
from argus.container.scanner import ContainerScanResult, ContainerScanSummary
from argus.core.models import Finding, PhaseResult, ScanResult, ScanSummary, Severity
from argus.dast.engine import DastScanResult, DastScanSummary
from argus.linters.eslint import EslintLinter
from argus.mcp import _summarize_results
from argus.reporters.container_markdown import ContainerMarkdownReporter
from argus.reporters.json_report import JsonReporter
from argus.reporters.junit import JUnitReporter
from argus.reporters.markdown import MarkdownReporter
from argus.reporters.sarif import SarifReporter
from argus.reporters.terminal import TerminalReporter

TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"

FAILURES = {
    "did not run": (
        ScanResult("bandit", metadata={
            "execution_failed": True, "execution_failure_reason": "Docker is not running",
        }),
        "Docker is not running",
    ),
    "bad output": (
        ScanResult("bandit", metadata={
            "parse_failed": True, "parse_failure_reason": "not JSON",
        }),
        "not JSON",
    ),
    "failed phase": (
        ScanResult("bandit", phase_results=[PhaseResult("fmt", "failed", error="no image")]),
        "phase 'fmt' failed: no image",
    ),
    "container tool": (
        ScanResult("bandit", metadata={"scanner_errors": {"trivy": "timed out"}}),
        "trivy: timed out",
    ),
    "container scan": (
        ScanResult("bandit", metadata={"scan_error": "no such image"}),
        "no such image",
    ),
    "image did not build": (
        ScanResult("bandit", metadata={"build_success": False}),
        "the image did not build",
    ),
}


def _summary(result, threshold=Severity.HIGH):
    return ScanSummary(
        results=[ScanResult("gitleaks"), result], severity_threshold=threshold,
    )


@pytest.fixture(params=FAILURES, ids=str)
def failure(request):
    return FAILURES[request.param]


def test_terminal(failure, capsys):
    result, reason = failure
    TerminalReporter().report(_summary(result))
    out = capsys.readouterr().out
    last_line = out.strip().splitlines()[-1]
    assert last_line.startswith("Status: INCOMPLETE") and "bandit" in last_line
    assert reason in out
    assert "PASS" not in out
    assert "Scanner: bandit (0 findings, incomplete)" in out
    assert "Scanner: gitleaks (0 findings)" in out


def test_markdown(failure, tmp_path):
    result, reason = failure
    text = MarkdownReporter().report(_summary(result), tmp_path).read_text()
    assert "**Status**: INCOMPLETE" in text
    assert "PASS" not in text
    assert f"- `bandit`: {reason}" in text


def test_sarif(failure, tmp_path):
    result, reason = failure
    sarif = json.loads(SarifReporter().report(_summary(result), tmp_path).read_text())
    runs = {r["tool"]["driver"]["name"]: r for r in sarif["runs"]}
    invocation = runs["argus/bandit"]["invocations"][0]
    assert invocation["executionSuccessful"] is False
    notes = [n["message"]["text"] for n in invocation["toolExecutionNotifications"]]
    assert any(reason in n for n in notes)
    assert "invocations" not in runs["argus/gitleaks"]


def test_junit(failure, tmp_path):
    result, reason = failure
    root = ET.parse(JUnitReporter().report(_summary(result), tmp_path)).getroot()
    suites = {suite.get("name"): suite for suite in root.iter("testsuite")}
    assert suites["bandit"].get("errors") == "1"
    assert "clean" not in suites["bandit"].find("testcase").get("name")
    assert suites["gitleaks"].get("errors") == "0"
    # A failed phase is reported by name, with the bare error.
    message = suites["bandit"].find("testcase/error").get("message")
    assert reason.split("failed: ")[-1] in message


def test_results_file_mcp_and_output_vars(failure, tmp_path):
    result, _ = failure
    summary = _summary(result)
    data = json.loads(JsonReporter().report(summary, tmp_path).read_text())
    assert data["outcome"] == "incomplete"
    assert _summarize_results(data)["outcome"] == "incomplete"
    # CI jobs gate on `passed`, so it keeps its meaning.
    assert data["passed"] is True

    _write_output_vars(summary, str(tmp_path / "counts.env"))
    lines = (tmp_path / "counts.env").read_text().splitlines()
    assert "outcome=incomplete" in lines and "passed=true" in lines


def test_outcome_survives_a_round_trip(failure):
    summary = ScanSummary.from_dict(_summary(failure[0]).to_dict())
    assert summary.outcome == "incomplete"


def test_findings_over_the_threshold_still_fail():
    found = Finding(id="B1", severity=Severity.HIGH, title="t")
    broken = FAILURES["did not run"][0]
    summary = ScanSummary(
        results=[ScanResult("gitleaks", findings=[found]), broken],
        severity_threshold=Severity.HIGH,
    )
    assert summary.outcome == "fail"


def test_everything_ran_is_a_pass():
    skipped = ScanResult("lint", phase_results=[PhaseResult("p", "skipped")])
    # A container tool nobody asked for, skipped for a missing precondition,
    # is reported but does not make the scan incomplete.
    degraded = ScanResult("image", metadata={"degraded": {"exposure": "no trivy"}})
    assert ScanSummary(results=[skipped, degraded]).outcome == "pass"


def test_error_text_is_redacted_and_capped():
    result = ScanResult("image", metadata={"scanner_errors": {"trivy": f"{TOKEN} " + "x" * 600}})
    [reason] = result.failure_reasons
    assert TOKEN not in reason
    assert len(reason) <= 400


class TestContainerScan:
    ROWS = {
        "tool": ContainerScanResult("app", "app:1", scanner_errors={"trivy": f"timed out {TOKEN}"}),
        "scan": ContainerScanResult("app", "app:1", scan_error="crashed"),
        "build": ContainerScanResult("app", "app:1", build_success=False),
    }

    @pytest.mark.parametrize("kind", ROWS)
    def test_markdown(self, kind, tmp_path):
        summary = ContainerScanSummary(results=[self.ROWS[kind]])
        text = ContainerMarkdownReporter().report(summary, tmp_path).read_text()
        assert "INCOMPLETE" in text and "Did not finish: app" in text
        assert "\u2705" not in text.replace("\u2705 No vulnerabilities detected by Grype", "")
        assert "detected by Trivy" not in text
        assert TOKEN not in text

    def test_clean_markdown_and_degraded_stay_complete(self, tmp_path):
        row = ContainerScanResult("app", "app:1", degraded={"exposure": "no runtime"})
        text = ContainerMarkdownReporter().report(
            ContainerScanSummary(results=[row]), tmp_path,
        ).read_text()
        assert "\u2705 Completed" in text and "INCOMPLETE" not in text

    def test_terminal_shows_a_crashed_scan(self, capsys):
        cli._print_container_terminal(ContainerScanSummary(results=[self.ROWS["scan"]]))
        assert "SCAN ERROR: crashed" in capsys.readouterr().out


class TestWebsiteScan:
    @pytest.mark.parametrize("row, reason", [
        (DastScanResult("web", "", scan_error="Docker is required"), "Docker is required"),
        (DastScanResult("web", "", healthy=False), "the target was not healthy"),
    ])
    def test_every_report(self, row, reason, tmp_path, capsys):
        summary = DastScanSummary(results=[row])
        cli._print_dast_terminal(summary)
        assert "Status: INCOMPLETE (did not finish: web)" in capsys.readouterr().out

        cli._write_dast_json(summary, tmp_path)
        data = json.loads((tmp_path / "dast-scan.json").read_text())
        assert data["outcome"] == "incomplete"
        assert data["results"][0]["errors"] == [reason]

        cli._write_dast_markdown(summary, tmp_path)
        text = (tmp_path / "dast-scan.md").read_text()
        assert "0 finding(s)" not in text
        assert "not healthy" in text or reason in text

        assert cli._dast_scan_summary(summary).results[0].failure_reasons == [reason]

    def test_a_scan_that_ran(self, tmp_path, capsys):
        summary = DastScanSummary(results=[DastScanResult("web", "")])
        cli._print_dast_terminal(summary)
        cli._write_dast_json(summary, tmp_path)
        assert "INCOMPLETE" not in capsys.readouterr().out
        assert json.loads((tmp_path / "dast-scan.json").read_text())["outcome"] == "pass"


def test_eslint_exit_1_with_no_output_is_a_failure(tmp_path):
    (tmp_path / "eslint.config.js").write_text("")
    done = subprocess.CompletedProcess([], 1, stdout="", stderr="Cannot connect to the Docker daemon")
    with patch.object(EslintLinter, "is_available", return_value=True), \
         patch("argus.linters.eslint.subprocess.run", return_value=done):
        result = EslintLinter().scan(str(tmp_path))
    assert "Docker daemon" in result.failure_reasons[0]

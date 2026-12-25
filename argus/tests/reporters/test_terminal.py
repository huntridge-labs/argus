"""Tests for argus.reporters.terminal — TerminalReporter."""

import pytest

from argus.core.models import (
    Finding,
    PhaseResult,
    ScanResult,
    ScanSummary,
    Severity,
)
from argus.reporters.terminal import TerminalReporter


def _make_summary(threshold=None):
    """Create a ScanSummary with known findings for testing."""
    result = ScanResult(
        scanner="bandit",
        findings=[
            Finding(id="B102", severity=Severity.HIGH, title="Use of exec"),
            Finding(id="B105", severity=Severity.MEDIUM, title="Hardcoded password"),
            Finding(id="B101", severity=Severity.LOW, title="Assert used"),
        ],
    )
    return ScanSummary(
        results=[result],
        severity_threshold=threshold,
    )


class TestTerminalReporter:
    """Test TerminalReporter output."""

    def test_report_prints_header(self, capsys):
        reporter = TerminalReporter()
        summary = _make_summary()
        reporter.report(summary)

        output = capsys.readouterr().out
        assert "Argus Security Scan Results" in output

    def test_report_prints_summary_counts(self, capsys):
        reporter = TerminalReporter()
        summary = _make_summary()
        reporter.report(summary)

        output = capsys.readouterr().out
        assert "Critical" in output
        assert "High" in output
        assert "Medium" in output
        assert "Low" in output
        assert "Total" in output

    def test_report_prints_scanner_name(self, capsys):
        reporter = TerminalReporter()
        summary = _make_summary()
        reporter.report(summary)

        output = capsys.readouterr().out
        assert "bandit" in output

    def test_report_prints_finding_count(self, capsys):
        reporter = TerminalReporter()
        summary = _make_summary()
        reporter.report(summary)

        output = capsys.readouterr().out
        assert "3 findings" in output

    def test_report_pass_status_no_threshold(self, capsys):
        reporter = TerminalReporter()
        summary = _make_summary(threshold=None)
        reporter.report(summary)

        output = capsys.readouterr().out
        assert "PASS" in output

    def test_report_fail_status_with_threshold(self, capsys):
        reporter = TerminalReporter()
        summary = _make_summary(threshold=Severity.MEDIUM)
        reporter.report(summary)

        output = capsys.readouterr().out
        assert "FAIL" in output

    def test_report_warns_on_execution_failure_with_per_scanner_reason(self, capsys):
        """Scanners that did not run cleanly get a clear warning row
        with the *actual* scanner-specific reason (not generic 'uid
        mismatch / crashed / wrong entrypoint' boilerplate), so the
        user can act on it without re-running with --verbose."""
        reporter = TerminalReporter()
        summary = ScanSummary(
            results=[
                ScanResult(scanner="gitleaks", findings=[]),  # ran fine
                ScanResult(
                    scanner="bandit", findings=[],
                    metadata={
                        "execution_failed": True,
                        "execution_failure_reason": (
                            "no output files (exit=13). stderr: "
                            "cannot open /output/results.json: permission denied"
                        ),
                    },
                ),
                ScanResult(
                    scanner="opengrep", findings=[],
                    metadata={"execution_failed": True},
                ),
            ],
            severity_threshold=None,
        )
        reporter.report(summary)
        output = capsys.readouterr().out

        # New header text: count + "did not run cleanly".
        assert "2 scanner(s) did not run cleanly" in output
        # Per-scanner reason lines (bullet form). Each scanner name
        # appears with its specific reason, not a generic guess.
        assert "bandit" in output and "permission denied" in output
        assert "opengrep" in output
        # The CTA still points at --fail-on-scanner-error for CI gating.
        assert "--fail-on-scanner-error" in output
        # The last line names them again, and never says PASS.
        assert "Status: INCOMPLETE (did not run cleanly: bandit, opengrep)" in output
        assert "PASS" not in output

    def test_report_suppresses_cta_when_fail_on_scanner_error_set(self, capsys):
        """When the user has already passed --fail-on-scanner-error, don't
        advise them to ``Pass --fail-on-scanner-error to fail the scan when
        this happens`` — they already did. The per-scanner reason rows and
        the rest of the warning block still render. See issue #168-D."""
        reporter = TerminalReporter()
        summary = ScanSummary(
            results=[
                ScanResult(
                    scanner="bandit", findings=[],
                    metadata={
                        "execution_failed": True,
                        "execution_failure_reason": "no output files (exit=13)",
                    },
                ),
            ],
            severity_threshold=None,
            fail_on_scanner_error_set=True,
        )
        reporter.report(summary)
        output = capsys.readouterr().out

        assert "did not run cleanly" in output
        assert "no output files" in output
        # The CTA prompt is suppressed when the flag is already on.
        assert "Pass --fail-on-scanner-error" not in output

    def test_report_does_not_emit_generic_failure_guesses(self, capsys):
        """Regression: the old reporter printed canned text guessing at
        causes (uid mismatch / crashed / wrong entrypoint). That was
        misleading for OSV exit-1-with-findings and yamllint
        binary-not-found cases. The reason from the adapter is
        authoritative — generic boilerplate must not appear."""
        reporter = TerminalReporter()
        summary = ScanSummary(
            results=[
                ScanResult(
                    scanner="osv", findings=[],
                    metadata={
                        "execution_failed": True,
                        "execution_failure_reason": "Tool not found: osv-scanner",
                    },
                ),
            ],
            severity_threshold=None,
        )
        reporter.report(summary)
        output = capsys.readouterr().out

        # The actual reason must be visible.
        assert "Tool not found" in output
        # The old generic guesses must NOT appear — they were the
        # exact source of the user's "misleading warning text"
        # complaint after the first patch.
        assert "uid mismatch" not in output
        assert "wrong entrypoint" not in output
        assert "crashed" not in output

    def test_report_no_warning_when_all_scanners_produced_output(self, capsys):
        """Successful runs must not get the warning row."""
        reporter = TerminalReporter()
        summary = _make_summary()
        reporter.report(summary)

        output = capsys.readouterr().out
        assert "produced no output" not in output

    def test_report_status_incomplete_when_any_scanner_failed(self, capsys):
        """Regression: when one scanner fails to execute but the rest
        are clean against threshold, the status line previously read
        ``Status: PASS`` — directly contradicting the warning row above
        it. A quick scroll to the bottom must not lie. The ``passed``
        boolean stays True, because CI jobs gate on it."""
        reporter = TerminalReporter()
        summary = ScanSummary(
            results=[
                ScanResult(scanner="gitleaks", findings=[]),
                ScanResult(
                    scanner="bandit", findings=[],
                    metadata={"execution_failed": True},
                ),
            ],
            severity_threshold=None,
        )
        reporter.report(summary)
        output = capsys.readouterr().out
        # The threshold check still passes — that's the contract.
        assert summary.passed is True
        assert "Status: INCOMPLETE (did not run cleanly: bandit)" in output
        assert "PASS" not in output

    def test_report_status_pass_clean_when_no_failures(self, capsys):
        """Clean runs must still show the unqualified ``Status: PASS``."""
        reporter = TerminalReporter()
        summary = _make_summary(threshold=None)
        reporter.report(summary)
        output = capsys.readouterr().out
        assert "Status: PASS\n" in output
        assert "INCOMPLETE" not in output

    def test_report_parse_failed_renders_distinctly_from_execution_failed(self, capsys):
        """A scanner that produced output but couldn't be parsed is a
        third state — not the same as 'didn't run'. The reporter
        renders parse failures in their own warning block so the user
        can tell them apart, and the status line lists them
        separately."""
        reporter = TerminalReporter()
        summary = ScanSummary(
            results=[
                ScanResult(
                    scanner="osv", findings=[],
                    metadata={
                        "parse_failed": True,
                        "parse_failure_reason": (
                            "JSONDecodeError: Expecting value: line 1 column 1. "
                            "output head: 'unexpected text'"
                        ),
                    },
                ),
            ],
            severity_threshold=None,
        )
        reporter.report(summary)
        output = capsys.readouterr().out

        # The dedicated parse-failure block must surface the reason.
        assert "could not be parsed" in output
        assert "osv" in output
        assert "JSONDecodeError" in output
        assert "Status: INCOMPLETE (unreadable output: osv)" in output
        # Must not be miscategorized as an execution failure.
        assert "did not run cleanly" not in output

    def test_report_status_label_lists_both_kinds_when_both_present(self, capsys):
        """Mixed-failure runs name both kinds on the status line, so
        the user knows the breakdown without scrolling up."""
        reporter = TerminalReporter()
        summary = ScanSummary(
            results=[
                ScanResult(
                    scanner="bandit", findings=[],
                    metadata={
                        "execution_failed": True,
                        "execution_failure_reason": "Tool not found: bandit",
                    },
                ),
                ScanResult(
                    scanner="osv", findings=[],
                    metadata={
                        "parse_failed": True,
                        "parse_failure_reason": "JSONDecodeError: line 1 col 1",
                    },
                ),
            ],
            severity_threshold=None,
        )
        reporter.report(summary)
        output = capsys.readouterr().out

        assert (
            "Status: INCOMPLETE (did not run cleanly: bandit; unreadable output: osv)"
            in output
        )

    def test_report_status_fail_takes_priority_over_degraded(self, capsys):
        """If findings exceed the threshold, the run is FAIL — not
        INCOMPLETE — even when other scanners failed to execute.
        Threshold violations dominate the exit policy."""
        reporter = TerminalReporter()
        summary = ScanSummary(
            results=[
                ScanResult(
                    scanner="bandit",
                    findings=[Finding(id="B102", severity=Severity.HIGH, title="t")],
                ),
                ScanResult(
                    scanner="gitleaks", findings=[],
                    metadata={"execution_failed": True},
                ),
            ],
            severity_threshold=Severity.MEDIUM,
        )
        reporter.report(summary)
        output = capsys.readouterr().out
        assert "FAIL" in output
        # Don't display PASS at all when the run is FAIL.
        assert "Status: PASS" not in output

    def test_report_empty_results(self, capsys):
        reporter = TerminalReporter()
        summary = ScanSummary()
        reporter.report(summary)

        output = capsys.readouterr().out
        assert "PASS" in output

    def test_report_scanner_with_zero_findings(self, capsys):
        reporter = TerminalReporter()
        result = ScanResult(scanner="gitleaks", findings=[])
        summary = ScanSummary(results=[result])
        reporter.report(summary)

        output = capsys.readouterr().out
        assert "gitleaks" in output
        assert "0 findings" in output


class TestTerminalReporterPartialFailure:
    """Per-phase partial-failure rendering — issues #169 / #170.

    The terminal reporter has a separate code path for multi-phase
    scanners that ran some phases but failed others (image pull,
    unparsable phase output, etc.). That path needs explicit coverage
    because the integration tests for lint-terraform mock out the
    reporter, and end-to-end CI tests don't assert on terminal text.
    """

    def test_report_lists_partial_failed_phase_lines(self, capsys):
        reporter = TerminalReporter()
        summary = ScanSummary(
            results=[
                ScanResult(
                    scanner="lint-terraform",
                    findings=[],
                    phase_results=[
                        PhaseResult(phase="terraform-fmt", status="ran"),
                        PhaseResult(
                            phase="terraform-validate",
                            status="failed",
                            error="image pull failed",
                        ),
                    ],
                ),
            ],
        )
        reporter.report(summary)
        output = capsys.readouterr().out

        assert "1 scanner(s) did not run cleanly" in output
        assert "lint-terraform" in output
        assert "phase 'terraform-validate' failed" in output
        assert "image pull failed" in output
        assert "Status: INCOMPLETE (did not run cleanly: lint-terraform)" in output

    def test_report_partial_failed_phase_without_error_message(self, capsys):
        # ``phase.error`` can legitimately be None (the phase recorded
        # status=failed but the scanner didn't populate a reason).
        # The reporter must still render a row without raising.
        reporter = TerminalReporter()
        summary = ScanSummary(
            results=[
                ScanResult(
                    scanner="lint-terraform",
                    findings=[],
                    phase_results=[
                        PhaseResult(
                            phase="terraform-fmt", status="failed", error=None,
                        ),
                    ],
                ),
            ],
        )
        reporter.report(summary)
        output = capsys.readouterr().out

        assert "phase 'terraform-fmt' failed" in output
        assert "no reason recorded" in output

    def test_report_combines_partial_and_exec_failure_in_status_line(self, capsys):
        reporter = TerminalReporter()
        summary = ScanSummary(
            results=[
                ScanResult(
                    scanner="bandit", findings=[],
                    metadata={
                        "execution_failed": True,
                        "execution_failure_reason": "permission denied",
                    },
                ),
                ScanResult(
                    scanner="lint-terraform",
                    findings=[],
                    phase_results=[
                        PhaseResult(
                            phase="terraform-validate",
                            status="failed",
                            error="image pull failed",
                        ),
                    ],
                ),
            ],
        )
        reporter.report(summary)
        output = capsys.readouterr().out

        assert "2 scanner(s) did not run cleanly" in output
        assert "Status: INCOMPLETE (did not run cleanly: bandit, lint-terraform)" in output

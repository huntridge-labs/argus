"""Terminal reporter — pretty stdout output using only stdlib."""

import sys
from typing import Optional
from pathlib import Path

from argus.core.models import Severity, ScanSummary, ScanResult, Finding
from argus.core.terminal_caps import supports_color


_SEVERITY_LABELS = {
    Severity.CRITICAL: "CRIT",
    Severity.HIGH: "HIGH",
    Severity.MEDIUM: "MED ",
    Severity.LOW: "LOW ",
    Severity.INFO: "INFO",
    Severity.UNKNOWN: "UNKN",
}

# Display order: most severe first
_SEVERITY_DISPLAY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
    Severity.UNKNOWN,
]

RED, GREEN, YELLOW = "31", "32", "33"


def print_final_line(line: str, color: str) -> None:
    """Print the outcome in bold color, or plain where color is off."""
    if supports_color(sys.stdout):
        line = f"\033[1;{color}m{line}\033[0m"
    print(line)


class TerminalReporter:
    """Print scan results as formatted tables to stdout."""

    def report(self, summary: ScanSummary, output_dir: Optional[Path] = None) -> None:
        """Print summary to terminal. output_dir is ignored."""
        self._print_header()
        self._print_scanner_results(summary)
        # After the findings, or a long list scrolls the totals away.
        self._print_summary_table(summary)
        self._print_status(summary)

    def _print_header(self) -> None:
        border = "\u2550" * 43
        print(f"\n{border}")
        print("  Argus Security Scan Results")
        print(f"{border}\n")

    def _print_summary_table(self, summary: ScanSummary) -> None:
        headers = ["Critical", "High", "Medium", "Low", "Info", "Total"]
        values = [
            str(summary.critical_count),
            str(summary.high_count),
            str(summary.medium_count),
            str(summary.low_count),
            str(summary.info_count),
            str(summary.total_count),
        ]

        col_widths = [
            max(len(h), len(v)) + 2
            for h, v in zip(headers, values)
        ]

        top = "\u250c" + "\u252c".join("\u2500" * w for w in col_widths) + "\u2510"
        mid = "\u251c" + "\u253c".join("\u2500" * w for w in col_widths) + "\u2524"
        bot = "\u2514" + "\u2534".join("\u2500" * w for w in col_widths) + "\u2518"

        header_row = "\u2502" + "\u2502".join(
            f" {h:<{w - 1}}" for h, w in zip(headers, col_widths)
        ) + "\u2502"
        value_row = "\u2502" + "\u2502".join(
            f" {v:<{w - 1}}" for v, w in zip(values, col_widths)
        ) + "\u2502"

        print("Summary:")
        print(top)
        print(header_row)
        print(mid)
        print(value_row)
        print(bot)
        print()

    def _print_scanner_results(self, summary: ScanSummary) -> None:
        for result in summary.results:
            # The count only covers what the scanner checked.
            suffix = ", incomplete" if result.failure_reasons else ""
            if not result.findings:
                print(f"Scanner: {result.scanner} (0 findings{suffix})")
                print()
                continue

            print(f"Scanner: {result.scanner} ({result.total_count} findings{suffix})")

            sorted_findings = sorted(
                result.findings,
                key=lambda f: -f.severity._order,
            )

            for finding in sorted_findings:
                label = _SEVERITY_LABELS.get(finding.severity, "UNKN")
                location = f" {finding.location}" if finding.location else ""
                title = finding.title
                print(f"  {label}   {finding.id}{location} - {title}")

            print()

    def _print_status(self, summary: ScanSummary) -> None:
        # The reason from the tool's adapter is printed as is: generic
        # "crashed / wrong entrypoint" text misled more than it helped.
        did_not_run = [r for r in summary.results if r.run_errors]
        parse_failed = [r for r in summary.results if r.parse_error]

        if did_not_run:
            print(f"Warning: {len(did_not_run)} scanner(s) did not run cleanly:")
            for r in did_not_run:
                for reason in r.run_errors:
                    print(f"  - {r.scanner}: {reason}")
            # Suppress the advice prompt when --fail-on-scanner-error is
            # already on — the user has already made the choice and is
            # about to see a non-zero exit (issue #168-D).
            if not summary.fail_on_scanner_error_set:
                print(
                    "  Pass --fail-on-scanner-error to fail the scan when "
                    "this happens."
                )

        if parse_failed:
            print(
                f"Warning: {len(parse_failed)} scanner(s) produced "
                f"output that could not be parsed:"
            )
            for r in parse_failed:
                print(f"  - {r.scanner}: {r.parse_error}")
            print(
                "  This usually means a scanner output schema changed; "
                "report at https://github.com/huntridge-labs/argus/issues."
            )

        # Incomplete results (#492): the scanner ran but skipped part of
        # its input, e.g. a matcher that never evaluated the SBOM's OS
        # packages. Never a pass.
        incomplete = [r for r in summary.results if r.incomplete]
        if incomplete:
            print(
                f"Warning: {len(incomplete)} scanner(s) did not evaluate "
                "every package:"
            )
            for r in incomplete:
                reason = r.metadata.get("incomplete_reason", "no reason recorded")
                print(f"  - {r.scanner}: {reason}")
            print(
                "  See https://github.com/huntridge-labs/argus/blob/main/"
                "docs/sbom-scanning.md#incomplete-results"
            )

        if not summary.threshold_passed:
            if summary.scanner_thresholds:
                # Per-scanner thresholds (ADR-628): name which scanner failed
                # at which threshold, since they can differ.
                failing = ", ".join(
                    f"{name} at {summary.threshold_for(name).value}"
                    for name in summary.failing_scanners
                )
                print_final_line(f"Status: FAIL (findings above threshold: {failing})", RED)
            else:
                threshold = summary.severity_threshold.value if summary.severity_threshold else "none"
                print_final_line(f"Status: FAIL (findings above threshold: {threshold})", RED)
        elif summary.outcome == "incomplete":
            parts = [
                f"{label}: {', '.join(r.scanner for r in group)}"
                for label, group in (
                    ("did not run cleanly", did_not_run),
                    ("unreadable output", parse_failed),
                    ("skipped packages", incomplete),
                ) if group
            ]
            print_final_line(
                f"Status: INCOMPLETE ({'; '.join(parts)}). This is not a clean result.", YELLOW,
            )
        else:
            print_final_line("Status: PASS", GREEN)
        print()

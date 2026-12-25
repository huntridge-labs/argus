"""gosec SAST scanner for Go code.

gosec is to Go what Bandit is to Python: a language-native static
analysis tool that inspects the Go AST for security anti-patterns
(G101 hardcoded credentials, G201 SQL string-formatting, G304 file
path traversal, etc.). It ships richer, semantic rules than the
pattern-based opengrep coverage Argus relied on for Go before.
"""

import json
import re
import shutil
from pathlib import Path

from argus.containers import get_image
from argus.core.models import Finding, ScanResult, Severity
from argus.core.redact import (
    redact_high_risk_patterns,
    redact_secret,
    redact_secret_in_message,
)
from argus.core.scanner_template import ScanPaths, run_subprocess_scan, workspace_file
from argus.core.version import parse_tool_version


# gosec rules that flag hardcoded credentials. Their ``code`` excerpt is
# the offending Go source line (e.g. ``const apiKey = "AKIA…"``) and the
# ``details`` string can interpolate the literal — both leak the secret
# to terminal output, exports, and the MCP server's AI-assistant
# context. We redact the ``code`` field and scrub any occurrence of the
# literal from ``details`` for these IDs. Mirrors the Bandit
# B105/B106/B107 handling.
_HARDCODED_SECRET_RULES = frozenset({
    "G101",   # Look for hardcoded credentials
})


# gosec exits 0 and reports no issues when it can't load a package. The reason
# is only under "Golang errors", worded like this (v2.31.0):
# https://github.com/securego/gosec/blob/v2.31.0/analyzer.go
_LOAD_FAILURES = (
    "loading files from package",
    "importing dir",
    "parsing errors in pkg",
)
_GO_TOO_OLD = re.compile(r"go\.mod requires go >= ([^\s;]+) \(running go ([^\s;)]+)")


def _unread_reason(report: dict) -> str | None:
    """Why some Go code was not scanned, or None when it was read.

    Type and syntax errors in files gosec did read are not failures: a scan
    with no network reports every third-party import that way. Go's own tools
    skip ``testdata`` folders, so a package there that can't be loaded doesn't
    count either, unless no files were read at all.
    """
    # (package or file path, message)
    errors = [
        (path, item.get("error", ""))
        for path, items in (report.get("Golang errors") or {}).items()
        for item in items or []
    ]
    unread = [
        error for path, error in errors
        if error.startswith(_LOAD_FAILURES)
        and "testdata" not in path.replace("\\", "/").split("/")
    ]
    if not unread and (report.get("Stats") or {}).get("files") == 0:
        unread = [error for _, error in errors]
    if not unread:
        return None

    for error in unread:
        match = _GO_TOO_OLD.search(error)
        if match:
            return (
                f"gosec could not read code that needs Go {match[1]} because "
                f"it runs Go {match[2]}. Use a newer gosec."
            )
    detail = unread[0].rsplit("stderr: ", 1)[-1].strip().partition("\n")[0]
    return (
        "gosec could not read all the Go code. Fix this and scan again: "
        f"{redact_high_risk_patterns(detail)[:250]}"
    )


def _glob_to_regex(pattern: str) -> str:
    """Translate a shell-glob exclusion pattern to a gosec -exclude-dir
    regex. gosec compiles each -exclude-dir value with regexp, so a bare
    glob like ``*.egg-info`` would fail to compile. Escape regex
    metacharacters, then restore the two glob wildcards argus uses.
    """
    escaped = re.escape(pattern)
    return escaped.replace(r"\*", ".*").replace(r"\?", ".")


class GosecScanner:
    """Wraps gosec to scan Go code for security issues."""

    name = "gosec"
    description = "Go security linter — detects common vulnerabilities in Go code"
    category = "sast"
    languages = ["go"]
    container_image = get_image("gosec")
    # The image's own ENTRYPOINT is a shell script. The engine overrides it
    # with gosec (--entrypoint) and drops argv[0].
    container_entrypoint = "gosec"

    def scan(self, path: str, config: dict | None = None) -> ScanResult:
        """Run gosec against *path* and return results."""
        return run_subprocess_scan(self, path, config)

    def build_args(self, paths: ScanPaths, config: dict) -> list[str]:
        """Build the full argv (including the binary name).

        Engine drops argv[0] when the container image declares an
        ENTRYPOINT, so the same method works for both local and
        container execution. ``-no-fail`` keeps the exit code at 0 even
        when findings exist so the template treats the run as the happy
        path (gosec otherwise exits non-zero on any finding).
        """
        args = [
            "gosec",
            "-fmt=json",
            f"-out={paths.output}",
            "-no-fail",
        ]
        config_file = config.get("config_file")
        if config_file:
            args.extend(["-conf", workspace_file(paths.workspace, config_file)])
        exclude = config.get("exclude")
        if exclude:
            # gosec's -exclude takes RULE IDs (G101, G404, …); directory
            # exclusion is -exclude-dir, which is repeatable and matches
            # each value as a regex against the path. The engine injects a
            # comma-joined PATH list into config["exclude"] (same shape it
            # feeds bandit's path-based --exclude), so route it to
            # -exclude-dir — one flag per pattern — translating shell
            # globs (e.g. "*.egg-info") into safe regexes. Passing the
            # path list to -exclude makes gosec reject the whole run.
            for pattern in (p.strip() for p in exclude.split(",")):
                if pattern:
                    args.extend(["-exclude-dir", _glob_to_regex(pattern)])
        # gosec scans Go packages recursively from the target directory.
        args.append(f"{paths.workspace}/...")
        return args

    def is_available(self) -> bool:
        """Check if gosec is installed."""
        return shutil.which("gosec") is not None

    def install_command(self) -> str | None:
        """Return install command for gosec."""
        return "go install github.com/securego/gosec/v2/cmd/gosec@latest"

    def tool_version(self) -> str | None:
        """Return the installed gosec version, or None if not available."""
        if not self.is_available():
            return None
        return parse_tool_version(["gosec", "-version"], r"Version:\s*(\S+)")

    def parse_results(self, raw_output_path: Path) -> list[Finding] | tuple:
        """Parse gosec JSON output into findings.

        When part of the code could not be read, returns the findings with
        the metadata that marks the scan as failed.
        """
        data = json.loads(
            raw_output_path.read_text(encoding="utf-8", errors="replace")
        )
        findings = [self._parse_finding(item) for item in data.get("Issues", [])]
        reason = _unread_reason(data)
        if reason is None:
            return findings
        return findings, {
            "execution_failed": True,
            "execution_failure_reason": reason,
        }

    def _parse_finding(self, item: dict) -> Finding:
        """Convert a single gosec issue into a Finding.

        Redaction commitment: for the hardcoded-credential rule (G101)
        gosec's ``code`` excerpt is the offending Go source line and the
        matched literal may appear in ``details``. Both are scrubbed
        before they reach the Finding — see ``argus/core/redact.py``.
        """
        severity = Severity.from_string(item.get("severity", "UNKNOWN"))

        cwe = None
        cwe_obj = item.get("cwe")
        if isinstance(cwe_obj, dict) and cwe_obj.get("id"):
            cwe = f"CWE-{cwe_obj['id']}"

        filename = item.get("file", "")
        line = item.get("line", "")
        location = f"{filename}:{line}" if filename else None

        rule_id = item.get("rule_id", "UNKNOWN")
        details = item.get("details", "")
        code_excerpt = item.get("code", "")

        if rule_id in _HARDCODED_SECRET_RULES:
            # The code excerpt is the literal source line containing the
            # secret — drop it entirely. Then scrub the raw excerpt from
            # the human-readable details in case it was interpolated.
            details = redact_secret_in_message(details, code_excerpt)
            code_excerpt = redact_secret(code_excerpt)

        return Finding(
            id=rule_id,
            severity=severity,
            title=details,
            description=details,
            location=location,
            cwe=cwe,
            scanner=self.name,
            metadata={
                "confidence": item.get("confidence", ""),
                "rule_id": rule_id,
                "column": item.get("column", ""),
                "code": code_excerpt,
            },
        )

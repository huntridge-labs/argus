"""Python linter wrapping flake8."""

import shutil
import subprocess

from argus.core.models import Finding, ScanResult, Severity
from argus.core.scanner_template import workspace_file


class PythonLinter:
    """Wraps flake8 to lint Python code for style and quality issues."""

    name = "lint-python"
    description = "Python code style linter (flake8)"
    category = "linter"
    languages = ["python"]

    def scan(self, path: str, config: dict | None = None) -> ScanResult:
        """Run flake8 against the given path and return results."""
        config = config or {}
        cmd = self._build_command(path, config)

        try:
            result = subprocess.run(cmd, capture_output=True, text=True)
        except FileNotFoundError as exc:
            return ScanResult(
                scanner=self.name,
                metadata={
                    "execution_failed": True,
                    "execution_failure_reason": f"Tool not found: {exc.filename or 'flake8'}",
                },
            )

        findings = self._parse_output(result.stdout)
        metadata: dict = {"returncode": result.returncode}
        # flake8 exits 1 when it finds problems, so only a non-zero exit with
        # nothing parseable on stdout means the tool itself failed.
        if result.returncode != 0 and not findings:
            reason = result.stderr.strip() or f"flake8 exited with code {result.returncode}"
            metadata["execution_failed"] = True
            metadata["execution_failure_reason"] = reason[:400]
        return ScanResult(scanner=self.name, findings=findings, metadata=metadata)

    def is_available(self) -> bool:
        """Check if flake8 is installed."""
        return shutil.which("flake8") is not None

    def install_command(self) -> str | None:
        """Return install command for flake8."""
        return "pip install flake8"

    def tool_version(self) -> str | None:
        """Return the installed flake8 version, or None if not available."""
        if not self.is_available():
            return None
        try:
            result = subprocess.run(
                ["flake8", "--version"],
                capture_output=True, text=True, timeout=5,
            )
            # Output: "X.Y.Z (mccabe: ..., pycodestyle: ..., pyflakes: ...)"
            text = result.stdout.strip()
            if not text:
                return None
            # First token of the first line is the version
            first_token = text.splitlines()[0].split()[0]
            return first_token if first_token and first_token[0].isdigit() else None
        except (subprocess.TimeoutExpired, FileNotFoundError, Exception):
            return None

    def _build_command(self, path: str, config: dict) -> list[str]:
        """Build the flake8 CLI command."""
        cmd = ["flake8", path, "--format=default"]

        max_line_length = config.get("max_line_length")
        if max_line_length:
            cmd.append(f"--max-line-length={max_line_length}")

        ignore = config.get("ignore")
        if ignore:
            ignore_str = ignore if isinstance(ignore, str) else ",".join(ignore)
            cmd.append(f"--ignore={ignore_str}")

        config_file = config.get("config_file")
        if config_file:
            # Engine passes it scan-root-relative; flake8 resolves relative
            # paths against the cwd, so join it to the scan root.
            cmd.append(f"--config={workspace_file(path, config_file)}")

        return cmd

    def _parse_output(self, output: str) -> list[Finding]:
        """Parse flake8 default output into findings.

        Format: path/file.py:10:1: E501 line too long (82 > 79 characters)
        """
        findings = []
        for line in output.strip().splitlines():
            if not line.strip():
                continue
            finding = self._parse_line(line)
            if finding:
                findings.append(finding)
        return findings

    def _parse_line(self, line: str) -> Finding | None:
        """Parse a single flake8 output line into a Finding."""
        # Format: file:line:col: CODE message
        try:
            location_part, message_part = line.split(": ", 1)
            parts = location_part.rsplit(":", 2)
            if len(parts) < 3:
                return None

            file_path = parts[0]
            line_num = parts[1]
            location = f"{file_path}:{line_num}"

            # Extract rule code (e.g., E501, W291)
            rule_code = message_part.split(" ", 1)[0] if message_part else "UNKNOWN"

            return Finding(
                id=rule_code,
                severity=Severity.INFO,
                title=message_part.strip(),
                description=message_part.strip(),
                location=location,
                scanner=self.name,
            )
        except (ValueError, IndexError):
            return None

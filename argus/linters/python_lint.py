"""Python linter wrapping flake8."""

import configparser
import logging
import os
import subprocess
from pathlib import Path

from argus.core.models import Finding, ScanResult, Severity
from argus.core.scanner_template import find_bundled_tool, workspace_file

logger = logging.getLogger("argus.scanner")

MAX_SETTINGS_BYTES = 1_000_000
SETTINGS_IGNORED = (
    "Ignored the flake8 settings in {file}: they load code, or could not be read. "
    "flake8 ran with its defaults."
)


def _read_settings(file: str) -> configparser.RawConfigParser | None:
    """The parsed file, or None when it can't be read the way flake8 reads it.

    A device, a pipe or a huge file counts as unreadable: reading it could hang.
    """
    settings = configparser.RawConfigParser()
    try:
        if not os.path.isfile(file) or os.path.getsize(file) > MAX_SETTINGS_BYTES:
            return None
        settings.read_string(Path(file).read_text(encoding="UTF-8"))
    except (OSError, UnicodeDecodeError, configparser.Error):
        return None
    return settings


def _find_settings() -> str | None:
    """The settings file flake8 would pick, looking where and how flake8 does.

    From the current folder up, stopping before the home folder. Unlike
    flake8, a file that can't be read ends the search and is returned, so
    that the caller turns settings off.
    """
    home = os.path.expanduser("~")
    folder = os.path.abspath(".")
    while True:
        for name in ("setup.cfg", "tox.ini", ".flake8"):
            file = os.path.join(folder, name)
            if not os.path.lexists(file):
                continue
            settings = _read_settings(file)
            if settings is None or "flake8" in settings or "flake8:local-plugins" in settings:
                return file
        parent = os.path.dirname(folder)
        if parent == folder or (os.path.exists(home) and os.path.samefile(parent, home)):
            return None
        folder = parent


def _settings_args(config_file: str | None) -> tuple[list[str], str | None]:
    """flake8 arguments that pin its settings, and the file that was ignored.

    flake8 never gets to look for a file itself: it is told to use the one
    checked here, or none at all.
    """
    file = config_file or _find_settings()
    if file is None:
        return ["--isolated"], None
    if config_file and not os.path.lexists(file):
        return [f"--config={file}"], None  # flake8 reports the missing file
    settings = _read_settings(file)
    if settings is None or any("local-plugins" in section for section in settings.sections()):
        return ["--isolated"], file
    return [f"--config={file}"], None


class PythonLinter:
    """Wraps flake8 to lint Python code for style and quality issues."""

    name = "lint-python"
    description = "Python code style linter (flake8)"
    category = "linter"
    languages = ["python"]

    def scan(self, path: str, config: dict | None = None) -> ScanResult:
        """Run flake8 against the given path and return results."""
        config = config or {}
        cmd, ignored = self._command(path, config)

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
        if ignored:
            metadata["info"] = SETTINGS_IGNORED.format(file=ignored)
            logger.warning(metadata["info"])
        # flake8 exits 1 when it finds problems, so only a non-zero exit with
        # nothing parseable on stdout means the tool itself failed.
        if result.returncode != 0 and not findings:
            reason = result.stderr.strip() or f"flake8 exited with code {result.returncode}"
            metadata["execution_failed"] = True
            metadata["execution_failure_reason"] = reason[:400]
        return ScanResult(scanner=self.name, findings=findings, metadata=metadata)

    def is_available(self) -> bool:
        """Check if flake8 is installed."""
        return find_bundled_tool("flake8") is not None

    def install_command(self) -> str | None:
        """Return install command for flake8."""
        return "pip install flake8"

    def tool_version(self) -> str | None:
        """Return the installed flake8 version, or None if not available."""
        tool = find_bundled_tool("flake8")
        if tool is None:
            return None
        try:
            result = subprocess.run(
                [tool, "--version"],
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
        return self._command(path, config)[0]

    def _command(self, path: str, config: dict) -> tuple[list[str], str | None]:
        """The flake8 command, and the settings file it was told to ignore."""
        # The path can come from the repo's argus.yml. It must stay a path, and
        # not turn into a flake8 option.
        if path.startswith("-"):
            path = os.path.join(os.curdir, path)
        cmd = [find_bundled_tool("flake8") or "flake8", path, "--format=default"]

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
            config_file = workspace_file(path, config_file)
        settings, ignored = _settings_args(config_file)

        return cmd + settings, ignored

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

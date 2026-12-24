"""Supply chain scanner wrapping zizmor and actionlint."""

import json
import os
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path

from argus.containers import get_image
from argus.core.models import Finding, PhaseResult, ScanResult, Severity
from argus.core.scanner_template import workspace_file
from argus.core.secrets import resolve_secret
from argus.core.version import parse_tool_version

# zizmor security-severity score thresholds
_ZIZMOR_CRITICAL_THRESHOLD = 9.0
_ZIZMOR_HIGH_THRESHOLD = 7.0
_ZIZMOR_MEDIUM_THRESHOLD = 4.0


def _severity_from_score(score: float) -> Severity:
    """Map a CVSS-style security-severity score to a Severity level."""
    if score >= _ZIZMOR_CRITICAL_THRESHOLD:
        return Severity.CRITICAL
    if score >= _ZIZMOR_HIGH_THRESHOLD:
        return Severity.HIGH
    if score >= _ZIZMOR_MEDIUM_THRESHOLD:
        return Severity.MEDIUM
    return Severity.LOW


def _zizmor_failure(github_dir: Path, meta: dict) -> str | None:
    """Why a zizmor run failed, or None when it ran normally.

    Exit codes (checked against the pinned zizmor): 0 clean, 1 tool error,
    2 bad arguments, 3 no inputs found, 10-14 findings (not used with
    ``--format sarif``, which exits 0). Missing inputs are not a failure.
    """
    code = meta["returncode"]
    if code == 3 or not github_dir.is_dir():
        return None
    if code != 0 and not 10 <= code <= 14:
        return meta.get("error") or f"zizmor exited with code {code}"
    return meta.get("error")


def _actionlint_failure(meta: dict) -> str | None:
    """Why an actionlint run failed, or None when it ran normally.

    Exit codes: 0 no problems, 1 problems found, 2 bad option, 3 fatal error.
    """
    if meta["returncode"] in (0, 1):
        return meta.get("error")
    return meta.get("error") or f"actionlint exited with code {meta['returncode']}"


def _phase(name: str, failure: str | None) -> PhaseResult:
    if failure:
        return PhaseResult(phase=name, status="failed", error=failure[:400])
    return PhaseResult(phase=name, status="ran")


class SupplyChainScanner:
    """Wraps zizmor and actionlint to scan GitHub Actions workflows."""

    name = "supply-chain"
    description = "GitHub Actions workflow security — detects template injection, unpinned actions"
    category = "supply-chain"
    languages = ["github-actions"]
    container_image = get_image("supply-chain")

    def container_args(self, config: dict | None = None) -> list[str]:
        """Return CLI args for running zizmor+actionlint in a container.

        The supply-chain Dockerfile sets ``ENTRYPOINT ["/bin/sh", "-c"]``
        so we pass a single-element list — the shell command string. The
        previous shape (``["sh", "-c", "<cmd>"]``) double-dispatched the
        shell: docker exec became ``/bin/sh -c "sh" "-c" "<cmd>"``, the
        script was literally ``"sh"`` (start a no-op interactive shell),
        and the real zizmor + actionlint commands never ran.

        The semicolon between zizmor and actionlint ensures actionlint
        runs even if zizmor exits non-zero (findings found).

        zizmor finds ``.github/zizmor.yml`` on its own; a ``zizmor_config``
        somewhere else and ``persona`` need the flags. A repo-relative config
        is already under ``/workspace``; an absolute one is bind-mounted by
        :meth:`container_mounts`. Both values come from argus.yml and land in
        a shell string, so they are quoted.
        """
        config = config or {}
        zizmor_flags = ""
        persona = config.get("persona")
        if persona:
            zizmor_flags += f" --persona {shlex.quote(str(persona))}"
        zizmor_config = config.get("zizmor_config")
        if zizmor_config:
            zizmor_flags += f" --config {shlex.quote(_container_zizmor_config(zizmor_config))}"
        return [
            f"zizmor --format sarif{zizmor_flags} /workspace/.github/ > /output/zizmor.json 2>/dev/null; "
            "actionlint -format '{{json .}}' /workspace/.github/workflows/ > /output/actionlint.json 2>/dev/null || true",
        ]

    def container_mounts(self, config: dict | None = None) -> list[tuple[str, str]]:
        """Bind-mount an absolute ``zizmor_config`` that lives outside the repo."""
        zizmor_config = (config or {}).get("zizmor_config")
        if zizmor_config and Path(zizmor_config).is_absolute():
            return [(str(zizmor_config), _MOUNTED_ZIZMOR_CONFIG)]
        return []

    def scan(self, path: str, config: dict | None = None) -> ScanResult:
        """Run zizmor and actionlint against the given path.

        Config keys (passed via ``ScannerConfig.extra``):
          persona       – zizmor audit strictness (regular | pedantic | auditor)
          zizmor_config – path to a zizmor configuration file
          run_actionlint – "true"/"false" to enable/disable actionlint
          github_token  – token for zizmor online audits; or github_token_env, or $GITHUB_TOKEN
        """
        config = config or {}
        all_findings: list[Finding] = []
        metadata: dict = {}
        phases: list[PhaseResult] = []
        run_actionlint = str(config.get("run_actionlint", "true")).lower() != "false"

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)

            # Run zizmor if available
            if shutil.which("zizmor") is not None:
                zizmor_output = tmp_path / "zizmor-results.json"
                zizmor_findings, zizmor_meta = self._run_zizmor(
                    path, zizmor_output, config,
                )
                all_findings.extend(zizmor_findings)
                metadata["zizmor"] = zizmor_meta
                reason = _zizmor_failure(Path(path) / ".github", zizmor_meta)
                phases.append(_phase("zizmor", reason))

            # Run actionlint if available and enabled
            if run_actionlint and shutil.which("actionlint") is not None:
                actionlint_output = tmp_path / "actionlint-results.json"
                actionlint_findings, actionlint_meta = self._run_actionlint(
                    path, actionlint_output
                )
                all_findings.extend(actionlint_findings)
                metadata["actionlint"] = actionlint_meta
                phases.append(_phase("actionlint", _actionlint_failure(actionlint_meta)))

            if not metadata:
                metadata["error"] = (
                    "Neither zizmor nor actionlint is installed"
                )

        return ScanResult(
            scanner=self.name,
            findings=all_findings,
            metadata=metadata,
            phase_results=phases or None,
        )

    def is_available(self) -> bool:
        """Check if at least one of zizmor or actionlint is installed."""
        return (
            shutil.which("zizmor") is not None
            or shutil.which("actionlint") is not None
        )

    def install_command(self) -> str | None:
        """Return install commands for zizmor and actionlint."""
        return (
            "cargo install zizmor && go install "
            "github.com/rhysd/actionlint/cmd/actionlint@latest"
        )

    def tool_version(self) -> str | None:
        """Return the installed zizmor version, or None if not available.

        Reports the zizmor version since it is the primary tool in this
        scanner. Actionlint is a secondary companion tool.
        """
        if shutil.which("zizmor") is None:
            return None
        return parse_tool_version(["zizmor", "--version"], r"^zizmor (\S+)")

    def parse_results(self, raw_output_path: Path) -> list[Finding]:
        """Parse combined results. Detects format automatically.

        For explicit parsing, use parse_zizmor_results or
        parse_actionlint_results directly.
        """
        text = raw_output_path.read_text(encoding="utf-8", errors="replace").strip()
        # Empty / whitespace-only output is the "no findings" case for
        # both sub-tools (zizmor with a clean workflow set, actionlint
        # short-circuited because no workflows exist). Without this
        # guard ``json.loads('')`` raises ``Expecting value: line 1
        # column 1`` and the engine surfaces it as a misleading
        # "parser couldn't interpret it" warning when the scanner
        # actually ran cleanly.
        if not text:
            return []
        data = json.loads(text)

        # SARIF format (zizmor)
        if "$schema" in data or "runs" in data:
            return self.parse_zizmor_results(raw_output_path)

        # JSON array (actionlint)
        if isinstance(data, list):
            return self.parse_actionlint_results(raw_output_path)

        return []

    def parse_zizmor_results(self, raw_output_path: Path) -> list[Finding]:
        """Parse zizmor SARIF output into findings."""
        text = raw_output_path.read_text(encoding="utf-8", errors="replace").strip()
        if not text:
            return []
        data = json.loads(text)
        findings: list[Finding] = []

        for run in data.get("runs", []):
            rules_by_id = self._build_rules_map(run)
            results = run.get("results", [])

            for result in results:
                finding = self._parse_zizmor_finding(result, rules_by_id)
                findings.append(finding)

        return findings

    def parse_actionlint_results(
        self, raw_output_path: Path
    ) -> list[Finding]:
        """Parse actionlint JSON output into findings."""
        text = raw_output_path.read_text(encoding="utf-8", errors="replace").strip()
        if not text:
            return []
        data = json.loads(text)
        if not isinstance(data, list):
            return []

        return [self._parse_actionlint_finding(item) for item in data]

    def _run_zizmor(
        self, path: str, output_file: Path, config: dict | None = None,
    ) -> tuple[list[Finding], dict]:
        """Execute zizmor and return findings plus run metadata.

        Respects config keys ``persona``, ``zizmor_config``, and
        ``github_token`` (also honoured via the ``GITHUB_TOKEN`` env var).
        """
        config = config or {}
        github_dir = Path(path) / ".github"
        cmd = [
            "zizmor",
            "--format", "sarif",
        ]

        persona = config.get("persona")
        if persona:
            cmd.extend(["--persona", persona])

        zizmor_config = config.get("zizmor_config")
        if zizmor_config and Path(zizmor_config).is_file():
            cmd.extend(["--config", zizmor_config])

        cmd.append(str(github_dir))

        # Pass GITHUB_TOKEN through to zizmor for online audits
        env = None
        github_token = resolve_secret(config, "github_token") or os.environ.get("GITHUB_TOKEN")
        if github_token:
            env = {**os.environ, "GITHUB_TOKEN": github_token}

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            env=env,
        )

        if result.stdout.strip():
            output_file.write_text(result.stdout)

        meta = {"returncode": result.returncode}

        if not output_file.exists():
            meta["error"] = result.stderr.strip() or "No output produced"
            return [], meta

        findings = self.parse_zizmor_results(output_file)
        return findings, meta

    def _run_actionlint(
        self, path: str, output_file: Path
    ) -> tuple[list[Finding], dict]:
        """Execute actionlint and return findings plus run metadata."""
        workflows_dir = Path(path) / ".github" / "workflows"
        # actionlint takes files, not a directory (a directory is a fatal error).
        # Run it from the repo root so it reports repo-relative paths.
        workflow_files = sorted(
            str(f.relative_to(path))
            for pattern in ("*.yml", "*.yaml") for f in workflows_dir.glob(pattern)
        )
        if not workflow_files:
            return [], {"returncode": 0, "info": "No workflows found"}
        cmd = [
            "actionlint",
            "-format", "{{json .}}",
            *workflow_files,
        ]

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            cwd=path,
        )

        output_text = result.stdout.strip()
        meta = {"returncode": result.returncode}

        if not output_text:
            if result.returncode == 0:
                meta["info"] = "No findings"
            else:
                meta["error"] = result.stderr.strip() or "No output produced"
            return [], meta

        output_file.write_text(output_text)  # ``{{json .}}`` is already an array

        try:
            findings = self.parse_actionlint_results(output_file)
        except ValueError:
            findings = []
        if not findings and result.returncode == 1:
            # Exit 1 means problems were found; none parsed is not a clean run.
            meta["error"] = "actionlint exited 1 but no problems could be parsed"
        return findings, meta

    def _build_rules_map(self, run: dict) -> dict[str, dict]:
        """Build a rule-id to rule-properties map from a SARIF run."""
        driver = run.get("tool", {}).get("driver", {})
        rules = driver.get("rules", [])
        return {rule["id"]: rule for rule in rules if "id" in rule}

    def _parse_zizmor_finding(
        self, result: dict, rules_by_id: dict
    ) -> Finding:
        """Convert a single zizmor SARIF result into a Finding."""
        rule_id = result.get("ruleId", "UNKNOWN")
        rule = rules_by_id.get(rule_id, {})
        properties = rule.get("properties", {})

        score_str = properties.get("security-severity", "0")
        try:
            score = float(score_str)
        except (ValueError, TypeError):
            score = 0.0

        severity = _severity_from_score(score)
        message = result.get("message", {}).get("text", "")
        location = self._extract_sarif_location(result)

        return Finding(
            id=rule_id,
            severity=severity,
            title=rule.get("shortDescription", {}).get("text", rule_id),
            description=message,
            location=location,
            scanner=self.name,
            metadata={
                "tool": "zizmor",
                "security_severity": score,
                "level": result.get("level", ""),
            },
        )

    def _extract_sarif_location(self, result: dict) -> str | None:
        """Extract file:line location from a SARIF result."""
        locations = result.get("locations", [])
        if not locations:
            return None

        physical = locations[0].get("physicalLocation", {})
        artifact = physical.get("artifactLocation", {})
        uri = artifact.get("uri", "")
        region = physical.get("region", {})
        line = region.get("startLine", 0)

        if uri:
            return f"{uri}:{line}" if line else uri
        return None

    def _parse_actionlint_finding(self, item: dict) -> Finding:
        """Convert a single actionlint result into a Finding."""
        filepath = item.get("filepath", "")
        line = item.get("line", 0)
        location = f"{filepath}:{line}" if filepath else None

        return Finding(
            id=f"actionlint-{item.get('kind', 'unknown')}",
            severity=Severity.LOW,
            title=item.get("message", ""),
            description=item.get("message", ""),
            location=location,
            scanner=self.name,
            metadata={
                "tool": "actionlint",
                "kind": item.get("kind", ""),
                "column": item.get("column", 0),
            },
        )


# Where an absolute ``zizmor_config`` is mounted inside the container.
_MOUNTED_ZIZMOR_CONFIG = "/argus-config/zizmor.yml"


def _container_zizmor_config(zizmor_config: str) -> str:
    """Container path for ``zizmor_config``: mounted file or under /workspace."""
    if Path(zizmor_config).is_absolute():
        return _MOUNTED_ZIZMOR_CONFIG
    return workspace_file("/workspace", str(zizmor_config))

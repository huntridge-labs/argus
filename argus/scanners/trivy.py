"""Trivy standalone scanner — SBOM-input vulnerability scanning.

Separate from ``trivy-iac`` (Terraform/K8s misconfig scanning) and from
the container scanner's bundled Trivy invocation. This module is the
standalone SBOM-mode wrapper that ``argus scan --sbom`` uses; filesystem
and image-based Trivy invocations remain the container scanner's job.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from argus.containers import get_image
from argus.core.models import Finding, ScanResult, Severity
from argus.core.scanner_template import workspace_file
from argus.core.version import parse_tool_version

from argus.core.sbom_coverage import trivy_coverage
from argus.scanners._vuln_parsers import parse_trivy_report, trivy_db_built


class TrivyScanner:
    """Run Trivy against a CycloneDX/SPDX SBOM."""

    name = "trivy"
    description = "Vulnerability scanner — consumes CycloneDX/SPDX SBOMs"
    category = "sca"
    languages = ["all"]
    container_image = get_image("trivy")
    supports_sbom = True
    supports_vex = True

    def container_args(self, config: dict | None = None) -> list[str]:
        """Container args for ``aquasec/trivy``.

        Trivy's image uses ``trivy`` as entrypoint; return only the
        subcommand + flags. SBOM is mounted at ``sbom_mount_path``
        (engine-set; defaults to ``/workspace/<sbom_filename>``).
        """
        from argus.core.vex import vex_cli_flags

        config = config or {}
        sbom_path = config.get("sbom_path")
        if not sbom_path:
            from argus.core.engine import ScannerPreconditionError
            raise ScannerPreconditionError(
                "trivy scanner requires sbom_path (run via `argus scan --sbom <path>`)"
            )
        mount = config.get("sbom_mount_path") or f"/workspace/{Path(sbom_path).name}"
        return [
            "sbom",
            "--format", "json",
            "--output", "/output/results.json",
            *vex_cli_flags(config, in_container=True),
            *_native_file_flags(config, "/workspace"),
            mount,
        ]

    def container_mounts(self, config: dict | None = None) -> list[tuple[str, str]]:
        """Bind-mount any configured OpenVEX documents into the trivy container.

        The engine adds ``-v`` / ``:ro`` around each ``(host, container)`` pair.
        """
        from argus.core.vex import vex_container_mounts

        return vex_container_mounts(config)

    def scan(self, path: str, config: dict | None = None) -> ScanResult:
        """Run trivy against the SBOM given via ``config['sbom_path']``."""
        config = config or {}
        sbom_path = config.get("sbom_path")
        if not sbom_path:
            # Issue #168-I — see grype.scan() for the rationale; raise
            # so the engine treats this as a real "didn't run" failure
            # rather than recording a silently-passed clean result.
            from argus.core.engine import ScannerPreconditionError
            raise ScannerPreconditionError(
                "trivy scanner requires sbom_path (run via `argus scan --sbom <path>`)"
            )

        from argus.core.vex import vex_cli_flags

        with tempfile.TemporaryDirectory() as tmp_dir:
            output_file = Path(tmp_dir) / "trivy-results.json"
            cmd = [
                "trivy", "sbom",
                "--format", "json",
                "--output", str(output_file),
                *vex_cli_flags(config, in_container=False),
                *_native_file_flags(config, path),
                str(sbom_path),
            ]
            result = subprocess.run(cmd, capture_output=True, text=True)
            if not output_file.exists():
                error = result.stderr.strip() or "trivy produced no output"
                return ScanResult(
                    scanner=self.name,
                    metadata={
                        "execution_failed": True,
                        "execution_failure_reason": error[:400],
                        "error": error,
                        "returncode": result.returncode,
                    },
                )
            findings, extra = _split_parsed(self.parse_results(output_file))
            return ScanResult(
                scanner=self.name,
                findings=findings,
                metadata={
                    "returncode": result.returncode,
                    "sbom_path": str(sbom_path),
                    **extra,
                },
            )

    def is_available(self) -> bool:
        return shutil.which("trivy") is not None

    def install_command(self) -> str | None:
        return (
            "curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/"
            "main/contrib/install.sh | sh -s -- -b /usr/local/bin"
        )

    def tool_version(self) -> str | None:
        if not self.is_available():
            return None
        return parse_tool_version(["trivy", "--version"], r"^Version: (\S+)")

    def parse_results(self, raw_output_path: Path) -> list[Finding] | tuple[list[Finding], dict]:
        """Parse Trivy JSON output into ``(findings, coverage)``.

        ``coverage`` says whether trivy evaluated the SBOM's OS packages
        (see ``argus.core.sbom_coverage``); the engine merges it into
        ``ScanResult.metadata`` for the coverage guard. Unreadable output
        returns a plain empty list.
        """
        try:
            data = json.loads(Path(raw_output_path).read_text(encoding="utf-8", errors="replace"))
        except (json.JSONDecodeError, OSError):
            return []
        if not isinstance(data, dict):
            return []
        findings = parse_trivy_report(data, scanner_name=self.name, db_built=trivy_db_built())
        return findings, trivy_coverage(data)


def _split_parsed(parsed) -> tuple[list[Finding], dict]:
    """Unpack parse_results' ``list`` or ``(list, dict)`` return."""
    if isinstance(parsed, tuple):
        return parsed[0], parsed[1]
    return parsed, {}


def _native_file_flags(config: dict, workspace: str) -> list[str]:
    """``--config`` / ``--ignorefile`` for a resolved trivy.yaml / .trivyignore.

    Trivy only checks its working directory for these, and the official
    image runs from ``/``, so a file at the scan root is never found
    without the flag.
    """
    flags: list[str] = []
    if config.get("config_file"):
        flags.extend(["--config", workspace_file(workspace, config["config_file"])])
    if config.get("ignore_file"):
        flags.extend(["--ignorefile", workspace_file(workspace, config["ignore_file"])])
    return flags

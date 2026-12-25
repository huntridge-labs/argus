"""Core data models for Argus scan results."""

import functools
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Literal, Optional
from pathlib import Path


# Severity ordering: higher index = more severe
_SEVERITY_ORDER = {
    "unknown": 0,
    "info": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "critical": 5,
}

_SEVERITY_ALIASES = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "moderate": "medium",
    "low": "low",
    "info": "info",
    "informational": "info",
    "error": "high",
    "warning": "medium",
    "note": "low",
    "unknown": "unknown",
}


@functools.total_ordering
class Severity(Enum):
    """Security finding severity levels with comparison support."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"

    @classmethod
    def from_string(cls, value: str) -> "Severity":
        """Parse severity from various scanner formats.

        Handles: CRITICAL, Critical, critical, ERROR, WARNING,
        moderate, informational, note, etc.
        """
        normalized = _SEVERITY_ALIASES.get(value.lower().strip())
        if normalized is None:
            return cls.UNKNOWN
        return cls(normalized)

    @property
    def _order(self) -> int:
        return _SEVERITY_ORDER[self.value]

    def __lt__(self, other: "Severity") -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self._order < other._order


@dataclass(frozen=True)
class Finding:
    """A single security finding from a scanner.

    Defence-in-depth on secret leakage: the constructor runs every
    text field through ``argus.core.redact.redact_finding_text``
    so any high-confidence-prefix secret a scanner forgot to redact
    (a new GitHub PAT pattern, a Slack token in a description, a
    JWT in metadata) gets replaced before the Finding can flow to
    reporters / the MCP server / log files. See ADR-022 in
    ``.ai/decisions.yaml`` for the full layering rationale.
    """

    id: str
    severity: Severity
    title: str
    description: str = ""
    location: Optional[str] = None
    cwe: Optional[str] = None
    cve: Optional[str] = None
    scanner: str = ""
    metadata: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Frozen dataclass — fields can only be set via
        # ``object.__setattr__``. Run the second-pass redactor and
        # patch the text fields in place.
        from argus.core.redact import redact_finding_text
        title, description, metadata = redact_finding_text(
            self.title, self.description, self.metadata,
        )
        object.__setattr__(self, "title", title)
        object.__setattr__(self, "description", description)
        object.__setattr__(self, "metadata", metadata)

    def to_dict(self) -> dict:
        """Serialize to a plain dictionary."""
        result = asdict(self)
        result["severity"] = self.severity.value
        return result


def _clean_error(text: str) -> str:
    """Tool error text that is safe and short enough for any report.

    Redact before the cap, or a cut token would slip through.
    """
    from argus.core.redact import redact_high_risk_patterns

    return redact_high_risk_patterns(text)[:400]


@dataclass
class PhaseResult:
    """One phase of a multi-phase scanner run.

    Multi-phase scanners (``lint-terraform`` runs ``terraform fmt`` +
    ``terraform validate`` + ``tflint``; ``container`` orchestrates Trivy,
    Grype, and Syft) need to communicate per-phase outcomes so that
    "one phase couldn't run" doesn't get merged with "all phases ran
    and produced no findings" — which is exactly the silent-PASS class
    of bug reported in #169 / #170.

    Status semantics:
      ``ran``     — phase executed cleanly (whether or not it produced findings)
      ``skipped`` — phase intentionally not invoked (e.g. tool not installed,
                    config gated it out)
      ``failed`` — phase couldn't run; the engine treats this as "scanner did
                   not run cleanly" and bumps the parent scanner into the
                   degraded bucket. ``error`` carries the underlying message.
    """

    phase: str
    status: Literal["ran", "skipped", "failed"]
    findings: list[Finding] = field(default_factory=list)
    error: Optional[str] = None

    def __post_init__(self) -> None:
        # Tool stderr: clean it once here so every reporter gets the safe text.
        if self.error:
            self.error = _clean_error(self.error)

    def to_dict(self) -> dict:
        return {
            "phase": self.phase,
            "status": self.status,
            "findings": [f.to_dict() for f in self.findings],
            "error": self.error,
        }


@dataclass
class ScanResult:
    """Results from a single scanner run."""

    scanner: str
    findings: list[Finding] = field(default_factory=list)
    raw_report: Optional[Path] = None
    sarif_report: Optional[Path] = None
    metadata: dict = field(default_factory=dict)
    # Per-phase results for multi-phase scanners. None / empty for
    # single-phase scanners — they don't need to opt in. The engine
    # uses ``partial_failure`` (below) to bucket scanners whose
    # individual phases failed.
    phase_results: Optional[list[PhaseResult]] = None

    @property
    def partial_failure(self) -> bool:
        """True when at least one phase failed but the scanner returned
        some result anyway. Engine folds these into the same
        "did not run cleanly" bucket as ``execution_failed`` scanners
        (issues #169, #170)."""
        if not self.phase_results:
            return False
        return any(p.status == "failed" for p in self.phase_results)

    @property
    def failed_phases(self) -> list[PhaseResult]:
        """List of phases with status=failed. Empty when not partial."""
        return [p for p in (self.phase_results or []) if p.status == "failed"]

    @property
    def incomplete(self) -> bool:
        """True when the scanner ran but skipped part of its input.

        Set by the SBOM-mode coverage guard (``argus.core.sbom_coverage``)
        when a matcher didn't evaluate the SBOM's OS packages. Its zero
        findings for those packages don't mean clean, so an incomplete
        result is never a pass (issue #492, ADR-492).
        """
        return bool(self.metadata.get("incomplete"))

    @property
    def run_errors(self) -> list[str]:
        """Why the scanner, or part of it, did not run. Empty when it ran."""
        md = self.metadata
        errors: list[str] = []
        if md.get("build_success") is False:
            errors.append("the image did not build")
        if md.get("execution_failed"):
            errors.append(str(
                md.get("execution_failure_reason") or md.get("error") or "no reason recorded"
            ))
        elif isinstance(md.get("scanner_errors"), dict):
            # `argus scan container` rows: one entry per tool that failed.
            errors.extend(f"{tool}: {why}" for tool, why in md["scanner_errors"].items())
        if md.get("scan_error"):
            errors.append(str(md["scan_error"]))
        errors.extend(
            f"phase '{p.phase}' failed: {p.error or 'no reason recorded'}"
            for p in self.failed_phases
        )
        return [_clean_error(e) for e in errors]

    @property
    def parse_error(self) -> Optional[str]:
        """Why the scanner's output could not be read, or None."""
        if not self.metadata.get("parse_failed"):
            return None
        return _clean_error(
            str(self.metadata.get("parse_failure_reason") or "no reason recorded")
        )

    @property
    def failure_reasons(self) -> list[str]:
        """Every reason this result can't be read as the whole picture."""
        reasons = self.run_errors
        if self.parse_error:
            reasons.append(f"output could not be read: {self.parse_error}")
        if self.incomplete:
            reasons.append(
                _clean_error(str(self.metadata.get("incomplete_reason") or "scan incomplete"))
            )
        return reasons

    @property
    def critical_count(self) -> int:
        return self._count_severity(Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return self._count_severity(Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return self._count_severity(Severity.MEDIUM)

    @property
    def low_count(self) -> int:
        return self._count_severity(Severity.LOW)

    @property
    def info_count(self) -> int:
        return self._count_severity(Severity.INFO)

    @property
    def total_count(self) -> int:
        return len(self.findings)

    def _count_severity(self, severity: Severity) -> int:
        return sum(1 for f in self.findings if f.severity == severity)

    def to_dict(self) -> dict:
        """Serialize to a plain dictionary."""
        out = {
            "scanner": self.scanner,
            "findings": [f.to_dict() for f in self.findings],
            "raw_report": str(self.raw_report) if self.raw_report else None,
            "sarif_report": str(self.sarif_report) if self.sarif_report else None,
            "metadata": self.metadata,
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "low_count": self.low_count,
            "info_count": self.info_count,
            "total_count": self.total_count,
        }
        # Only emit ``phase_results`` for multi-phase scanners that
        # opted in. Keeps the JSON stable for single-phase scanners.
        if self.phase_results:
            out["phase_results"] = [p.to_dict() for p in self.phase_results]
            out["partial_failure"] = self.partial_failure
        # Same idea: only incomplete results carry the top-level flag.
        if self.incomplete:
            out["incomplete"] = True
        return out

    @classmethod
    def from_dict(cls, data: dict) -> "ScanResult":
        """Reconstruct a ScanResult from a to_dict() output."""
        findings = [
            Finding(
                id=f.get("id", ""),
                severity=Severity.from_string(f.get("severity", "unknown")),
                title=f.get("title", ""),
                description=f.get("description", ""),
                location=f.get("location"),
                cwe=f.get("cwe"),
                cve=f.get("cve"),
                scanner=f.get("scanner", ""),
                metadata=f.get("metadata", {}),
            )
            for f in data.get("findings", [])
        ]
        phase_results = None
        raw_phases = data.get("phase_results")
        if raw_phases:
            phase_results = [
                PhaseResult(
                    phase=p.get("phase", ""),
                    status=p.get("status", "failed"),
                    findings=[
                        Finding(
                            id=f.get("id", ""),
                            severity=Severity.from_string(f.get("severity", "unknown")),
                            title=f.get("title", ""),
                            description=f.get("description", ""),
                            location=f.get("location"),
                            cwe=f.get("cwe"),
                            cve=f.get("cve"),
                            scanner=f.get("scanner", ""),
                            metadata=f.get("metadata", {}),
                        )
                        for f in p.get("findings", [])
                    ],
                    error=p.get("error"),
                )
                for p in raw_phases
            ]
        return cls(
            scanner=data.get("scanner", ""),
            findings=findings,
            metadata=data.get("metadata") or {},
            phase_results=phase_results,
        )


@dataclass(frozen=True)
class ScanContext:
    """Where + when a scan was actually executed.

    Captured at scan-construction time and serialized into
    ``argus-results.json`` so downstream consumers (especially the
    viewers and the MCP layer) can map scanner-emitted paths back to
    repo-relative paths and construct accurate remote URLs.

    The three fields:

    cwd
        Absolute path of the directory the scan was launched from.
        On a developer laptop this is the project root; in a
        container CI job it's typically a mount point like
        ``/workspace/argus``. The viewer subtracts this prefix
        from absolute file:line locations before treating them as
        repo-relative.

    repo_root
        Absolute path returned by ``git rev-parse --show-toplevel``
        if the cwd is inside a git working tree, else empty.
        Usually identical to ``cwd``; differs when the scan was
        launched from a subdir (e.g. ``argus scan`` invoked from
        ``src/`` rather than the repo root). The viewer prefers
        ``repo_root`` over ``cwd`` for prefix-stripping when both
        are set.

    commit_sha
        Output of ``git rev-parse HEAD`` at scan time. Used by the
        viewer to construct remote blob URLs that point at the
        commit the scan actually saw — not whatever HEAD happens
        to be when the viewer runs. Empty when the cwd isn't a git
        working tree.

    All three fields are best-effort: any subprocess that fails
    leaves the field empty rather than raising. The capture path
    is wrapped in a try/except so a non-git cwd, an air-gapped
    runner, or a missing ``git`` binary never fails the scan.
    """

    cwd: str = ""
    repo_root: str = ""
    commit_sha: str = ""

    def to_dict(self) -> dict:
        return {
            "cwd": self.cwd,
            "repo_root": self.repo_root,
            "commit_sha": self.commit_sha,
        }

    @classmethod
    def from_dict(cls, data: dict | None) -> "ScanContext":
        if not isinstance(data, dict):
            return cls()
        return cls(
            cwd=str(data.get("cwd", "")),
            repo_root=str(data.get("repo_root", "")),
            commit_sha=str(data.get("commit_sha", "")),
        )

    @classmethod
    def capture(cls, cwd: str | None = None) -> "ScanContext":
        """Capture scan context from the given cwd (defaults to os.getcwd).

        Best-effort: errors during git introspection leave the
        corresponding field empty. Never raises.
        """
        import os
        import shutil
        import subprocess

        cwd_str = str(cwd) if cwd else os.getcwd()
        repo_root = ""
        commit_sha = ""

        if shutil.which("git"):
            try:
                result = subprocess.run(
                    ["git", "-C", cwd_str, "rev-parse", "--show-toplevel"],
                    capture_output=True, text=True, check=False, timeout=5,
                )
                if result.returncode == 0:
                    repo_root = result.stdout.strip()
            except (OSError, subprocess.SubprocessError):
                pass
            try:
                result = subprocess.run(
                    ["git", "-C", cwd_str, "rev-parse", "HEAD"],
                    capture_output=True, text=True, check=False, timeout=5,
                )
                if result.returncode == 0:
                    commit_sha = result.stdout.strip()
            except (OSError, subprocess.SubprocessError):
                pass

        return cls(cwd=cwd_str, repo_root=repo_root, commit_sha=commit_sha)


@dataclass
class ScanSummary:
    """Aggregated results across multiple scanner runs."""

    results: list[ScanResult] = field(default_factory=list)
    severity_threshold: Optional[Severity] = None
    # Per-scanner thresholds from ``scanners.<name>.severity_threshold``
    # (ADR-628). A scanner listed here is judged by its own threshold
    # instead of ``severity_threshold``; None means it never fails the scan.
    scanner_thresholds: dict[str, Optional[Severity]] = field(default_factory=dict)
    # Scan-time context — where the scan ran + what commit it saw.
    # Populated by the engine at ScanSummary construction; None when
    # a ScanSummary is built outside the engine (e.g. tests, the diff
    # viewer reading two files into memory) so the viewer can fall
    # back to its existing heuristic resolution.
    scan_context: Optional[ScanContext] = None
    # True when the user passed --fail-on-scanner-error (or
    # ``reporting.fail_on_scanner_error: true`` in argus.yml). Set by
    # the CLI dispatcher before any reporter runs; lets reporters
    # suppress "pass --fail-on-scanner-error to fail the scan when
    # this happens" advice when the flag is already on (issue #168-D).
    fail_on_scanner_error_set: bool = False
    # Scanner-toolchain provenance (issue #240): which scanner container
    # images (+ digests) produced this scan and their supply-chain
    # verification status, so a consumer can tell genuine published tooling
    # from a rebuilt/modified local image. Populated by the engine from the
    # per-image verify results; None when built outside the engine or when no
    # container image was pulled (e.g. an all-local-binary run).
    toolchain: Optional[dict] = None
    # Installed Argus add-on packages (issue: whole-picture provenance): the
    # third-party/commercial extensions present when this scan ran, discovered
    # generically from the plugin entry-point groups (see argus.core.addons).
    # Each entry is {"name", "version", "groups"}. None when built outside the
    # engine or when no add-ons are installed (an OSS-only run).
    addons: Optional[list] = None

    @property
    def critical_count(self) -> int:
        return sum(r.critical_count for r in self.results)

    @property
    def high_count(self) -> int:
        return sum(r.high_count for r in self.results)

    @property
    def medium_count(self) -> int:
        return sum(r.medium_count for r in self.results)

    @property
    def low_count(self) -> int:
        return sum(r.low_count for r in self.results)

    @property
    def info_count(self) -> int:
        return sum(r.info_count for r in self.results)

    @property
    def total_count(self) -> int:
        return sum(r.total_count for r in self.results)

    def threshold_for(self, scanner: str) -> Optional[Severity]:
        """The threshold ``scanner``'s findings are judged by."""
        if scanner in self.scanner_thresholds:
            return self.scanner_thresholds[scanner]
        return self.severity_threshold

    @property
    def failing_scanners(self) -> list[str]:
        """Scanners with a finding at or above their threshold."""
        failing = []
        for r in self.results:
            threshold = self.threshold_for(r.scanner)
            if threshold is not None and any(f.severity >= threshold for f in r.findings):
                failing.append(r.scanner)
        return failing

    @property
    def threshold_passed(self) -> bool:
        """True if no scanner has a finding at or above its threshold."""
        return not self.failing_scanners

    @property
    def incomplete_scanners(self) -> list[str]:
        """Scanners that ran but skipped part of their input (#492)."""
        return [r.scanner for r in self.results if r.incomplete]

    @property
    def failed_scanners(self) -> list[str]:
        """Scanners that did not run cleanly: failed to run, produced
        unparsable output, or had a failed phase. Their findings, if any,
        are not the whole picture. Separate from ``incomplete_scanners``,
        which is the SBOM coverage check."""
        return [r.scanner for r in self.results if r.run_errors or r.parse_error]

    @property
    def complete(self) -> bool:
        return not self.incomplete_scanners

    @property
    def passed(self) -> bool:
        """True when nothing is over the threshold and every scanner
        evaluated its whole input. An incomplete scan never passes,
        whatever its findings (ADR-492). ``threshold_passed`` is the
        threshold check alone."""
        return self.threshold_passed and self.complete

    @property
    def outcome(self) -> Literal["pass", "fail", "incomplete"]:
        """The word people see. ``fail``: findings over the threshold.
        ``incomplete``: a scanner did not run, or skipped part of its
        input. ``pass``: everything ran and nothing is over the threshold.

        ``passed`` stays True when a scanner did not run, because CI jobs
        gate on it. ``outcome`` is the one that never calls that a pass.
        """
        if not self.threshold_passed:
            return "fail"
        if self.incomplete_scanners or self.failed_scanners:
            return "incomplete"
        return "pass"

    def to_dict(self) -> dict:
        """Serialize to a plain dictionary."""
        out: dict = {
            "results": [r.to_dict() for r in self.results],
            "severity_threshold": (
                self.severity_threshold.value
                if self.severity_threshold
                else None
            ),
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "low_count": self.low_count,
            "info_count": self.info_count,
            "total_count": self.total_count,
            "passed": self.passed,
            "outcome": self.outcome,
            "complete": self.complete,
            "incomplete_scanners": self.incomplete_scanners,
            "failed_scanners": self.failed_scanners,
        }
        if self.scanner_thresholds:
            out["scanner_severity_thresholds"] = {
                name: t.value if t else "none"
                for name, t in self.scanner_thresholds.items()
            }
        if self.scan_context is not None:
            out["scan_context"] = self.scan_context.to_dict()
        if self.toolchain is not None:
            out["toolchain"] = self.toolchain
        if self.addons is not None:
            out["addons"] = self.addons
        return out

    @classmethod
    def from_dict(cls, data: dict) -> "ScanSummary":
        """Reconstruct a ScanSummary from a to_dict() output."""
        results = [
            ScanResult.from_dict(r) for r in data.get("results", [])
        ]
        threshold_str = data.get("severity_threshold")
        threshold = Severity.from_string(threshold_str) if threshold_str else None
        # Values Argus didn't write (a hand-edited file) are skipped, so the
        # scanner falls back to the global threshold rather than failing on
        # every finding at UNKNOWN.
        raw_thresholds = data.get("scanner_severity_thresholds")
        if not isinstance(raw_thresholds, dict):
            raw_thresholds = {}
        scanner_thresholds: dict[str, Optional[Severity]] = {}
        for name, value in raw_thresholds.items():
            if not isinstance(value, str):
                continue
            if value.strip().lower() == "none":
                scanner_thresholds[name] = None
            elif (parsed := Severity.from_string(value)) is not Severity.UNKNOWN:
                scanner_thresholds[name] = parsed
        scan_context = None
        if "scan_context" in data:
            scan_context = ScanContext.from_dict(data.get("scan_context"))
        return cls(
            results=results,
            severity_threshold=threshold,
            scanner_thresholds=scanner_thresholds,
            scan_context=scan_context,
            toolchain=data.get("toolchain"),
            addons=data.get("addons"),
        )

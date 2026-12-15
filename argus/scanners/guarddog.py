"""GuardDog scanner: malicious-package heuristics for dependency manifests.

GuardDog (Datadog, Apache-2.0) flags **malicious** packages: install-time code
execution, typosquatting, obfuscation, exfiltration and suspicious metadata.
That is a different signal from the CVE-based SCA scanners (osv, grype, trivy),
which only catch a bad package once an advisory exists.

This scanner is **opt-in** (``argus init`` never enables it) because it
downloads and scans every dependency, so it is slow and needs the network.

Execution model: like Checkov, the official ``ghcr.io/datadog/guarddog`` image
is the fallback when no local ``guarddog`` binary exists. GuardDog's ``verify``
takes one manifest at a time, so inside the container a small stdlib-only
runner (the source of :func:`_run_manifests`, shared with the local path)
walks ``/workspace``, calls ``guarddog <ecosystem> verify`` per manifest and
writes the combined runs to ``/output/results.json``.

Secrets handling: GuardDog's source matches carry a ``code`` / ``threat_code``
excerpt of the flagged package. Those excerpts, and the free-text values of
metadata rules, are **never** copied into a ``Finding``. Only the rule id, the
rule's own description, the package, its version and in-package file:line
locations are surfaced.
"""

from __future__ import annotations

import inspect
import json
import shutil
from pathlib import Path

from argus.containers import get_image
from argus.core.models import Finding, ScanResult, Severity
from argus.core.scanner_template import ScanPaths, id_list
from argus.core.version import parse_tool_version

# Manifest filename -> GuardDog ecosystem keyword.
_MANIFESTS: dict[str, str] = {
    "requirements.txt": "pypi",
    "package.json": "npm",
    "go.mod": "go",
    "Gemfile.lock": "rubygems",
}

# Directories never worth walking for manifests (vendored / build output).
_SKIP_DIRS: list[str] = [
    ".git", "node_modules", "vendor", ".venv", "venv", "__pycache__",
    "dist", "build", ".tox", ".mypy_cache", "site-packages",
]

# Seconds allowed per manifest (every dependency is downloaded and scanned).
_MANIFEST_TIMEOUT = 900

# Rules named ``capability-*`` only say a package *can* read files or open
# sockets, which nearly every package does. They are not findings.
_CAPABILITY_PREFIX = "capability-"

_DEFAULT_SEVERITY = Severity.MEDIUM
_MAX_LOCATIONS = 5
_CONTAINER_WORKSPACE = "/workspace"
_CONTAINER_OUTPUT = "/output/results.json"


def _run_manifests(root, manifests, skip_dirs, rules, exclude_rules, timeout, exclude=()):
    """Run ``guarddog <eco> verify`` for each manifest under ``root``.

    Stdlib only and free of module globals: the container path ships this
    function's source to ``python -c`` inside the GuardDog image, where Argus
    is not installed. Returns one dict per manifest with ``ecosystem``,
    ``manifest`` (relative to root), ``data`` (GuardDog JSON), ``error`` and
    ``lines`` (dependency name -> its 1-based line in the manifest).

    ``exclude`` holds the ``config["exclude"]`` globs. A matching manifest is
    skipped before any dependency is downloaded; the engine's own exclusion
    filter still runs on the findings afterwards.
    """
    import json
    import re
    import subprocess
    from fnmatch import fnmatch
    from pathlib import Path

    # Segment-aware like argus.core.exclusions: ``*`` never crosses ``/``
    # and ``**`` spans whole segments, so this skips no manifest the
    # engine's filter would keep.
    def segments_match(pat, segs):
        if not pat:
            return not segs
        if pat[0] == "**":
            return any(segments_match(pat[1:], segs[i:]) for i in range(len(segs) + 1))
        return bool(segs) and fnmatch(segs[0], pat[0]) and segments_match(pat[1:], segs[1:])

    def excluded(rel):
        segs = list(rel.parts)
        for pat in exclude:
            pat_segs = [s for s in pat.split("/") if s]
            if any(fnmatch(part, pat) for part in segs) or (pat_segs and any(
                segments_match(pat_segs, segs[i:]) for i in range(len(segs))
            )):
                return True
        return False

    # Match the line that declares the dependency, never a script, comment
    # or another package's sub-dependency that happens to mention it.
    def declaration(filename, dep):
        exact = re.escape(dep)
        if filename == "requirements.txt":
            # PEP 503: -, _ and . are interchangeable in Python names.
            name = r"[-_.]".join(re.escape(p) for p in re.split(r"[-_.]", dep))
            return re.compile(r"^\s*" + name + r"(?![\w.-])", re.IGNORECASE)
        if filename == "package.json":
            return re.compile(r'"' + exact + r'"\s*:')
        if filename == "Gemfile.lock":
            return re.compile(r"^    " + exact + r" \(")
        return re.compile(r"(?<![\w.@/-])" + exact + r"(?![\w-])")

    dep_block = re.compile(
        r'^\s*"(?:dependencies|devDependencies|optionalDependencies|peerDependencies)"\s*:\s*\{'
    )

    def brace_depth_change(line):
        depth, in_string, escaped = 0, False, False
        for char in line:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = in_string
            elif char == '"':
                in_string = not in_string
            elif not in_string and char in "{}":
                depth += 1 if char == "{" else -1
        return depth

    # In package.json a script or top-level config key can share a package's
    # name ("prettier": "prettier --write .", "jest": {...}), so search the
    # dependency blocks first and the whole file only as a fallback.
    def search_order(filename, text):
        numbered = list(enumerate(text, start=1))
        if filename != "package.json":
            return numbered
        in_blocks, depth = [], 0
        for number, line in numbered:
            if depth > 0:
                depth += brace_depth_change(line)
                if depth > 0:
                    in_blocks.append((number, line))
            elif dep_block.search(line):
                depth = brace_depth_change(line)
        return in_blocks + numbered

    def dependency_lines(manifest, data):
        text = manifest.read_text(encoding="utf-8", errors="replace").splitlines()
        ordered = search_order(manifest.name, text)
        lines = {}
        for entry in data if isinstance(data, list) else []:
            dep = entry.get("dependency") if isinstance(entry, dict) else None
            if not isinstance(dep, str) or not dep or dep in lines:
                continue
            pattern = declaration(manifest.name, dep)
            for number, line in ordered:
                if pattern.search(line):
                    lines[dep] = number
                    break
        return lines

    base = Path(root)
    if base.is_file():
        candidates, base = [base], base.parent
    else:
        candidates = sorted(base.rglob("*"))
    runs = []
    for candidate in candidates:
        if candidate.name not in manifests:
            continue
        rel = candidate.relative_to(base)
        if any(part in skip_dirs for part in rel.parts) or excluded(rel):
            continue
        ecosystem = manifests[candidate.name]
        cmd = ["guarddog", ecosystem, "verify", str(candidate), "--output-format=json"]
        for rule in rules:
            cmd += ["--rules", rule]
        for rule in exclude_rules:
            cmd += ["--exclude-rules", rule]
        run = {"ecosystem": ecosystem, "manifest": rel.as_posix(), "data": None, "error": None,
               "lines": {}}
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            if not proc.stdout.strip():
                run["error"] = proc.stderr.strip()[-400:] or "guarddog produced no output"
            else:
                run["data"] = json.loads(proc.stdout)
                run["lines"] = dependency_lines(candidate, run["data"])
        except subprocess.TimeoutExpired:
            run["error"] = f"guarddog timed out after {timeout}s"
        except FileNotFoundError:
            run["error"] = "guarddog binary not found"
        except ValueError as exc:
            run["error"] = f"guarddog output JSON parse error: {exc}"
        runs.append(run)
    return runs


class GuardDogScanner:
    """Run GuardDog against dependency manifests to flag malicious packages."""

    name = "guarddog"
    description = "Malicious-package heuristics (typosquat, install hooks, obfuscation) for pip, npm, go and rubygems"
    category = "supply-chain"
    languages = ["python", "javascript", "go", "ruby"]
    container_image = get_image("guarddog")
    # The image's ENTRYPOINT is ``guarddog``, but the runner needs a Python
    # interpreter to loop over manifests, so the entrypoint is overridden.
    # The engine drops argv[0] for entrypoint-based images.
    container_entrypoint = "python"
    supports_sbom = False
    supports_vex = False

    def scan(self, path: str, config: dict | None = None) -> ScanResult:
        """Run the locally installed ``guarddog`` (the engine uses the image otherwise)."""
        config = config or {}
        rules, exclude_rules = _rule_lists(config)
        runs = _run_manifests(
            path, _MANIFESTS, _SKIP_DIRS, rules, exclude_rules, _MANIFEST_TIMEOUT,
            id_list(config.get("exclude")),
        )
        findings, metadata = self.parse_runs(runs)
        return ScanResult(scanner=self.name, findings=findings, metadata=metadata)

    def build_args(self, paths: ScanPaths, config: dict) -> list[str]:
        """Full argv for the container: ``python -c <runner>``.

        GuardDog needs outbound network to download each package. The engine
        runs containers on the default network, so no extra flag is needed.
        """
        rules, exclude_rules = _rule_lists(config)
        exclude = id_list(config.get("exclude"))
        runner = "\n".join([
            inspect.getsource(_run_manifests),
            "import json",
            f"runs = _run_manifests({paths.workspace!r}, {_MANIFESTS!r}, {_SKIP_DIRS!r}, "
            f"{rules!r}, {exclude_rules!r}, {_MANIFEST_TIMEOUT}, {exclude!r})",
            f"with open({paths.output!r}, 'w') as fh:",
            "    json.dump(runs, fh)",
        ])
        return ["python", "-c", runner]

    @staticmethod
    def rule_ids(finding: Finding) -> set[str]:
        """IDs a ``skip_check`` entry may use: ``GUARDDOG-typosquatting`` or ``typosquatting``."""
        return {finding.id, str((finding.metadata or {}).get("rule", ""))} - {""}

    def is_available(self) -> bool:
        return shutil.which("guarddog") is not None

    def install_command(self) -> str | None:
        return "pip install guarddog"

    def tool_version(self) -> str | None:
        if not self.is_available():
            return None
        return parse_tool_version(["guarddog", "--version"], r"(\d+\.\d+\.\d+)")

    def parse_results(self, raw_output_path: Path) -> tuple[list[Finding], dict]:
        """Parse the container runner's ``results.json`` into findings + metadata."""
        text = raw_output_path.read_text(encoding="utf-8", errors="replace").strip()
        runs = json.loads(text) if text else []
        return self.parse_runs(runs)

    def parse_runs(self, runs: list) -> tuple[list[Finding], dict]:
        """Turn per-manifest runs into findings plus scan metadata."""
        if not runs:
            return [], {"note": "no supported dependency manifests found "
                                "(requirements.txt, package.json, go.mod, Gemfile.lock)"}
        findings: list[Finding] = []
        scanned: list[str] = []
        errors: dict[str, str] = {}
        for run in runs:
            ecosystem, manifest = run.get("ecosystem", ""), run.get("manifest", "")
            if run.get("error") or run.get("data") is None:
                errors[manifest] = run.get("error") or "no data"
                continue
            scanned.append(f"{ecosystem}:{manifest}")
            findings.extend(
                self.parse_verify(run["data"], ecosystem, manifest, run.get("lines")),
            )
        metadata: dict = {"manifests_scanned": scanned}
        if errors:
            metadata["errors"] = errors
            if not scanned:
                metadata["execution_failed"] = True
                metadata["execution_failure_reason"] = (
                    f"guarddog failed on every manifest: {next(iter(errors.values()))}"
                )[:400]
        return findings, metadata

    def parse_verify(
        self, data: list, ecosystem: str, manifest: str | Path, lines: dict | None = None,
    ) -> list[Finding]:
        """Convert GuardDog ``verify`` output into Findings.

        ``data`` is a list of ``{"dependency", "version", "result"}`` entries.
        One Finding per (dependency, triggered non-capability rule). Matched
        source excerpts are dropped on purpose (see the module docstring).

        ``location`` is a repo path so exclusions, path rebasing and SARIF all
        work: ``<manifest>:<line>`` of the dependency, so two packages hitting
        the same rule in one manifest stay distinct. It falls back to the bare
        manifest when the line can't be found. Package and version live in
        metadata.
        """
        lines = lines if isinstance(lines, dict) else {}
        findings: list[Finding] = []
        if not isinstance(data, list):
            return findings
        for entry in data:
            if not isinstance(entry, dict):
                continue
            result = entry.get("result") or {}
            dependency = entry.get("dependency", "")
            version = entry.get("version") or ""
            pkg_ref = f"{dependency}@{version}" if version else dependency
            risks = _risks_by_rule(result.get("risks"))
            for rule, matches in (result.get("results") or {}).items():
                count = _match_count(matches)
                if count == 0 or rule.startswith(_CAPABILITY_PREFIX):
                    continue
                rule_risks = risks.get(rule, [])
                findings.append(
                    Finding(
                        id=f"GUARDDOG-{rule}",
                        severity=_worst_severity(rule_risks),
                        title=f"Malicious-package indicator '{rule}' in {pkg_ref}",
                        description=_describe(rule, rule_risks, ecosystem, pkg_ref, count),
                        location=_manifest_location(manifest, lines.get(dependency)),
                        scanner=self.name,
                        metadata={
                            "tool": "guarddog",
                            "ecosystem": ecosystem,
                            "package": dependency,
                            "installed_version": version,
                            "rule": rule,
                            "match_count": count,
                            "manifest": str(manifest),
                            "package_locations": _locations(matches, rule_risks),
                        },
                    )
                )
        return findings


def _manifest_location(manifest: str | Path, line: object) -> str:
    manifest = Path(manifest).as_posix()
    return f"{manifest}:{line}" if isinstance(line, int) and line > 0 else manifest


def _rule_lists(config: dict) -> tuple[list[str], list[str]]:
    return id_list(config.get("rules")), id_list(config.get("exclude_rules"))


def _risks_by_rule(risks) -> dict[str, list[dict]]:
    """Group GuardDog's ``risks`` entries by the threat rule that raised them."""
    grouped: dict[str, list[dict]] = {}
    for risk in risks if isinstance(risks, list) else []:
        if isinstance(risk, dict) and risk.get("threat_rule"):
            grouped.setdefault(risk["threat_rule"], []).append(risk)
    return grouped


def _worst_severity(rule_risks: list[dict]) -> Severity:
    severities = [
        Severity.from_string(str(r.get("severity", ""))) for r in rule_risks
    ]
    known = [s for s in severities if s is not Severity.UNKNOWN]
    if not known:
        return _DEFAULT_SEVERITY
    worst = known[0]
    for severity in known[1:]:
        if worst < severity:
            worst = severity
    return worst


def _describe(rule: str, rule_risks: list[dict], ecosystem: str, pkg_ref: str, count: int) -> str:
    rule_text = next(
        (r["threat_description"] for r in rule_risks if r.get("threat_description")), "",
    )
    lead = f"GuardDog rule '{rule}' flagged {count} location(s) in {ecosystem} package '{pkg_ref}'."
    if rule_text:
        lead += f" {rule_text}."
    return (
        f"{lead} Review the package before trusting it. Matched source excerpts are "
        f"omitted; re-run `guarddog {ecosystem} scan <package>` locally to inspect them."
    )


def _locations(matches, rule_risks: list[dict]) -> list[str]:
    """In-package ``file:line`` locations only (never the code excerpt)."""
    found: list[str] = []
    for match in matches if isinstance(matches, list) else []:
        location = match.get("location") if isinstance(match, dict) else None
        if isinstance(location, str):
            found.append(location)
    for risk in rule_risks:
        if isinstance(risk.get("threat_location"), str):
            found.append(risk["threat_location"])
    return list(dict.fromkeys(found))[:_MAX_LOCATIONS]


def _match_count(matches) -> int:
    """Number of hits for a rule (list/dict -> len, truthy scalar -> 1)."""
    if isinstance(matches, (list, dict)):
        return len(matches)
    return 1 if matches else 0

"""Path exclusion handling — reads ignore files and builds unified exclude set.

Argus automatically respects .gitignore, .dockerignore, and tool-specific
path ignore files (.semgrepignore). Combined with --exclude CLI patterns and
argus.yml config, this produces the exclusion set applied pre-scan and
post-scan.

A ``.dockerignore`` line that matches everything (``*``, ``**``) starts a
keep list. It says what goes into the image, not what to scan, so it is not
an exclusion.

A tool-specific ignore file applies to its own tool only. ``.semgrepignore``
is written for opengrep; a ``**/*.json`` line there must not drop OSV's
package-lock.json findings, and ``tests/`` must not hide bandit's.
"""

import logging
import re
from collections.abc import Callable
from fnmatch import fnmatchcase
from functools import lru_cache
from pathlib import Path

logger = logging.getLogger("argus")

# Ignore files read automatically, in order of precedence. Repo-wide ones
# apply to every scanner.
_IGNORE_FILES = [
    ".gitignore",
    ".dockerignore",
]

# Tool-specific ignore files that list PATHS, and the only scanners they
# apply to. ``.trivyignore`` and ``.gitleaksignore`` are not here on
# purpose: they list rule/CVE IDs and finding fingerprints, which the tools
# apply themselves (see ``tool_config.IGNORE_FILE_RULES``).
_SCANNER_IGNORE_FILES = {
    ".semgrepignore": ("opengrep",),
}

# Paths always excluded (build artifacts, dependencies, caches).
#
# ``argus-results`` is included because repeated scans otherwise
# snowball-detect their own prior raw output (e.g. checkov flagging
# ``argus-results/<ts>/raw/gitleaks/results.json`` for Base64 high
# entropy strings on every subsequent run). Even with raw-output
# persistence flipped off by default, users who opt in with
# ``--keep-raw`` should not see their own forensic artifacts surface
# as findings.
_BUILTIN_EXCLUDES = [
    "node_modules",
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    ".pytest_cache",
    ".mypy_cache",
    "htmlcov",
    "coverage",
    ".eggs",
    "*.egg-info",
    "dist",
    "build",
    "argus-results",
]


def build_exclusion_set(
    scan_path: str = ".",
    cli_excludes: str = "",
    config_excludes: str = "",
    use_defaults: bool = True,
    scanner: str | None = None,
    noted: set[Path] | None = None,
) -> list[str]:
    """Build exclusion patterns from all sources, for one scanner.

    Sources (merged in this order; all are additive unless
    ``use_defaults=False`` suppresses 1 and 2):
      1. Built-in defaults (node_modules, .git, __pycache__, etc.)
      2. Ignore files: .gitignore and .dockerignore for every scanner, plus
         the tool-specific file for ``scanner`` (e.g. .semgrepignore for
         opengrep). ``scanner=None`` gets the repo-wide files only.
      3. argus.yml scanner-level exclude config
      4. --exclude CLI flag

    ``noted`` collects the keep lists already logged, so a run that builds
    one set per scanner mentions each file once.

    Returns a deduplicated list of exclusion patterns.
    """
    patterns: list[str] = list(_BUILTIN_EXCLUDES) if use_defaults else []

    if use_defaults:
        root = Path(scan_path)
        for ignore_file in ignore_files_for(scanner):
            path = root / ignore_file
            if path.is_file():
                file_patterns = _parse_ignore_file(path)
                if ignore_file == ".dockerignore":
                    file_patterns = _without_keep_list(
                        file_patterns, path, noted,
                    )
                if file_patterns:
                    patterns.extend(file_patterns)
                    logger.info(
                        "Loaded %d exclusion pattern(s) from %s",
                        len(file_patterns),
                        ignore_file,
                    )

    # Add config-level excludes
    if config_excludes:
        config_parts = [p.strip() for p in config_excludes.split(",") if p.strip()]
        patterns.extend(config_parts)

    # Add CLI excludes
    if cli_excludes:
        cli_parts = [p.strip() for p in cli_excludes.split(",") if p.strip()]
        patterns.extend(cli_parts)

    # Deduplicate while preserving order
    seen = set()
    unique = []
    for p in patterns:
        if p not in seen:
            seen.add(p)
            unique.append(p)

    return unique


def _matches_everything(pattern: str) -> bool:
    """True for ``*``, ``**``, ``/*``, ``**/*`` and the like."""
    negated, _, _, segments = parse_pattern(pattern)
    return (
        not negated
        and bool(segments)
        and set(segments) <= {"*", "**"}
        and segments.count("*") <= 1
    )


def _without_keep_list(
    patterns: list[str], path: Path, noted: set[Path] | None,
) -> list[str]:
    """``.dockerignore`` patterns minus its match-all lines.

    The ``!`` lines that only took things back from those go too. Left in,
    they would override ``.gitignore`` and the built-in excludes. A ``!``
    line below an ordinary line stays: it may take that one back.
    """
    matches_all = next(filter(_matches_everything, patterns), None)
    if matches_all is None:
        return patterns

    if noted is None or path not in noted:
        logger.info(
            "%s: '%s' matches everything. It lists what goes into the image, "
            "not what to scan, so it excludes nothing here.",
            path, matches_all,
        )
    if noted is not None:
        noted.add(path)

    kept: list[str] = []
    for pattern in patterns:
        if _matches_everything(pattern):
            continue
        if pattern.startswith("!") and all(k.startswith("!") for k in kept):
            continue
        kept.append(pattern)
    return kept


def ignore_files_for(scanner: str | None) -> list[str]:
    """The ignore files that apply to ``scanner``, in precedence order."""
    own = [
        name for name, owners in _SCANNER_IGNORE_FILES.items()
        if scanner is not None and scanner in owners
    ]
    return [*_IGNORE_FILES, *own]


def log_exclusion_set(patterns: list[str]) -> None:
    """Log the full exclusion set for forensic audit trail."""
    if not patterns:
        logger.info("No path exclusions active")
        return

    logger.info(
        "Excluding %d path pattern(s): %s",
        len(patterns),
        ", ".join(patterns[:20]) + ("..." if len(patterns) > 20 else ""),
    )
    logger.debug("Full exclusion set: %s", patterns)


# ``path:12`` / ``path:12:5`` / ``path:12-15`` line suffix on a finding location.
_LINE_SUFFIX = re.compile(r"(?::\d+(?:-\d+)?){1,2}$")
_WINDOWS_ABS = re.compile(r"^[A-Za-z]:/")
# Where scanner containers mount the scan root.
_CONTAINER_ROOT = "/workspace/"


@lru_cache(maxsize=2048)
def parse_pattern(pattern: str) -> tuple[bool, bool, bool, tuple[str, ...]]:
    """Split a pattern into ``(negated, anchored, dir_only, segments)``."""
    body = pattern.strip()
    negated = body.startswith("!")
    if negated:
        body = body[1:]
    anchored = body.startswith(("/", "./"))
    dir_only = body.endswith("/")
    segments = tuple(s for s in body.split("/") if s and s != ".")
    return negated, anchored, dir_only, segments


def _under_root(loc: str, root: str) -> str:
    """Make an absolute ``loc`` relative to ``root``; others pass through."""
    if not (loc.startswith("/") or _WINDOWS_ABS.match(loc)):
        return loc
    candidates = {root.replace("\\", "/")}
    try:
        candidates.add(Path(root).absolute().as_posix())
        candidates.add(Path(root).resolve().as_posix())
    except (OSError, RuntimeError):
        pass
    for cand in candidates:
        base = cand.rstrip("/")
        if not base:
            return loc.lstrip("/")
        # A Windows drive letter is the one part of a path that ignores case.
        head = loc[: len(base)]
        same = head.lower() == base.lower() if _WINDOWS_ABS.match(base + "/") else head == base
        if same and loc[len(base):len(base) + 1] in ("", "/"):
            return loc[len(base):].lstrip("/")
    if loc.startswith(_CONTAINER_ROOT):
        return loc[len(_CONTAINER_ROOT):]
    return loc


def location_segments(location: str, root: str | None = None) -> list[str] | None:
    """Path components of a finding location, relative to the scan root.

    Drops a ``:line[:col]`` suffix. A path outside ``root`` keeps its full
    path. Returns None for URLs, which are not paths and are never excluded.
    """
    loc = _LINE_SUFFIX.sub("", location.replace("\\", "/"))
    if "://" in loc:
        return None
    if root is not None:
        loc = _under_root(loc, root)
    return [s for s in loc.split("/") if s not in ("", ".")]


def _spec_matches(spec: tuple, segs: list[str]) -> bool:
    _, anchored, dir_only, pat = spec
    if not pat:
        return False
    n = len(segs)
    for i in range(1 if anchored else n):
        # A directory match excludes everything below it, so every prefix
        # of the remaining segments is a candidate. ``dir_only`` needs a
        # directory, so the last segment (the file) can't be the match.
        for j in range(i + 1, n if dir_only else n + 1):
            if _seg_match_anchored(list(pat), segs[i:j]):
                return True
    return False


def matching_pattern(
    location: str, patterns: list[str], root: str | None = None,
) -> str | None:
    """The pattern that excludes ``location``, or None when it is kept.

    Patterns match whole path components, never part of one:
      - no slash (``build``, ``*.test.py``): any one component, at any depth.
      - with a slash (``src/vendor``, ``**/tests/**``): consecutive
        components, at any depth. ``**`` spans any number of components.
      - leading ``/``: anchored to the scan root. Trailing ``/``: directories
        only. A matched directory excludes everything below it.
      - leading ``!``: re-includes; the last matching pattern wins.
    Matching is case-sensitive on every OS and uses the path relative to
    ``root``. When unsure, the finding is kept.
    """
    segs = location_segments(location, root)
    if not segs:
        return None
    hit = None
    for pattern in patterns:
        spec = parse_pattern(pattern)
        if _spec_matches(spec, segs):
            if spec[0]:
                hit = None
            elif hit is None:
                hit = pattern
    return hit


def is_excluded(path: str, patterns: list[str], root: str | None = None) -> bool:
    """Check if a file path or finding location matches an exclusion pattern.

    See ``matching_pattern`` for the rules. Pass ``root`` (the scan root) so
    an absolute path is matched relative to it.
    """
    return matching_pattern(path, patterns, root) is not None


def literal_patterns(patterns: list[str]) -> list[tuple[bool, bool, tuple[str, ...]]]:
    """``(anchored, dir_only, segments)`` for each pattern with no wildcard.

    For tools whose own exclude flag can't be trusted with globs. Anything
    left out here is still dropped by the post-scan filter.
    """
    out = []
    for pattern in patterns:
        negated, anchored, dir_only, segs = parse_pattern(pattern)
        if negated or not segs or any(c in "*?[" for c in "".join(segs)):
            continue
        out.append((anchored, dir_only, segs))
    return out


def _seg_match_anchored(pat: list[str], path: list[str]) -> bool:
    """Anchored segment match: ``pat`` must match all of ``path``.

    ``**`` consumes zero or more path segments, with backtracking.
    """
    if not pat:
        return not path
    head = pat[0]
    if head == "**":
        rest = pat[1:]
        if not rest:
            return True  # trailing ** matches any (or zero) remaining segments
        for i in range(len(path) + 1):
            if _seg_match_anchored(rest, path[i:]):
                return True
        return False
    if not path:
        return False
    if fnmatchcase(path[0], head):
        return _seg_match_anchored(pat[1:], path[1:])
    return False


def filter_findings(
    findings: list,
    patterns: list[str],
    root: str | None = None,
    by_pattern: dict[str, int] | None = None,
) -> tuple[list, int]:
    """Filter findings whose location matches exclusion patterns.

    ``root`` is the scan root. When ``by_pattern`` is given it is filled
    with how many findings each pattern dropped. Returns
    (filtered_findings, excluded_count).
    """
    if not patterns:
        return findings, 0

    kept = []
    excluded = 0
    for finding in findings:
        location = getattr(finding, "location", "") or ""
        hit = matching_pattern(location, patterns, root) if location else None
        if hit is None:
            kept.append(finding)
            continue
        excluded += 1
        if by_pattern is not None:
            by_pattern[hit] = by_pattern.get(hit, 0) + 1

    return kept, excluded


def filter_skipped_rules(
    findings: list,
    skip_ids: list[str],
    rule_ids: Callable[[object], set[str]] | None = None,
) -> tuple[list, int]:
    """Drop findings whose rule ID is listed in ``skip_check``.

    Lets ``skip_check`` in argus.yml work for every scanner, including tools
    with no skip-by-ID flag (Trivy). Matching is case-insensitive.
    ``rule_ids`` lets a scanner offer aliases (Trivy's ``AWS-0017`` is also
    ``AVD-AWS-0017``). Returns (kept_findings, skipped_count).
    """
    if not skip_ids:
        return findings, 0
    skip = {s.upper() for s in skip_ids}
    ids_for = rule_ids or (lambda finding: {finding.id})
    kept = [
        f for f in findings
        if not {i.upper() for i in ids_for(f) if i} & skip
    ]
    return kept, len(findings) - len(kept)


def _parse_ignore_file(path: Path) -> list[str]:
    """Parse a .gitignore-style file into exclusion patterns.

    Skips comments and empty lines and strips trailing slashes. Keeps ``!``
    negations so a later re-include wins over an earlier pattern (see
    ``matching_pattern``).
    """
    patterns = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            line = line.rstrip("/")
            if line.lstrip("!"):
                patterns.append(line)
    except (OSError, UnicodeDecodeError):
        logger.debug("Failed to read ignore file: %s", path)

    return patterns

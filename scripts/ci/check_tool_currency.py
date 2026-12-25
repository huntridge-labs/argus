#!/usr/bin/env python3
"""Report scanner pins that upstream has already moved past.

Two independent checks:

``consistency``
    The same tool is pinned in two places — ``OFFICIAL_IMAGES`` in
    ``argus/containers.py`` (the container-fallback path) and an
    ``ARG <TOOL>_VERSION`` in ``docker/Dockerfile.cli`` (baked into the CLI
    image). Renovate updates those through two different groups, so one can
    land without the other and a scan then gets a different tool version
    depending on which path it took. Offline and deterministic, so this one
    is a hard failure.

    The same check covers ARGs that must agree across every Dockerfile in
    ``docker/`` (``CROSS_DOCKERFILE_ARGS``, e.g. ``PIP_VERSION``). Renovate
    rewrites those in one PR today, but a hand edit or a partial rebase can
    leave one image on a different pip — and pip vendors certifi, so that
    image would ship a different CA bundle.

``currency``
    Compares each pin against the newest upstream release that is already
    older than ``--min-age-days``, i.e. one we are allowed to adopt under the
    supply-chain policy in ``.github/renovate.json``. Reports only when that
    release is strictly NEWER than the pin — a pin sitting ahead of it is
    normal (see ``is_newer``), not something to "update". Needs the network
    and depends on upstream release cadence, so by default it reports without
    failing — a tool releasing upstream is not a reason to redden ``main``.

``pin age`` (``--pin-age-base``)
    Fails when a ``ghcr.io`` image pin moved to a version younger than
    ``--min-age-days``. Renovate can't read release dates from ghcr.io
    (renovatebot/renovate#39064), so it opens those PRs without its own age
    gate and this one stands in (ADR-688). Only pins that differ from the base
    file are checked, so an ordinary PR never touches the network here.

Why this exists: ``osv-scanner`` sat 46 days behind and ``tflint`` 17 days
behind while Renovate's own dashboard listed both updates as available and
its ``container-images`` group merged three times in between. Whatever the
cause on Renovate's side, nothing in the repo noticed. This does.

Usage::

    python3 scripts/ci/check_tool_currency.py                  # both checks
    python3 scripts/ci/check_tool_currency.py --consistency-only
    python3 scripts/ci/check_tool_currency.py --fail-on-stale   # CI gate
    python3 scripts/ci/check_tool_currency.py --format=markdown # issue body
    python3 scripts/ci/check_tool_currency.py --pin-age-base=old_containers.py

Exit codes:
  0 — nothing to report (or stale pins found without ``--fail-on-stale``)
  1 — a consistency mismatch, staleness with ``--fail-on-stale``, or a changed
      ghcr.io pin that is too young or can't be dated
  2 — upstream could not be queried (network); never a hard failure
"""
from __future__ import annotations

import argparse
import datetime as dt
import glob
import http.client
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field

# Required, not optional: when this was a guarded import, the weekly job ran
# without it and called every pin "not comparable" (#688).
from packaging.version import InvalidVersion, parse

# Tools pinned in BOTH argus/containers.py and docker/Dockerfile.cli.
# image key in OFFICIAL_IMAGES -> ARG prefix in the Dockerfile.
DUAL_PINNED: dict[str, str] = {
    "trivy": "TRIVY",
    "grype": "GRYPE",
    "syft": "SYFT",
    "gitleaks": "GITLEAKS",
}

# ARG prefixes that must carry the same value in every Dockerfile that
# declares them. pip vendors certifi, so a stray PIP_VERSION means one image
# ships a different CA bundle (ADR-043).
CROSS_DOCKERFILE_ARGS: tuple[str, ...] = ("PIP",)

# image key -> GitHub "owner/repo" whose releases define "latest".
# Tools on a mutable tag (kics, shellcheck, eslint) are deliberately
# absent: their publishers ship no versioned tags, so there is no pin for us
# to compare and the digest is the only control. Our own huntridge-labs images
# are release-managed, not upstream-tracked.
UPSTREAM_REPOS: dict[str, str] = {
    "trivy": "aquasecurity/trivy",
    "grype": "anchore/grype",
    "syft": "anchore/syft",
    "gitleaks": "gitleaks/gitleaks",
    "gosec": "securego/gosec",
    "checkov": "bridgecrewio/checkov",
    "osv-scanner": "google/osv-scanner",
    "zap": "zaproxy/zaproxy",
    "promptfoo": "promptfoo/promptfoo",
    "guarddog": "DataDog/guarddog",
    "hadolint": "hadolint/hadolint",
    "tflint": "terraform-linters/tflint",
    "terraform": "hashicorp/terraform",
}

# The image path must exclude ':' so the tag, not the digest, lands in
# `version` — '[^"]+:' would greedily run past '@sha256' to the last colon and
# capture the digest hex as the version instead.
IMAGE_RE = re.compile(
    r'"(?P<key>[a-z0-9-]+)":\s*"'
    r'(?P<image>[^"@:]+):'
    r'(?P<version>[^"@]+)'
    r'(?:@sha256:(?P<digest>[a-f0-9]{64}))?"'
)
ARG_RE = re.compile(r"^ARG (?P<name>[A-Z0-9_]+)_VERSION=(?P<version>[\w.-]+)", re.M)

# Statuses worth a second attempt. GitHub answers a tripped secondary rate
# limit with 403 (occasionally 429) and load-sheds with 5xx — all transient.
# A 404 means the repo was renamed or deleted, so retrying only burns quota;
# that one surfaces on the first attempt so the rename gets fixed here.
RETRYABLE_STATUS: frozenset[int] = frozenset({403, 429, 500, 502, 503, 504})
# A GitHub owner/repo slug, interpolated into the releases URL. Anything else
# (a path, query, fragment, or userinfo) could re-target the request.
REPO_SLUG = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
FETCH_ATTEMPTS = 3
# HTTPException covers a connection cut mid-body (IncompleteRead), which is not
# an OSError. ValueError covers a truncated body that fails json.load.
FETCH_ERRORS = (urllib.error.URLError, OSError, http.client.HTTPException, ValueError)
BACKOFF_BASE_SECONDS = 2.0
MAX_BACKOFF_SECONDS = 30.0


@dataclass
class Finding:
    kind: str
    tool: str
    detail: str


@dataclass
class Report:
    mismatches: list[Finding] = field(default_factory=list)
    stale: list[Finding] = field(default_factory=list)
    unknown: list[Finding] = field(default_factory=list)


def normalise(version: str) -> str:
    """Strip a leading ``v`` so ``v1.2.3`` and ``1.2.3`` compare equal."""
    return version[1:] if version.startswith("v") else version


def is_newer(candidate: str, pinned: str) -> bool | None:
    """Is ``candidate`` a real upgrade over ``pinned``?

    ``True`` / ``False`` for an orderable pair, ``None`` when the two
    cannot be ordered at all (a non-semver tag like ``latest``).

    Ordering matters here, not inequality. Our pin routinely sits AHEAD
    of the newest *eligible* upstream release for two ordinary reasons:
    ``newest_eligible`` skips anything inside the cooling window, and some
    publishers ship Docker tags with no matching GitHub release at all
    (``bridgecrew/checkov`` 3.3.10 and 3.3.11). Treating "differs" as
    "behind" turned both into a STALE line advising a DOWNGRADE — e.g.
    "pinned 3.3.11, 3.3.9 available". Same wrong-direction bug that
    ``argus/update_check.py`` fixed at issue #174-1.1.c.

    Note string comparison is not a shortcut here: ``"3.3.9" > "3.3.11"``
    is True lexicographically and False numerically.
    """
    try:
        return parse(normalise(candidate)) > parse(normalise(pinned))
    except InvalidVersion:
        return None


def parse_images(source: str) -> dict[str, str]:
    """Map image key -> pinned version from a containers.py source string."""
    return {
        m.group("key"): m.group("version")
        for m in IMAGE_RE.finditer(source)
        if "/" in m.group("image")
    }


def parse_args_versions(dockerfile: str) -> dict[str, str]:
    """Map ARG prefix -> pinned version from a Dockerfile source string."""
    return {m.group("name"): m.group("version") for m in ARG_RE.finditer(dockerfile)}


def check_consistency(images: dict[str, str], args_versions: dict[str, str]) -> list[Finding]:
    """Flag tools whose two pins disagree."""
    out: list[Finding] = []
    for key, arg_prefix in DUAL_PINNED.items():
        image_version = images.get(key)
        arg_version = args_versions.get(arg_prefix)
        if image_version is None or arg_version is None:
            continue
        if normalise(image_version) != normalise(arg_version):
            out.append(
                Finding(
                    "mismatch",
                    key,
                    f"containers.py pins {image_version} but "
                    f"Dockerfile.cli pins ARG {arg_prefix}_VERSION={arg_version}",
                )
            )
    return out


def check_cross_dockerfile_consistency(
    dockerfiles: dict[str, str], arg_prefixes: tuple[str, ...] = CROSS_DOCKERFILE_ARGS
) -> list[Finding]:
    """Flag ARGs that differ between Dockerfiles.

    ``dockerfiles`` maps a display name to the file's source. A Dockerfile
    that does not declare the ARG is not a mismatch (not every image is
    Python-based); two that declare it with different values are.
    """
    out: list[Finding] = []
    for prefix in arg_prefixes:
        pins = {
            name: version
            for name, source in sorted(dockerfiles.items())
            if (version := parse_args_versions(source).get(prefix)) is not None
        }
        if len(set(pins.values())) > 1:
            listing = ", ".join(f"{name}={version}" for name, version in pins.items())
            out.append(
                Finding(
                    "mismatch",
                    f"{prefix}_VERSION",
                    f"Dockerfiles disagree on ARG {prefix}_VERSION: {listing}",
                )
            )
    return out


def read_dockerfiles(directory: str) -> dict[str, str]:
    """Map basename -> source for every ``Dockerfile*`` in ``directory``."""
    out: dict[str, str] = {}
    for path in sorted(glob.glob(os.path.join(directory, "Dockerfile*"))):
        with open(path) as fh:
            out[os.path.basename(path)] = fh.read()
    return out


def _retry_delay(error: Exception | None, attempt: int) -> float:
    """Seconds to wait before the next attempt.

    Honours ``Retry-After`` when GitHub sends it — on a secondary rate limit it
    tells us exactly how long to back off, and guessing shorter just trips the
    limit again. Falls back to exponential backoff, capped so a wedged upstream
    cannot stall the job.
    """
    headers = getattr(error, "headers", None)
    if headers is not None:
        retry_after = headers.get("Retry-After")
        if retry_after:
            try:
                return min(float(retry_after), MAX_BACKOFF_SECONDS)
            except (TypeError, ValueError):
                pass
    return min(BACKOFF_BASE_SECONDS**attempt, MAX_BACKOFF_SECONDS)


def fetch_releases(
    repo: str,
    *,
    attempts: int = FETCH_ATTEMPTS,
    sleep: Callable[[float], None] = time.sleep,
) -> list[dict]:
    """Return upstream releases, newest first. Raises on transport failure.

    Retries transient failures. A single 403 from a tripped secondary rate
    limit used to drop the tool straight into the "Not checked" bucket, and
    that bucket reads as "nothing to do" — the report filed for #382 listed
    checkov and trivy as unchecked while both endpoints were in fact healthy,
    so the run silently under-stated how many pins were behind. Retrying is
    what makes "not checked" mean the upstream is genuinely unreachable.
    """
    if not REPO_SLUG.fullmatch(repo) or ".." in repo.split("/"):
        raise ValueError(f"not a GitHub owner/repo slug: {repo!r}")
    url = f"https://api.github.com/repos/{repo}/releases?per_page=30"
    # Resolved once: _gh_token() may shell out to `gh auth token`, which has no
    # business running per attempt.
    token = _gh_token()
    last_error: Exception | None = None
    for attempt in range(1, max(1, attempts) + 1):
        request = urllib.request.Request(
            url, headers={"Accept": "application/vnd.github+json", "User-Agent": "argus-ci"}
        )
        if token:
            request.add_header("Authorization", f"Bearer {token}")
        try:
            # Fixed https://api.github.com URL over a validated slug (see REPO_SLUG).
            with urllib.request.urlopen(request, timeout=20) as response:  # nosec B310  # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
                return json.load(response)
        except urllib.error.HTTPError as exc:
            # HTTPError subclasses URLError subclasses OSError, so it must be
            # caught first for the status check to get a look at all.
            if exc.code not in RETRYABLE_STATUS:
                raise
            last_error = exc
            if exc.code == 403:
                # aquasecurity and bridgecrewio refuse the Actions token on
                # every run, but their releases are public.
                token = None
        except FETCH_ERRORS as exc:
            # ValueError covers a truncated body failing json.load, which is
            # as transient as the socket error that caused it.
            last_error = exc
        if attempt < max(1, attempts):
            sleep(_retry_delay(last_error, attempt))
    raise last_error if last_error is not None else OSError(f"no attempt made for {repo}")


def _gh_token() -> str | None:
    """Best-effort token so CI runs are not rate-limited."""
    import os

    for name in ("GH_TOKEN", "GITHUB_TOKEN"):
        if os.environ.get(name):
            return os.environ[name]
    try:
        out = subprocess.run(
            ["gh", "auth", "token"], capture_output=True, text=True, timeout=10
        )
        return out.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def newest_eligible(
    releases: list[dict], min_age_days: int, now: dt.datetime
) -> tuple[str, int] | None:
    """Newest non-prerelease already older than ``min_age_days``.

    Returns ``(tag, age_in_days)``. Releases inside the cooling window are
    skipped rather than reported, because adopting them would violate the
    supply-chain policy the age gate exists to enforce.
    """
    for release in releases:
        if release.get("draft") or release.get("prerelease"):
            continue
        published = release.get("published_at")
        if not published:
            continue
        age = (now - dt.datetime.fromisoformat(published.replace("Z", "+00:00"))).days
        if age >= min_age_days:
            return release["tag_name"], age
    return None


def check_currency(
    images: dict[str, str], min_age_days: int, now: dt.datetime
) -> tuple[list[Finding], list[Finding]]:
    stale: list[Finding] = []
    unknown: list[Finding] = []
    for key, repo in sorted(UPSTREAM_REPOS.items()):
        pinned = images.get(key)
        if pinned is None:
            continue
        try:
            releases = fetch_releases(repo)
        except FETCH_ERRORS as exc:
            unknown.append(
                Finding(
                    "unknown",
                    key,
                    f"could not query {repo} after {FETCH_ATTEMPTS} attempt(s): {exc}",
                )
            )
            continue
        eligible = newest_eligible(releases, min_age_days, now)
        if eligible is None:
            continue
        tag, age = eligible
        newer = is_newer(tag, pinned)
        if newer:
            stale.append(
                Finding(
                    "stale",
                    key,
                    f"pinned {pinned}, {tag} available and {age}d old "
                    f"(>= {min_age_days}d gate) — {repo}",
                )
            )
        elif newer is None and normalise(tag) != normalise(pinned):
            unknown.append(
                Finding(
                    "unknown",
                    key,
                    f"pinned {pinned}, newest eligible upstream is {tag} — "
                    f"versions not comparable, currency unverified — {repo}",
                )
            )
        # newer is False: the pin is at or ahead of the newest release we
        # are allowed to adopt. Not stale, and not worth a line — see
        # is_newer() for why being ahead is the normal case.
    return stale, unknown


def parse_ghcr_images(source: str) -> dict[str, str]:
    """Map image key -> pinned version for third-party ``ghcr.io`` images."""
    return {
        m.group("key"): m.group("version")
        for m in IMAGE_RE.finditer(source)
        if m.group("image").startswith("ghcr.io/")
        and not m.group("image").startswith("ghcr.io/huntridge-labs/")
    }


def check_pin_age(
    base: dict[str, str], head: dict[str, str], min_age_days: int, now: dt.datetime
) -> list[str]:
    """Problems with ``ghcr.io`` pins whose version changed from ``base``.

    Fails closed: a pin that can't be dated is a problem, not a pass.
    """
    problems: list[str] = []
    for key, version in sorted(head.items()):
        if normalise(base.get(key, "")) == normalise(version):
            continue
        repo = UPSTREAM_REPOS.get(key)
        if repo is None:
            problems.append(f"{key}: add it to UPSTREAM_REPOS so its release can be dated")
            continue
        try:
            releases = fetch_releases(repo)
        except FETCH_ERRORS as exc:
            problems.append(f"{key}: could not query {repo}: {exc}")
            continue
        published = next(
            (
                r["published_at"]
                for r in releases
                if r.get("published_at") and normalise(r["tag_name"]) == normalise(version)
            ),
            None,
        )
        if published is None:
            problems.append(f"{key}: {repo} has no recent GitHub release for {version}")
            continue
        released = dt.datetime.fromisoformat(published.replace("Z", "+00:00"))
        eligible = released + dt.timedelta(days=min_age_days)
        if now < eligible:
            problems.append(
                f"{key}: {version} is under {min_age_days} days old. "
                f"Re-run this check after {eligible:%Y-%m-%d %H:%M} UTC"
            )
    return problems


def render(report: Report, fmt: str, min_age_days: int) -> str:
    if fmt == "markdown":
        lines = ["## Scanner pin currency", ""]
        if report.mismatches:
            lines += ["### Inconsistent pins (blocking)", ""]
            lines += [f"- **{f.tool}** — {f.detail}" for f in report.mismatches] + [""]
        if report.stale:
            lines += [
                f"### Behind upstream (past the {min_age_days}-day gate)",
                "",
            ]
            lines += [f"- **{f.tool}** — {f.detail}" for f in report.stale] + [""]
        if report.unknown:
            lines += [
                "### Could not verify — currency UNKNOWN, not confirmed current",
                "",
                (
                    "These pins were not compared against upstream. Treat them "
                    "as unchecked, not as up to date."
                ),
                "",
            ]
            lines += [f"- {f.tool} — {f.detail}" for f in report.unknown] + [""]
        if not (report.mismatches or report.stale or report.unknown):
            lines += ["Every tracked pin is current. Nothing to do."]
        return "\n".join(lines)

    out = []
    for f in report.mismatches:
        out.append(f"MISMATCH  {f.tool}: {f.detail}")
    for f in report.stale:
        out.append(f"STALE     {f.tool}: {f.detail}")
    for f in report.unknown:
        out.append(f"UNKNOWN   {f.tool}: {f.detail}")
    if not out:
        out.append("All tracked pins current and consistent.")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--min-age-days", type=int, default=7)
    parser.add_argument("--fail-on-stale", action="store_true")
    parser.add_argument("--consistency-only", action="store_true")
    parser.add_argument("--format", choices=("text", "markdown"), default="text")
    parser.add_argument("--containers", default="argus/containers.py")
    parser.add_argument("--dockerfile", default="docker/Dockerfile.cli")
    parser.add_argument(
        "--dockerfile-dir",
        default=None,
        help="Directory whose Dockerfile* must agree on CROSS_DOCKERFILE_ARGS "
        "(default: the directory holding --dockerfile)",
    )
    parser.add_argument(
        "--pin-age-base",
        metavar="FILE",
        help="Only check that ghcr.io pins changed since this copy of "
        "containers.py are at least --min-age-days old",
    )
    args = parser.parse_args(argv)

    with open(args.containers) as fh:
        source = fh.read()
    if args.pin_age_base:
        with open(args.pin_age_base) as fh:
            base = parse_ghcr_images(fh.read())
        problems = check_pin_age(
            base, parse_ghcr_images(source), args.min_age_days, dt.datetime.now(dt.timezone.utc)
        )
        for problem in problems:
            print(f"TOO NEW OR UNDATED  {problem}")
        if not problems:
            print("Changed ghcr.io pins are old enough.")
        return 1 if problems else 0
    images = parse_images(source)
    with open(args.dockerfile) as fh:
        args_versions = parse_args_versions(fh.read())
    dockerfile_dir = args.dockerfile_dir or os.path.dirname(args.dockerfile) or "."

    report = Report(
        mismatches=check_consistency(images, args_versions)
        + check_cross_dockerfile_consistency(read_dockerfiles(dockerfile_dir))
    )
    if not args.consistency_only:
        now = dt.datetime.now(dt.timezone.utc)
        report.stale, report.unknown = check_currency(images, args.min_age_days, now)

    print(render(report, args.format, args.min_age_days))

    if report.mismatches:
        return 1
    if report.stale and args.fail_on_stale:
        return 1
    if report.unknown and not report.stale:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

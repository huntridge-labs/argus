"""Prune old GHCR tags and leftover untagged versions.

Kept regardless of age:
  - Semver tags: ``1.0.0``, ``1.0.0-rc.1``, ``1.0.0-beta.2``
  - The ``latest`` tag
  - Any version that also carries one of the tags above, even if it has a
    ``sha-<commit>`` tag too (merge builds tag every image that way and a
    release re-tags the same digest)
  - Cosign artifacts (``sha256-<subject>``, optionally suffixed ``.sig`` /
    ``.att`` / ``.sbom``) whose subject image is itself being kept
  - Anything younger than ``--keep-days``
  - Untagged versions that a kept version references. A multi-arch index
    lists its per-platform and attestation manifests by digest, and deleting
    one of those breaks the index.

Deleted: tagged versions older than the cutoff that are not kept (``sha-*``,
``build-<sha>``, ``pr-<n>``, ...), and untagged versions older than the
cutoff that no kept version references.

References are read from the registry (``ghcr.io/v2``). If that fails for a
package, no untagged version of that package is deleted and the run says so.

Uses the GitHub CLI for auth — caller exports ``GH_TOKEN`` with
``packages: write`` permission on the org. The ``GITHUB_TOKEN``
provided by Actions can delete org-owned package versions when the
workflow runs in the same org as the package.

Usage:

    python3 scripts/ci/prune_ghcr_tags.py \\
        --org huntridge-labs \\
        --keep-days 14 \\
        argus/scanner-bandit argus/cli
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import re
import os
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from urllib.parse import quote

REGISTRY = "ghcr.io"
MANIFEST_ACCEPT = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)
HTTP_TIMEOUT_SECONDS = 30

# Permissive semver matcher: ``MAJOR.MINOR.PATCH`` with an optional
# pre-release tail (``-rc.1``, ``-beta.2``, ``-alpha``, etc.). Build
# metadata after ``+`` is preserved.
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][a-zA-Z0-9.-]+)?$")
KEEP_ALWAYS = {"latest"}

# Cosign publishes a signature/attestation as its own tag derived from the
# digest of the image it describes: ``sha256-<64 hex>`` with an optional
# ``.sig`` / ``.att`` / ``.sbom`` suffix. Such a tag is meaningless on its own
# and must outlive nothing — but it must outlive exactly as long as its
# subject image does.
COSIGN_TAG_RE = re.compile(
    r"^sha256-(?P<subject>[a-f0-9]{64})(?:\.(?:sig|att|sbom))?$"
)


def gh_json(args: list[str]) -> list[dict]:
    out = subprocess.check_output(
        ["gh", "api", "--paginate", *args], text=True
    )
    return json.loads(out)


def gh_delete(path: str) -> bool:
    """Delete a package version. Return False when it was already gone.

    Deleting a manifest-list parent cascades to versions GitHub considers
    dependent on it, so a version enumerated at the start of the run can
    vanish before we reach it. A 404 means the state we wanted is already
    true, which is success, not failure — the job used to abort the whole
    sweep on the first one. Any other error still raises.
    """
    proc = subprocess.run(
        ["gh", "api", "--method", "DELETE", path],
        capture_output=True,
        text=True,
    )
    if proc.returncode == 0:
        return True

    combined = f"{proc.stdout}\n{proc.stderr}"
    if "404" in combined or "not found" in combined.lower():
        print(f"  already gone (HTTP 404): {path}")
        return False

    raise RuntimeError(
        f"DELETE failed for {path}: {combined.strip()[:300]}"
    )


def cosign_subject(tags: list[str]) -> str | None:
    """Return the digest a cosign artifact describes, or None if not one."""
    for tag in tags:
        match = COSIGN_TAG_RE.match(tag)
        if match:
            return f"sha256:{match.group('subject')}"
    return None


class ReferenceResolutionError(RuntimeError):
    """The registry could not tell us what a kept manifest references."""


def _registry_token(repository: str, gh_token: str) -> str:
    request = urllib.request.Request(
        f"https://{REGISTRY}/token?service={REGISTRY}"
        f"&scope=repository:{quote(repository, safe='/')}:pull"
    )
    basic = base64.b64encode(f"token:{gh_token}".encode()).decode()
    request.add_header("Authorization", f"Basic {basic}")
    with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as resp:
        return json.load(resp)["token"]


def fetch_child_digests(org: str, package: str, digest: str) -> list[str]:
    """Return the digests a manifest references (empty for a plain image).

    Raises ReferenceResolutionError on any failure so the caller can refuse to delete.
    """
    repository = f"{org}/{package}".lower()
    gh_token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not gh_token:
        raise ReferenceResolutionError("no GH_TOKEN available for the registry")
    try:
        bearer = _registry_token(repository, gh_token)
        request = urllib.request.Request(
            f"https://{REGISTRY}/v2/{repository}/manifests/{digest}"
        )
        request.add_header("Authorization", f"Bearer {bearer}")
        request.add_header("Accept", MANIFEST_ACCEPT)
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            manifest = json.load(resp)
    except (urllib.error.URLError, OSError, ValueError, KeyError) as exc:
        raise ReferenceResolutionError(f"{digest}: {exc}") from exc
    return [m["digest"] for m in manifest.get("manifests", [])]


def referenced_digests(
    org: str,
    package: str,
    roots: set[str],
    resolver: Callable[[str, str, str], list[str]],
) -> set[str]:
    """Every digest reachable from ``roots`` through index manifests."""
    seen: set[str] = set()
    pending = list(roots)
    while pending:
        digest = pending.pop()
        for child in resolver(org, package, digest):
            if child not in seen:
                seen.add(child)
                pending.append(child)
    return seen


def is_keeper(tags: list[str]) -> bool:
    """Return True when any tag on this version pins it as a semver release."""
    return any(t in KEEP_ALWAYS or SEMVER_RE.match(t) for t in tags)


def prune(
    org: str,
    package: str,
    keep_days: int,
    dry_run: bool,
    resolver: Callable[[str, str, str], list[str]] = fetch_child_digests,
) -> int:
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=keep_days)
    pkg = quote(package, safe="")
    versions = gh_json([f"orgs/{org}/packages/container/{pkg}/versions"])

    # Pass 1 — decide which versions survive on their own (release tags,
    # young versions). Old untagged versions wait for the reference check.
    surviving_digests: set[str] = set()
    tagged_candidates: list[tuple[dict, list[str]]] = []
    untagged_candidates: list[dict] = []
    for v in versions:
        tags = v.get("metadata", {}).get("container", {}).get("tags", [])
        created = dt.datetime.fromisoformat(
            v["created_at"].replace("Z", "+00:00")
        )
        if is_keeper(tags) or created >= cutoff:
            surviving_digests.add(v["name"])
        elif tags:
            tagged_candidates.append((v, tags))
        else:
            untagged_candidates.append(v)

    # Pass 2 — tagged versions, holding back signatures whose subject image
    # survives.
    deleted = 0
    for v, tags in tagged_candidates:
        subject = cosign_subject(tags)
        if subject and subject in surviving_digests:
            print(
                f"keep {package} id={v['id']} tags={tags} "
                f"— cosign artifact for surviving image {subject[:19]}…"
            )
            surviving_digests.add(v["name"])
            continue
        deleted += _delete(org, pkg, package, v, tags, dry_run)

    # Pass 3 — untagged versions, only when we can prove nothing kept
    # references them.
    if not untagged_candidates:
        return deleted
    try:
        referenced = referenced_digests(
            org, package, surviving_digests, resolver
        )
    except Exception as exc:  # any failure means we cannot prove safety
        print(
            f"skip untagged versions of {package}: could not resolve "
            f"references ({exc}); {len(untagged_candidates)} left in place"
        )
        return deleted
    for v in untagged_candidates:
        if v["name"] in referenced:
            print(
                f"keep {package} id={v['id']} <untagged> "
                f"— referenced by a kept image ({v['name'][:19]}…)"
            )
            continue
        deleted += _delete(org, pkg, package, v, [], dry_run)
    return deleted


def _delete(
    org: str, pkg: str, package: str, v: dict, tags: list[str], dry_run: bool
) -> int:
    prefix = "[dry-run] " if dry_run else ""
    print(
        f"{prefix}delete {package} id={v['id']} "
        f"tags={tags or '<untagged>'} created={v['created_at']}"
    )
    if not dry_run:
        gh_delete(f"orgs/{org}/packages/container/{pkg}/versions/{v['id']}")
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--org", required=True)
    parser.add_argument("--keep-days", type=int, default=14)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "packages",
        nargs="+",
        help="Package paths under the org (e.g. argus/cli)",
    )
    args = parser.parse_args()

    total = 0
    for package in args.packages:
        n = prune(args.org, package, args.keep_days, args.dry_run)
        verb = "would be deleted" if args.dry_run else "deleted"
        print(f"{package}: {n} version(s) {verb}")
        total += n
    print(f"TOTAL: {total}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

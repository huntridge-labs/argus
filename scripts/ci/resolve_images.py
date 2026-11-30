#!/usr/bin/env python3
"""Hand the merge-built images to the Release job (ADR-598).

The Build Images workflow tags every image ``sha-<12>`` for each main
commit. The release builds nothing: it calls this to

1. check the checked-out commit is the one it was asked about,
2. require a successful Build Images run for that commit, waiting for one
   that is still queued or running (``--wait-minutes``),
3. read each image's digest from its ``sha-<12>`` tag and check it is a
   multi-arch index holding exactly linux/amd64 and linux/arm64, and
4. write ``BUILD_TAG``, ``IMAGE_NAMES``, ``ARGUS_DIGEST_<KEY>`` (release-it's
   after:bump hook) and ``<KEY>_DIGEST`` (SBOM, attestation, cosign and
   promote steps) to ``$GITHUB_ENV``.

Stdlib only. Needs ``GH_TOKEN`` with ``actions: read`` for step 2.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections.abc import Callable

from scripts.ci.release_images import (
    COMMIT_RE, IMAGE_NAMES, ReleaseImageError, check_digests, digest_of, fetch_raw,
    run, sha_tag, verify_index, write_kv,
)

BUILD_WORKFLOW = "build-images.yml"


def env_key(image: str) -> str:
    return image.upper().replace("-", "_")


# A release started right after a merge finds that commit's build still
# queued or running. Wait for it rather than fail. The merge build takes about
# 10 minutes, and can queue behind the previous merge's run.
DEFAULT_WAIT_MINUTES = 30
# No run at all yet: GitHub may not have created it. Give it a moment, then
# fail, because a commit can also be one Build Images skipped for good.
NOT_STARTED_GRACE_SECONDS = 3 * 60
POLL_SECONDS = 30


def build_state(payload: object, commit: str) -> str:
    """``success``, ``running``, ``failed`` or ``missing`` for ``commit``'s Build Images runs."""
    runs = payload.get("workflow_runs") if isinstance(payload, dict) else None
    if not isinstance(runs, list):
        raise ReleaseImageError("workflow runs answer has no workflow_runs list")
    mine = [item for item in runs if isinstance(item, dict) and item.get("head_sha") == commit]
    if any(item.get("status") == "completed" and item.get("conclusion") == "success" for item in mine):
        return "success"
    if any(item.get("status") != "completed" for item in mine):
        return "running"
    return "failed" if mine else "missing"


def fetch_runs(repo: str, commit: str) -> object:
    endpoint = f"repos/{repo}/actions/workflows/{BUILD_WORKFLOW}/runs?head_sha={commit}&per_page=100"
    try:
        return json.loads(run(["gh", "api", endpoint]))
    except json.JSONDecodeError as exc:
        raise ReleaseImageError(f"workflow runs answer is not JSON ({exc})") from exc


def require_build(
    repo: str,
    commit: str,
    wait_seconds: float = DEFAULT_WAIT_MINUTES * 60,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> None:
    """Return once ``commit`` has a successful Build Images run; wait while one is on its way."""
    start = clock()
    while True:
        state = build_state(fetch_runs(repo, commit), commit)
        if state == "success":
            return
        if state == "failed":
            raise ReleaseImageError(
                f"no successful {BUILD_WORKFLOW} run for {commit}: its run failed or was cancelled. "
                f"Re-run it (Actions > Build Images), then start the release again")
        waited = clock() - start
        limit = NOT_STARTED_GRACE_SECONDS if state == "missing" else wait_seconds
        if waited >= limit:
            raise ReleaseImageError(
                f"no successful {BUILD_WORKFLOW} run for {commit} after {int(waited)}s "
                f"({'none started' if state == 'missing' else 'still running'}). Run it "
                f"(Actions > Build Images) or wait for it, then start the release again")
        print(f"Build Images for {commit[:12]} is {state}; checking again in {POLL_SECONDS}s", flush=True)
        sleep(POLL_SECONDS)


def resolve_digests(registry: str, commit: str) -> dict[str, str]:
    """image -> index digest behind its ``sha-<12>`` tag, each checked."""
    tag = sha_tag(commit)
    digests = {}
    for image in IMAGE_NAMES:
        ref = f"{registry}/{image}:{tag}"
        try:
            raw = fetch_raw(ref)
        except ReleaseImageError as exc:
            raise ReleaseImageError(f"{ref} not found; {BUILD_WORKFLOW} has not tagged it ({exc})") from exc
        verify_index(raw)
        digests[image] = digest_of(raw)
    return check_digests(digests, f"{tag} digests")


def export_pairs(digests: dict[str, str], tag: str) -> dict[str, str]:
    check_digests(digests, "export digests")
    pairs = {"BUILD_TAG": tag, "IMAGE_NAMES": " ".join(IMAGE_NAMES)}
    for image in IMAGE_NAMES:
        pairs[f"ARGUS_DIGEST_{env_key(image)}"] = digests[image]
        pairs[f"{env_key(image)}_DIGEST"] = digests[image]
    return pairs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--registry", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--repo", required=True, help="owner/name of the repository")
    parser.add_argument("--wait-minutes", type=float, default=DEFAULT_WAIT_MINUTES,
                        help="how long to wait for a queued or running Build Images run")
    args = parser.parse_args(argv)
    try:
        if not COMMIT_RE.fullmatch(args.commit):
            raise ReleaseImageError(f"commit {args.commit!r} is not a full sha")
        head = run(["git", "rev-parse", "HEAD"]).decode().strip()
        if head != args.commit:
            raise ReleaseImageError(f"this job has {head} checked out, not {args.commit}")
        require_build(args.repo, args.commit, args.wait_minutes * 60)
        digests = resolve_digests(args.registry, args.commit)
        pairs = export_pairs(digests, sha_tag(args.commit))
    except ReleaseImageError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1
    write_kv(os.environ.get("GITHUB_ENV"), pairs)
    for image, digest in digests.items():
        print(f"{args.registry}/{image}:{pairs['BUILD_TAG']} -> {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

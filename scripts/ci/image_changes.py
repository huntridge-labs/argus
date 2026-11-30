#!/usr/bin/env python3
"""Decide which release images the Build Images workflow has to rebuild (ADR-598).

An image is rebuilt when any file it is built from changed between the
previous main commit and this one: its Dockerfile, every path the
Dockerfile copies from the build context, or a file that shapes every build
(the workflow, the build script, ``.dockerignore``). It is also rebuilt
whenever the answer can't be trusted: no usable previous commit (first
push, force push, manual run) or no ``sha-<12>`` tag for that commit on
the registry. Unchanged images are re-tagged from the previous commit
instead of rebuilt.

Writes ``rebuild`` (JSON list of image names, release order) and
``previous`` (the previous commit, or empty) to ``$GITHUB_OUTPUT``.
Stdlib only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from scripts.ci.release_images import (
    COMMIT_RE, IMAGES, ReleaseImageError, run, sha_tag, write_kv,
)

# Files that change how every image is built.
SHARED_INPUTS = (
    ".github/workflows/build-images.yml",
    "scripts/ci/release_images.py",
    ".dockerignore",
)
COPY_RE = re.compile(r"^\s*(?:COPY|ADD)\s+(.*)$", re.IGNORECASE)


def copied_paths(dockerfile: str) -> list[str]:
    """Build-context paths a Dockerfile copies or ADDs (not from another stage)."""
    paths = []
    for line in dockerfile.replace("\\\n", " ").splitlines():
        match = COPY_RE.match(line)
        if not match:
            continue
        words = match.group(1).split()
        flags = [w for w in words if w.startswith("--")]
        if any(flag.startswith("--from") for flag in flags):
            continue
        sources = [w for w in words if not w.startswith("--")][:-1]
        paths.extend(source.rstrip("/") for source in sources)
    return paths


def image_inputs(dockerfile: str, root: Path = Path(".")) -> tuple[str, ...]:
    text = (root / dockerfile).read_text(encoding="utf-8")
    return (dockerfile, *copied_paths(text), *SHARED_INPUTS)


def touches(changed: list[str], inputs: tuple[str, ...]) -> list[str]:
    """The changed files that are one of ``inputs`` or live under one."""
    return [path for path in changed if any(path == i or path.startswith(f"{i}/") for i in inputs)]


def plan(changed: list[str] | None, previous: str, tag_exists, root: Path = Path(".")) -> dict[str, str]:
    """image -> why it is rebuilt; images missing from the result are reused.

    ``changed`` is None when the diff is unavailable; ``tag_exists(image)``
    says whether the previous commit's ``sha-`` tag is on the registry.
    """
    reasons = {}
    for image, dockerfile in IMAGES:
        if changed is None:
            reasons[image] = "no usable previous commit"
        elif not tag_exists(image):
            reasons[image] = f"no {sha_tag(previous)} tag to reuse"
        else:
            hits = touches(changed, image_inputs(dockerfile, root))
            if hits:
                reasons[image] = f"changed: {hits[0]}"
    return reasons


def changed_files(before: str, sha: str) -> list[str] | None:
    """Files changed between two commits, or None if ``before`` can't be used."""
    if not COMMIT_RE.fullmatch(before) or set(before) == {"0"}:
        return None
    known = subprocess.run(["git", "cat-file", "-e", f"{before}^{{commit}}"], capture_output=True)
    if known.returncode != 0:
        return None
    return run(["git", "diff", "--name-only", before, sha]).decode().splitlines()


def tag_on_registry(registry: str, image: str, tag: str) -> bool:
    result = subprocess.run(["docker", "buildx", "imagetools", "inspect", "--raw",
                             f"{registry}/{image}:{tag}"], capture_output=True)
    return result.returncode == 0


def write_summary(path: str | None, reasons: dict[str, str]) -> None:
    if not path:
        return
    rows = [f"| `{image}` | {reasons.get(image, 'unchanged, reuse the previous image')} |"
            for image, _ in IMAGES]
    with open(path, "a", encoding="utf-8") as handle:
        handle.write("\n".join(["## Which images need a build", "", "| Image | Decision |",
                                "|-------|----------|", *rows, ""]))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--registry", required=True)
    parser.add_argument("--sha", required=True, help="commit being built")
    parser.add_argument("--before", default="", help="previous commit on main (may be empty)")
    args = parser.parse_args(argv)
    try:
        if not COMMIT_RE.fullmatch(args.sha):
            raise ReleaseImageError(f"commit {args.sha!r} is not a full sha")
        changed = changed_files(args.before, args.sha)
        previous = args.before if changed is not None else ""
        tag = sha_tag(previous) if previous else ""
        reasons = plan(changed, previous, lambda image: tag_on_registry(args.registry, image, tag))
    except ReleaseImageError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1
    for image, why in reasons.items():
        print(f"rebuild {image}: {why}")
    write_summary(os.environ.get("GITHUB_STEP_SUMMARY"), reasons)
    write_kv(os.environ.get("GITHUB_OUTPUT"), {
        "rebuild": json.dumps([name for name, _ in IMAGES if name in reasons]),
        "previous": previous,
    })
    return 0


if __name__ == "__main__":
    sys.exit(main())

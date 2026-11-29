#!/usr/bin/env python3
"""Stamp the release version into the promoted CLI image with one layer (ADR-598).

The release promotes the CLI image main already built, which reports the
version it was built at (#596). This adds one layer on top of it:
``docker/Dockerfile.cli-version`` is ``FROM <cli>@<digest>`` plus a ``COPY``
of an ``argus/__init__.py`` generated here with the new ``__version__``.
There is no ``RUN``, so nothing runs under emulation and every other layer
is the image main ran.

The steps, each of which fails the release job before release-it runs:

1. validate the version and write the one-file build context,
2. build ``linux/amd64`` + ``linux/arm64`` and push the index by digest,
3. check the index holds exactly those two platforms, and that each
   platform image is the base image's layers plus one,
4. check the image reports ``argus <version>`` (native platform only),
5. write ``ARGUS_DIGEST_CLI`` and ``CLI_DIGEST`` (the stamped index digest)
   to ``$GITHUB_ENV``, so the SBOM, attestation, release-it hook, promote
   and signing steps all use it.

Stdlib only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from scripts.ci.release_images import (
    DIGEST_RE, PLATFORMS, ReleaseImageError, digest_of, fetch_raw, is_attestation,
    platform_of, run, verify_index, write_kv,
)

IMAGE = "cli"
DOCKERFILE = "docker/Dockerfile.cli-version"
VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?")
VERSION_LINE_RE = re.compile(r'^__version__ = ".*"$', re.MULTILINE)


def check_version(version: str) -> str:
    if not VERSION_RE.fullmatch(version):
        raise ReleaseImageError(f"version {version!r} is not X.Y.Z or X.Y.Z-prerelease")
    return version


def stamp_init(text: str, version: str) -> str:
    """``argus/__init__.py`` with ``__version__`` set to ``version``, nothing else changed."""
    check_version(version)
    stamped, count = VERSION_LINE_RE.subn(f'__version__ = "{version}"', text)
    if count != 1:
        raise ReleaseImageError(f'expected one `__version__ = "..."` line in argus/__init__.py, found {count}')
    return stamped


def write_context(source: Path, version: str, context: Path) -> None:
    target = context / "argus" / "__init__.py"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(stamp_init(source.read_text(encoding="utf-8"), version), encoding="utf-8")


def build_command(registry: str, base_digest: str, version: str, context: Path, metadata: Path) -> list[str]:
    return [
        "docker", "buildx", "build",
        "--platform", ",".join(PLATFORMS),
        "--build-arg", f"BASE_IMAGE={registry}/{IMAGE}@{base_digest}",
        "--output", f"type=image,name={registry}/{IMAGE},push-by-digest=true,name-canonical=true,push=true",
        "--metadata-file", str(metadata),
        "--label", f"org.opencontainers.image.version={version}",
        "--file", DOCKERFILE,
        str(context),
    ]


def platform_images(index_raw: bytes) -> dict[str, str]:
    """platform -> image manifest digest for an index, attestations left out."""
    entries = json.loads(index_raw).get("manifests") or []
    return {platform_of(e): e["digest"] for e in entries if not is_attestation(e)}


def layers_of(manifest_raw: bytes) -> list[str]:
    return [layer["digest"] for layer in json.loads(manifest_raw).get("layers") or []]


def check_one_layer(registry: str, base_digest: str, stamped_digest: str) -> None:
    """Each platform image is the base image's layers plus exactly one more."""
    ref = f"{registry}/{IMAGE}"
    base = platform_images(fetch_raw(f"{ref}@{base_digest}"))
    stamped = platform_images(fetch_raw(f"{ref}@{stamped_digest}"))
    for platform in PLATFORMS:
        if platform not in base or platform not in stamped:
            raise ReleaseImageError(f"{platform} missing from the base or stamped index")
        before = layers_of(fetch_raw(f"{ref}@{base[platform]}"))
        after = layers_of(fetch_raw(f"{ref}@{stamped[platform]}"))
        if after[:-1] != before or len(after) != len(before) + 1:
            raise ReleaseImageError(f"{platform}: stamped image is not the base image plus one layer")


def check_reported_version(ref: str, version: str) -> None:
    output = run(["docker", "run", "--rm", ref, "--version"]).decode().strip().splitlines()
    reported = output[-1] if output else ""
    if reported != f"argus {version}":
        raise ReleaseImageError(f"CLI image reports {reported!r}, expected 'argus {version}'")


def stamp(args) -> str:
    """Build, check and return the stamped index digest."""
    if not DIGEST_RE.fullmatch(args.base_digest):
        raise ReleaseImageError(f"base digest {args.base_digest!r} is not sha256:<64 hex>")
    with tempfile.TemporaryDirectory() as tmp:
        context, metadata = Path(tmp) / "context", Path(tmp) / "metadata.json"
        write_context(Path(args.init_file), args.version, context)
        print(f"::group::Stamping {args.registry}/{IMAGE}@{args.base_digest} as {args.version}", flush=True)
        cmd = build_command(args.registry, args.base_digest, args.version, context, metadata)
        if subprocess.run(cmd).returncode != 0:
            raise ReleaseImageError("version layer build failed")
        digest = json.loads(metadata.read_text()).get("containerimage.digest")
        print("::endgroup::", flush=True)
    if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
        raise ReleaseImageError(f"build produced digest {digest!r}, not sha256:<64 hex>")
    ref = f"{args.registry}/{IMAGE}@{digest}"
    raw = fetch_raw(ref)
    if digest_of(raw) != digest:
        raise ReleaseImageError(f"{ref}: registry bytes hash to {digest_of(raw)}")
    verify_index(raw)
    check_one_layer(args.registry, args.base_digest, digest)
    check_reported_version(ref, args.version)
    return digest


def write_summary(path: str | None, registry: str, version: str, base: str, stamped: str) -> None:
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        handle.write("\n".join([f"## CLI image stamped {version}", "", "| | Digest |", "|---|---|",
                                f"| `{registry}/{IMAGE}` from main | `{base}` |",
                                f"| with `__version__` layer | `{stamped}` |", ""]))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--registry", required=True)
    parser.add_argument("--base-digest", required=True, help="CLI index digest main built (CLI_DIGEST)")
    parser.add_argument("--version", required=True, help="version release-it is about to cut")
    parser.add_argument("--init-file", default="argus/__init__.py")
    args = parser.parse_args(argv)
    try:
        digest = stamp(args)
    except ReleaseImageError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1
    write_kv(os.environ.get("GITHUB_ENV"), {"ARGUS_DIGEST_CLI": digest, "CLI_DIGEST": digest})
    write_summary(os.environ.get("GITHUB_STEP_SUMMARY"), args.registry, args.version, args.base_digest, digest)
    print(f"{args.registry}/{IMAGE}@{digest} reports argus {args.version}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

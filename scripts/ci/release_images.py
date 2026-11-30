#!/usr/bin/env python3
"""Build the images natively per platform and assemble each multi-arch index.

The Build Images workflow runs on every push to main (ADR-598). It builds
the images whose inputs changed on a runner of each architecture (no QEMU),
pushes them by digest with no tag, then gives every image a ``sha-<12>`` tag
for the commit: a new index for rebuilt images, the previous commit's index
re-tagged for unchanged ones. Two subcommands, one per job:

``build``     on a ``linux/amd64`` or ``linux/arm64`` runner: build and push
              the listed images for that platform only, and write
              ``digests={"<image>": "sha256:..."}`` to ``$GITHUB_OUTPUT``.
              Refuses to run on a runner of the wrong architecture, so a
              changed ``runs-on`` fails instead of quietly emulating.
``assemble``  ``imagetools create`` the index for rebuilt images, re-tag the
              previous index for the rest, check every index holds exactly
              one manifest per platform (and nothing else but attestations),
              and write the digests to ``$GITHUB_OUTPUT``.

No build cache is read or written. Stdlib only, so the build jobs need no
dependency install.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform as host
import re
import subprocess
import sys
import tempfile
from pathlib import Path

# Image short name and Dockerfile. The one list every release step uses;
# tests/unit/test_image_sboms.py checks each has its attest steps.
IMAGES = (
    ("scanner-bandit", "docker/Dockerfile.bandit"),
    ("scanner-opengrep", "docker/Dockerfile.opengrep"),
    ("scanner-supply-chain", "docker/Dockerfile.supply-chain"),
    ("cli", "docker/Dockerfile.cli"),
    ("scanner-mumps", "docker/Dockerfile.mumps"),
)
IMAGE_NAMES = tuple(name for name, _ in IMAGES)
PLATFORMS = ("linux/amd64", "linux/arm64")
HOST_ARCH = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
ATTESTATION_MANIFEST = "attestation-manifest"
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
SHA_TAG_RE = re.compile(r"sha-[0-9a-f]{12}")
COMMIT_RE = re.compile(r"[0-9a-f]{40}")


class ReleaseImageError(Exception):
    """A build, index or handoff check failed."""


def sha_tag(commit: str) -> str:
    if not COMMIT_RE.fullmatch(commit):
        raise ReleaseImageError(f"commit {commit!r} is not a full sha")
    return f"sha-{commit[:12]}"


def run(cmd: list[str]) -> bytes:
    result = subprocess.run(cmd, capture_output=True)
    if result.returncode != 0:
        raise ReleaseImageError(f"{' '.join(cmd[:4])} failed: {result.stderr.decode().strip()}")
    return result.stdout


def fetch_raw(ref: str) -> bytes:
    return run(["docker", "buildx", "imagetools", "inspect", "--raw", ref])


def digest_of(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def write_kv(path: str | None, pairs: dict[str, str]) -> None:
    if not path:
        raise ReleaseImageError("GITHUB_OUTPUT / GITHUB_ENV is not set")
    with open(path, "a", encoding="utf-8") as handle:
        for key, value in pairs.items():
            if "\n" in value:
                raise ReleaseImageError(f"{key} has a newline")
            handle.write(f"{key}={value}\n")


def check_digests(digests: object, label: str, names: tuple[str, ...] = IMAGE_NAMES) -> dict[str, str]:
    """``digests`` must map exactly ``names`` to sha256 digests."""
    if not isinstance(digests, dict) or set(digests) != set(names):
        raise ReleaseImageError(f"{label}: expected digests for {sorted(names)}, got {digests!r}")
    for image, digest in digests.items():
        if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
            raise ReleaseImageError(f"{label}: {image} digest {digest!r} is not sha256:<64 hex>")
    return digests


def load_digests(text: str, label: str, names: tuple[str, ...] = IMAGE_NAMES) -> dict[str, str]:
    try:
        return check_digests(json.loads(text or "{}"), label, names)
    except json.JSONDecodeError as exc:
        raise ReleaseImageError(f"{label}: not JSON ({exc})") from exc


def load_image_list(text: str) -> tuple[str, ...]:
    """A JSON list of image names, in release order, each one a known image."""
    try:
        listed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ReleaseImageError(f"images: not JSON ({exc})") from exc
    if not isinstance(listed, list) or not set(listed) <= set(IMAGE_NAMES) or len(set(listed)) != len(listed):
        raise ReleaseImageError(f"images: expected a list of {sorted(IMAGE_NAMES)}, got {listed!r}")
    return tuple(name for name in IMAGE_NAMES if name in listed)


# ── build ─────────────────────────────────────────────────────────────


def require_native(target: str, machine: str) -> None:
    arch = HOST_ARCH.get(machine.lower())
    if f"linux/{arch}" != target:
        raise ReleaseImageError(f"{target} build on a {machine} runner would be emulated")


def build_command(image, dockerfile, target, registry, commit, repo, metadata) -> list[str]:
    return [
        "docker", "buildx", "build",
        "--platform", target,
        "--output", f"type=image,name={registry}/{image},push-by-digest=true,name-canonical=true,push=true",
        "--metadata-file", str(metadata),
        "--label", f"org.opencontainers.image.revision={commit}",
        "--label", f"org.opencontainers.image.source=https://github.com/{repo}",
        "--file", dockerfile,
        ".",
    ]


def cmd_build(args) -> int:
    require_native(args.platform, host.machine())
    images = load_image_list(args.images)
    dockerfiles = dict(IMAGES)
    digests = {}
    with tempfile.TemporaryDirectory() as tmp:
        for image in images:
            metadata = Path(tmp) / f"{image}.json"
            print(f"::group::Building {image} ({args.platform})", flush=True)
            cmd = build_command(image, dockerfiles[image], args.platform, args.registry,
                                args.commit, args.repo, metadata)
            if subprocess.run(cmd).returncode != 0:
                raise ReleaseImageError(f"build failed for {image} ({args.platform})")
            digest = json.loads(metadata.read_text()).get("containerimage.digest")
            print(f"Pushed {args.registry}/{image}@{digest}\n::endgroup::", flush=True)
            digests[image] = digest
    check_digests(digests, f"build {args.platform}", images)
    write_kv(os.environ.get("GITHUB_OUTPUT"), {"digests": json.dumps(digests, sort_keys=True)})
    return 0


# ── assemble ──────────────────────────────────────────────────────────


def is_attestation(entry: dict) -> bool:
    annotations = entry.get("annotations") or {}
    return annotations.get("vnd.docker.reference.type") == ATTESTATION_MANIFEST


def platform_of(entry: dict) -> str:
    plat = entry.get("platform") or {}
    return f"{plat.get('os')}/{plat.get('architecture')}"


def platform_manifest(raw: bytes, digest: str, target: str) -> str:
    """The image manifest digest a per-platform push resolves to.

    With BuildKit's default provenance the push is an index holding the
    image plus its attestation; without, it is the image manifest itself.
    """
    if digest_of(raw) != digest:
        raise ReleaseImageError(f"{digest}: registry bytes hash to {digest_of(raw)}")
    entries = json.loads(raw).get("manifests")
    if entries is None:
        return digest
    images = [e for e in entries if not is_attestation(e)]
    if len(images) != 1 or platform_of(images[0]) != target:
        found = [platform_of(e) for e in images]
        raise ReleaseImageError(f"{digest}: expected one {target} image, found {found}")
    return images[0]["digest"]


def verify_index(raw: bytes, expected: dict[str, str] | None = None) -> None:
    """The index holds exactly one image manifest per platform.

    ``expected`` (platform -> manifest digest) also pins which manifests;
    a re-tagged index has none, so only its platforms are checked.
    Anything else in the index must be an attestation for one of the images.
    """
    entries = json.loads(raw).get("manifests") or []
    found = {}
    for entry in entries:
        if not is_attestation(entry):
            found.setdefault(platform_of(entry), []).append(entry["digest"])
    one_each = all(len(v) == 1 for v in found.values())
    if not one_each or (expected is None and set(found) != set(PLATFORMS)):
        raise ReleaseImageError(f"index platforms {found} != {list(PLATFORMS)}, one image each")
    if expected is not None and {plat: v[0] for plat, v in found.items()} != expected:
        raise ReleaseImageError(f"index platforms {found} != expected {expected}")
    subjects = {digests[0] for digests in found.values()}
    for entry in entries:
        if is_attestation(entry):
            ref = (entry.get("annotations") or {}).get("vnd.docker.reference.digest")
            if ref not in subjects:
                raise ReleaseImageError(f"attestation {entry['digest']} references {ref}, not a platform image")


def assemble_image(image: str, sources: dict[str, str], registry: str, tag: str) -> str:
    """Create ``<image>:<tag>`` from per-platform digests; return the index digest."""
    expected = {
        plat: platform_manifest(fetch_raw(f"{registry}/{image}@{digest}"), digest, plat)
        for plat, digest in sources.items()
    }
    refs = [f"{registry}/{image}@{sources[plat]}" for plat in PLATFORMS]
    run(["docker", "buildx", "imagetools", "create", "--tag", f"{registry}/{image}:{tag}", *refs])
    raw = fetch_raw(f"{registry}/{image}:{tag}")
    verify_index(raw, expected)
    return digest_of(raw)


def retag_image(image: str, registry: str, tag: str, previous_tag: str) -> str:
    """Point ``<image>:<tag>`` at the index ``<image>:<previous_tag>`` names."""
    run(["docker", "buildx", "imagetools", "create", "--tag", f"{registry}/{image}:{tag}",
         f"{registry}/{image}:{previous_tag}"])
    raw = fetch_raw(f"{registry}/{image}:{tag}")
    verify_index(raw)
    return digest_of(raw)


def write_summary(path: str | None, registry: str, tag: str, rows: dict[str, tuple[str, str]]) -> None:
    if not path:
        return
    lines = [f"## Images tagged `{tag}` (linux/amd64 + linux/arm64)", "",
             "| Image | Digest | Result |", "|-------|--------|--------|",
             *(f"| `{registry}/{image}` | `{digest}` | {how} |" for image, (digest, how) in rows.items()), ""]
    with open(path, "a", encoding="utf-8") as handle:
        handle.write("\n".join(lines))


def cmd_assemble(args) -> int:
    tag = sha_tag(args.commit)
    rebuilt = load_image_list(args.images)
    reused = tuple(name for name in IMAGE_NAMES if name not in rebuilt)
    previous_tag = ""
    if reused:
        previous_tag = sha_tag(args.previous_commit or "")
    per_platform = {
        "linux/amd64": load_digests(args.amd64, "linux/amd64 digests", rebuilt),
        "linux/arm64": load_digests(args.arm64, "linux/arm64 digests", rebuilt),
    }
    rows = {}
    for image in IMAGE_NAMES:
        if image in rebuilt:
            sources = {plat: per_platform[plat][image] for plat in PLATFORMS}
            rows[image] = (assemble_image(image, sources, args.registry, tag), "built")
        else:
            rows[image] = (retag_image(image, args.registry, tag, previous_tag), "reused")
        print(f"{args.registry}/{image}:{tag} -> {rows[image][0]} ({rows[image][1]})")
    write_summary(os.environ.get("GITHUB_STEP_SUMMARY"), args.registry, tag, rows)
    write_kv(os.environ.get("GITHUB_OUTPUT"), {
        "digests": json.dumps({image: digest for image, (digest, _) in rows.items()}, sort_keys=True),
        "sha_tag": tag,
    })
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    build = sub.add_parser("build", help="build and push the listed images for one platform, by digest")
    build.add_argument("--platform", required=True, choices=PLATFORMS)
    build.add_argument("--images", required=True, help="JSON list of images to build")
    build.add_argument("--registry", required=True)
    build.add_argument("--commit", required=True)
    build.add_argument("--repo", required=True)
    build.set_defaults(func=cmd_build)

    assemble = sub.add_parser("assemble", help="tag every image sha-<12>: new index or re-tag")
    assemble.add_argument("--registry", required=True)
    assemble.add_argument("--commit", required=True)
    assemble.add_argument("--previous-commit", default="", help="commit whose sha- tag unchanged images reuse")
    assemble.add_argument("--images", required=True, help="JSON list of images that were rebuilt")
    assemble.add_argument("--amd64", default="", help="digests JSON from the linux/amd64 build")
    assemble.add_argument("--arm64", default="", help="digests JSON from the linux/arm64 build")
    assemble.set_defaults(func=cmd_assemble)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except ReleaseImageError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

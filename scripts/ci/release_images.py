#!/usr/bin/env python3
"""Build the release images natively per platform and assemble each index.

The Release workflow builds every image on a runner of its own
architecture (no QEMU), pushes it by digest with no tag, then joins the
per-platform images into one multi-arch index under the run's
``build-<sha12>-<run>`` tag (ADR-592). Three subcommands, one per job:

``build``     on a ``linux/amd64`` or ``linux/arm64`` runner: build and push
              every image for that platform only, and write
              ``digests={"<image>": "sha256:..."}`` to ``$GITHUB_OUTPUT``.
              Refuses to run on a runner of the wrong architecture, so a
              changed ``runs-on`` fails instead of quietly emulating.
``assemble``  ``imagetools create`` the index from both platforms' digests,
              check it holds exactly one manifest per platform (the ones
              just pushed) and nothing else but their attestations, and
              write the index digests and build tag to ``$GITHUB_OUTPUT``.
``export``    in the release job: check the ``assemble`` outputs and the
              checked-out commit, then write ``BUILD_TAG``, ``IMAGE_NAMES``,
              ``ARGUS_DIGEST_<KEY>`` (release-it's after:bump hook) and
              ``<KEY>_DIGEST`` (SBOM and signing steps) to ``$GITHUB_ENV``.

No build cache is read or written: the release path stays cache-free.
Stdlib only, so the build jobs need no dependency install.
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
BUILD_TAG_RE = re.compile(r"build-[0-9a-f]{12}-[0-9]+")
COMMIT_RE = re.compile(r"[0-9a-f]{40}")


class ReleaseImageError(Exception):
    """A build, index or handoff check failed."""


def env_key(image: str) -> str:
    return image.upper().replace("-", "_")


def build_tag(commit: str, run_id: str) -> str:
    return f"build-{commit[:12]}-{run_id}"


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


def check_digests(digests: object, label: str) -> dict[str, str]:
    """``digests`` must map exactly the release images to sha256 digests."""
    if not isinstance(digests, dict) or set(digests) != set(IMAGE_NAMES):
        raise ReleaseImageError(f"{label}: expected digests for {sorted(IMAGE_NAMES)}, got {digests!r}")
    for image, digest in digests.items():
        if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
            raise ReleaseImageError(f"{label}: {image} digest {digest!r} is not sha256:<64 hex>")
    return digests


def load_digests(text: str, label: str) -> dict[str, str]:
    try:
        return check_digests(json.loads(text), label)
    except json.JSONDecodeError as exc:
        raise ReleaseImageError(f"{label}: not JSON ({exc})") from exc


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
    digests = {}
    with tempfile.TemporaryDirectory() as tmp:
        for image, dockerfile in IMAGES:
            metadata = Path(tmp) / f"{image}.json"
            print(f"::group::Building {image} ({args.platform})", flush=True)
            cmd = build_command(image, dockerfile, args.platform, args.registry,
                                args.commit, args.repo, metadata)
            if subprocess.run(cmd).returncode != 0:
                raise ReleaseImageError(f"build failed for {image} ({args.platform})")
            digest = json.loads(metadata.read_text()).get("containerimage.digest")
            print(f"Pushed {args.registry}/{image}@{digest}\n::endgroup::", flush=True)
            digests[image] = digest
    check_digests(digests, f"build {args.platform}")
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


def verify_index(raw: bytes, expected: dict[str, str]) -> None:
    """The index holds exactly ``expected`` (platform -> manifest digest).

    Anything else must be an attestation for one of those manifests.
    """
    entries = json.loads(raw).get("manifests") or []
    images = [e for e in entries if not is_attestation(e)]
    found = {}
    for entry in images:
        found.setdefault(platform_of(entry), []).append(entry["digest"])
    if found != {plat: [digest] for plat, digest in expected.items()}:
        raise ReleaseImageError(f"index platforms {found} != expected {expected}")
    subjects = set(expected.values())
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


def write_summary(path: str | None, registry: str, tag: str, index: dict[str, str]) -> None:
    if not path:
        return
    rows = [f"| `{registry}/{image}:{tag}` | `{digest}` |" for image, digest in index.items()]
    lines = ["## Release images (linux/amd64 + linux/arm64)", "", "| Image | Index digest |",
             "|-------|--------------|", *rows, ""]
    with open(path, "a", encoding="utf-8") as handle:
        handle.write("\n".join(lines))


def cmd_assemble(args) -> int:
    if not COMMIT_RE.fullmatch(args.commit):
        raise ReleaseImageError(f"commit {args.commit!r} is not a full sha")
    per_platform = {
        "linux/amd64": load_digests(args.amd64, "linux/amd64 digests"),
        "linux/arm64": load_digests(args.arm64, "linux/arm64 digests"),
    }
    tag = build_tag(args.commit, args.run_id)
    index = {}
    for image in IMAGE_NAMES:
        sources = {plat: per_platform[plat][image] for plat in PLATFORMS}
        index[image] = assemble_image(image, sources, args.registry, tag)
        print(f"{args.registry}/{image}:{tag} -> {index[image]} (linux/amd64 + linux/arm64)")
    write_summary(os.environ.get("GITHUB_STEP_SUMMARY"), args.registry, tag, index)
    write_kv(os.environ.get("GITHUB_OUTPUT"), {
        "digests": json.dumps(index, sort_keys=True),
        "build_tag": tag,
        "commit": args.commit,
    })
    return 0


# ── export ────────────────────────────────────────────────────────────


def export_pairs(digests_json: str, tag: str, built_commit: str, head_commit: str) -> dict[str, str]:
    digests = load_digests(digests_json, "index digests")
    if not BUILD_TAG_RE.fullmatch(tag):
        raise ReleaseImageError(f"build tag {tag!r} is not build-<sha12>-<run>")
    if built_commit != head_commit:
        raise ReleaseImageError(f"images were built from {built_commit}, but this job has {head_commit}")
    if tag != build_tag(built_commit, tag.rsplit("-", 1)[1]):
        raise ReleaseImageError(f"build tag {tag} does not name commit {built_commit}")
    pairs = {"BUILD_TAG": tag, "IMAGE_NAMES": " ".join(IMAGE_NAMES)}
    for image in IMAGE_NAMES:
        pairs[f"ARGUS_DIGEST_{env_key(image)}"] = digests[image]
        pairs[f"{env_key(image)}_DIGEST"] = digests[image]
    return pairs


def cmd_export(args) -> int:
    head = run(["git", "rev-parse", "HEAD"]).decode().strip()
    pairs = export_pairs(args.digests, args.build_tag, args.commit, head)
    write_kv(os.environ.get("GITHUB_ENV"), pairs)
    print(f"Images from {args.build_tag}: {pairs['IMAGE_NAMES']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    build = sub.add_parser("build", help="build and push every image for one platform, by digest")
    build.add_argument("--platform", required=True, choices=PLATFORMS)
    build.add_argument("--registry", required=True)
    build.add_argument("--commit", required=True)
    build.add_argument("--repo", required=True)
    build.set_defaults(func=cmd_build)

    assemble = sub.add_parser("assemble", help="create and check each multi-arch index")
    assemble.add_argument("--registry", required=True)
    assemble.add_argument("--commit", required=True)
    assemble.add_argument("--run-id", required=True)
    assemble.add_argument("--amd64", required=True, help="digests JSON from the linux/amd64 build")
    assemble.add_argument("--arm64", required=True, help="digests JSON from the linux/arm64 build")
    assemble.set_defaults(func=cmd_assemble)

    export = sub.add_parser("export", help="write the assemble outputs to $GITHUB_ENV")
    export.add_argument("--digests", required=True)
    export.add_argument("--build-tag", required=True)
    export.add_argument("--commit", required=True)
    export.set_defaults(func=cmd_export)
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

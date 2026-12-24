#!/usr/bin/env python3
"""Check that the key tables in docs/config-reference.md match the declarations.

The tables are generated from ``argus/core/config_options.py``, the same
declarations ``argus validate`` and ``argus-config.schema.json`` come from
(ADR-622). Each table sits between ``BEGIN GENERATED`` / ``END GENERATED``
markers; the prose around them is hand-written.

Descriptions come from ``DOCS`` below when an entry exists (longer text with
links, for this page only), otherwise from the option's ``help``. A ``DOCS``
entry for a key that is no longer declared fails the check, so the text
can't outlive the key.

Usage:
    python -m scripts.ci.check_config_docs          # check only
    python -m scripts.ci.check_config_docs --fix    # regenerate the tables
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent.parent
DOCS_PATH = REPO_ROOT / "docs" / "config-reference.md"

sys.path.insert(0, str(REPO_ROOT))

FIX_COMMAND = "python -m scripts.ci.check_config_docs --fix"

# Page-only descriptions, keyed by the option's path in argus.yml:
#   scanners.<key>             a key every scanner accepts
#   scanners.<scanner>.<key>   a key one scanner reads
#   <block>.<key>              a key in reporting, execution, view or containers
#   containers.images.<key>    a key of an image object
DOCS: dict[str, str] = {
    "scanners.enabled": "Set `false` to skip the scanner.",
    "scanners.path": (
        "Path to scan, relative to the repository root. `argus scan --path` overrides it for every "
        "scanner. Finding locations are always relative to the repository root (e.g. `infra/main.tf:4`)."
    ),
    "scanners.severity_threshold": (
        "Replaces `reporting.severity_threshold` for this scanner's findings; `none` means this scanner "
        "never fails the run. Unset uses the global threshold. See [Failure Control](failure-control.md)."
    ),
    "scanners.config_file": (
        "The tool's own config file, relative to the repo root. Passed with the tool's config flag, so it "
        "works in Docker too. When unset, Argus looks for the tool's usual file at the scan root (see below)."
    ),
    "scanners.exclude": (
        "Comma-separated patterns for paths to skip. A pattern with no slash (`build`, `*.min.js`) matches a "
        "whole file or folder name at any depth, so `build` skips `build/` and `src/build/` but not "
        "`builder.py`; write `*build*` to match part of a name. A pattern with a slash (`src/vendor`, "
        "`**/tests/**`) matches whole folders in a row at any depth, and a leading `/` anchors it to the "
        "repository root. Everything under a matched folder is skipped, and `!pattern` brings a path back. "
        "Counts of what was skipped, by pattern, are in `metadata.excluded` of `argus-results.json`."
    ),
    "scanners.skip_check": (
        "Rule IDs to drop. Passed to the tool when it has a skip flag (`checkov --skip-check`, "
        "`bandit --skip`); filtered after the scan otherwise. `trivy-iac` accepts both `AWS-0017` and "
        "`AVD-AWS-0017`."
    ),
    "scanners.container.image_ref": (
        "Image to scan (e.g. `myapp:latest`). For several images, use the [`containers`](#containers) block."
    ),
    "scanners.container.scanners": (
        "Comma-separated sub-scanners: `trivy`, `grype`, `syft`, `exposure`, `services`. "
        "See [Sub-scanner selection](#sub-scanner-selection)."
    ),
    "scanners.container.vex": (
        "OpenVEX document(s); `not_affected` / `fixed` findings are filtered at the source (`--vex`). "
        "Missing files are logged and skipped."
    ),
    "scanners.container.expose_warn_ports": (
        "Replaces the built-in port watchlist for the `exposure` sub-scanner. `[]` demotes every declared "
        "port to INFO. Entries are `\"PORT/PROTO\"`; a bare `\"PORT\"` means tcp."
    ),
    "scanners.container.expose_ignore_ports": "Ports to suppress entirely (ports the team has accepted).",
    "scanners.container.services_warn": (
        "Replaces the built-in service watchlist for the `services` sub-scanner. `[]` demotes every "
        "service to INFO. Case-insensitive."
    ),
    "scanners.container.services_ignore": (
        "Services to suppress entirely (e.g. `cron`, `rsyslog`). Case-insensitive."
    ),
    "scanners.zap.scan_type": "Set to `api` automatically when `api_spec` is given.",
    "scanners.zap.api_spec": "OpenAPI / Swagger spec URL or path; switches to `zap-api-scan.py`.",
    "scanners.zap.rules_file": "ZAP `.tsv` ignore-rules file, mounted at `/zap/wrk/rules.tsv`.",
    "scanners.zap.cmd_options": "Extra ZAP CLI flags, appended after the built-in ones.",
    "scanners.zap.max_duration_minutes": "Hard cap on scan time (`-T <minutes>`).",
    "scanners.zap.auth": "Web-app login. See [Web-app authentication](#web-app-authentication-zap).",
    "scanners.zap.registry_username": (
        "Passed to the ZAP container as `ZAP_REGISTRY_USERNAME`. Nothing in the scan uses it yet."
    ),
    "scanners.zap.registry_password": (
        "Passed to the ZAP container as `ZAP_REGISTRY_PASSWORD`. Nothing in the scan uses it yet."
    ),
    "scanners.supply-chain.github_token": (
        "Token for zizmor's online audits. Local backend only; defaults to `$GITHUB_TOKEN`."
    ),
    "scanners.checkov.framework": "Framework filter (e.g. `terraform`, `kubernetes`).",
    "scanners.trivy.ignore_file": (
        "Trivy ignore file (`--ignorefile`). Defaults to `.trivyignore`, `.trivyignore.yaml` or "
        "`.trivyignore.yml` at the scan root."
    ),
    "scanners.trivy-iac.ignore_file": (
        "Trivy ignore file (`--ignorefile`). Defaults to `.trivyignore`, `.trivyignore.yaml` or "
        "`.trivyignore.yml` at the scan root."
    ),
    "reporting.formats": (
        "Reports to write: any registered reporter, the same choices as `argus scan --format` in the "
        "[CLI Reference](cli-reference.md)."
    ),
    "reporting.severity_threshold": (
        "Findings at or above this level make the exit code non-zero. Unset means never. A scanner's own "
        "`severity_threshold` replaces it for that scanner."
    ),
    "reporting.output_dir": "Where report files go.",
    "reporting.keep_raw": (
        "Keep each scanner's raw output under `<output_dir>/raw/<scanner>/`. Off by default because raw "
        "output from tools like `gitleaks` contains the matched secrets; `argus-results.json` is always "
        "written and redacted. `--keep-raw` / `--no-keep-raw` override it."
    ),
    "reporting.attest": (
        "Sign a scan attestation with cosign (keyless; needs cosign on PATH and ambient OIDC). See "
        "[Security → Signing the attestation](security.md#signing-the-attestation-cosign-opt-in)."
    ),
    "execution.backend": "See [Execution backend](#execution-backend).",
    "execution.pull_policy": "See [Pull policy](troubleshooting/docker.md#pull-policy).",
    "execution.registry": (
        "Pull every scanner image from this registry instead (e.g. `registry.internal.corp/argus`); the "
        "rest of the image path is kept."
    ),
    "execution.registry_map": (
        "One mirror per upstream host (`docker.io`, `ghcr.io`, ...), for Harbor / Artifactory / ECR proxy "
        "caches. Wins over `registry`; unmapped hosts fall through to `registry`, then the original. See "
        "[Registry mirrors](troubleshooting/docker.md#air-gapped-runners-and-registry-mirrors)."
    ),
    "execution.prewarm_images": (
        "Pull images in the background at startup so scanners don't wait on the registry. Turn off on "
        "metered connections."
    ),
    "execution.prewarm_workers": "Parallel pulls for pre-warming. Lower it for strict registry rate limits.",
    "execution.verify_image_signatures": (
        "Verify the cosign signatures of the images Argus publishes when they're pulled. Set `false` only "
        "where Sigstore is unreachable; see "
        "[Security → Opting out](security.md#opting-out-air-gapped-environments)."
    ),
    "view.cve_source": "Where `argus view` links a CVE ID.",
    "view.open_location": "Whether `argus view` opens a finding's file locally, on the remote, or asks.",
    "view.editor": (
        "Command `argus view` uses to open a finding's file. Unset tries `$VISUAL`, `$EDITOR`, then VS Code."
    ),
    "containers.images": "Images to scan. See [Image object](#image-object).",
    "containers.discover": "Find Dockerfiles, build them and scan the results.",
    "containers.search_paths": "Where `discover` looks for Dockerfiles.",
    "containers.scanners": (
        "Sub-scanners, as a list or a comma-separated string: `trivy`, `grype`, `syft`, `exposure`, "
        "`services`. Unknown or empty is an error; see [Sub-scanner selection](#sub-scanner-selection)."
    ),
    "containers.platform": (
        "Platform to scan, e.g. `linux/arm64`. Unset means resolve it from the registry. See "
        "[Scanning a foreign architecture](#scanning-a-foreign-architecture)."
    ),
    "containers.vex": "OpenVEX document(s) passed to Trivy and Grype. Same as `--vex`.",
    "containers.trivy_ignore_file": (
        "Trivy ignore file (`--ignorefile`), with rules scopable to one file. See "
        "[Ignoring findings](#ignoring-findings-in-image-scans)."
    ),
    "containers.grype_config_file": (
        "Grype config (`-c`), with ignore rules scopable to one file. See "
        "[Ignoring findings](#ignoring-findings-in-image-scans)."
    ),
    "containers.registry_username": (
        "Default registry credentials, used for any image no `registry_auth` entry matches."
    ),
    "containers.registry_password": (
        "Default registry credentials, used for any image no `registry_auth` entry matches."
    ),
    "containers.registry_auth": (
        "Credentials per registry or path prefix. See [Per-registry credentials](#per-registry-credentials)."
    ),
    "containers.output_dir": "Where container scan results go.",
    "containers.images.image": (
        "Image reference to pull and scan (e.g. `nginx:1.25`, `ghcr.io/org/app@sha256:...`)."
    ),
    "containers.images.dockerfile": (
        "Dockerfile to build locally, then scan. Mutually exclusive with `image`. The build isn't pushed "
        "anywhere."
    ),
    "containers.images.context": "Build context for `dockerfile`.",
    "containers.images.name": "Name for the built image in reports. Build entries only.",
    "containers.images.cleanup": (
        "Remove this image after the scan. Unset uses the engine default; `false` keeps, for example, a "
        "large base image cached between runs."
    ),
}

# The containers block hands these to the same exposure / services helpers as
# scanners.container, so they mean the same thing; reuse the text.
for _key in ("expose_warn_ports", "expose_ignore_ports", "services_warn", "services_ignore"):
    DOCS[f"containers.{_key}"] = DOCS[f"scanners.container.{_key}"]


def _begin(name: str) -> str:
    return f"<!-- BEGIN GENERATED: config table {name} ({FIX_COMMAND}) -->"


def _end(name: str) -> str:
    return f"<!-- END GENERATED: config table {name} -->"


def _type(opt) -> str:
    if opt.schema is not None and "oneOf" in opt.schema:
        return "string \\| list[string]"
    return {
        "bool": "boolean",
        "int": "integer",
        "rule_ids": "string \\| list[string]",
        "string_list": "list[string]",
        "port_list": "list[string]",
        "mapping": "mapping",
        "object": "mapping",
        "object_list": "list of mappings",
        "severity": "[severity](#severity-levels)",
    }.get(opt.kind, "string")


def _cell(text: str) -> str:
    """Escape a table cell: a bare ``|`` would end the cell."""
    return text.replace("|", "\\|")


def _default(opt) -> str:
    return "" if opt.default is None else _cell(f"`{json.dumps(opt.default)}`")


def _description(opt, path: str) -> str:
    text = DOCS.get(path) or opt.help or opt.label
    if not text.endswith("."):
        text += "."
    if opt.kind == "enum" and opt.choices:
        choices = ", ".join(f"`{c}`" for c in opt.choices)
        text = f"One of {choices}. {text}"
    if opt.secret:
        text += (
            f" Prefer `{opt.key}_env`, the **name** of an environment variable; see "
            "[Credential fields](#credential-fields)."
        )
    if opt.no_effect:
        text = "Accepted but has no effect."
    return _cell(text)


def _key(opt) -> str:
    return ", ".join(f"`{k}`" for k in opt.keys)


def _table(options, path_prefix: str, *, default_column: bool = True) -> str:
    if default_column:
        lines = ["| Property | Type | Default | Description |", "|---|---|---|---|"]
    else:
        lines = ["| Property | Type | Description |", "|---|---|---|"]
    for opt in options:
        desc = _description(opt, f"{path_prefix}.{opt.key}")
        if default_column:
            lines.append(f"| {_key(opt)} | {_type(opt)} | {_default(opt)} | {desc} |")
        else:
            lines.append(f"| {_key(opt)} | {_type(opt)} | {desc} |")
    return "\n".join(lines)


def _scanner_own_options() -> list[tuple[str, list]]:
    """(scanner, its keys beyond the common ones) for every scanner that has some."""
    from argus.core.config_options import BASE_OPTIONS, scanner_config_options
    from argus.scanners import SCANNER_REGISTRY

    base = {o.key for o in BASE_OPTIONS}
    out = []
    for name, cls in sorted(SCANNER_REGISTRY.items()):
        own = [o for o in scanner_config_options(name, cls) if o.key not in base]
        if own:
            out.append((name, own))
    return out


def _scanner_specific() -> str:
    sections = []
    for name, own in _scanner_own_options():
        sections.append(
            f"<details>\n<summary><strong><code>{name}</code></strong></summary>\n\n"
            f"{_table(own, f'scanners.{name}')}\n\n</details>"
        )
    return "\n\n".join(sections)


def generate_blocks() -> dict[str, str]:
    """Table name -> generated Markdown (without markers)."""
    from argus.core.config_options import BASE_OPTIONS, BLOCK_OPTIONS, child_options

    return {
        "scanners-common": _table(BASE_OPTIONS, "scanners"),
        "scanners-specific": _scanner_specific(),
        "reporting": _table(BLOCK_OPTIONS["reporting"], "reporting"),
        "execution": _table(BLOCK_OPTIONS["execution"], "execution"),
        "view": _table(BLOCK_OPTIONS["view"], "view"),
        "containers": _table(BLOCK_OPTIONS["containers"], "containers"),
        "image-object": _table(
            child_options(BLOCK_OPTIONS["containers"], "images"), "containers.images", default_column=False,
        ),
    }


def rendered_paths() -> set[str]:
    """Every path whose DOCS text appears on the page.

    Built from the same option lists generate_blocks() renders, so a DOCS
    entry for a key that isn't shown (a common key under one scanner, or a
    key with no effect, whose text is fixed) counts as orphaned.
    """
    from argus.core.config_options import BASE_OPTIONS, BLOCK_OPTIONS, child_options

    tables = [(BASE_OPTIONS, "scanners")]
    tables += [(own, f"scanners.{name}") for name, own in _scanner_own_options()]
    tables += [(BLOCK_OPTIONS[b], b) for b in ("reporting", "execution", "view", "containers")]
    tables.append((child_options(BLOCK_OPTIONS["containers"], "images"), "containers.images"))
    return {f"{prefix}.{o.key}" for options, prefix in tables for o in options if not o.no_effect}


def orphaned_docs() -> list[str]:
    """DOCS entries for keys that are no longer declared."""
    return sorted(set(DOCS) - rendered_paths())


def splice(page: str, blocks: dict[str, str]) -> str:
    """Replace each marked block in ``page``.

    Raises ValueError unless each BEGIN and END marker appears exactly once:
    a second copy would never be regenerated and would go stale silently.
    """
    for name, body in blocks.items():
        begin, end = _begin(name), _end(name)
        for marker in (begin, end):
            count = page.count(marker)
            if count > 1:
                raise ValueError(f"marker '{marker}' appears {count} times; keep one")
        pattern = re.compile(re.escape(begin) + r".*?" + re.escape(end), re.S)
        if not pattern.search(page):
            raise ValueError(f"markers for '{name}' not found")
        page = pattern.sub(lambda _m: f"{begin}\n{body}\n{end}", page, count=1)
    return page


def main() -> int:
    fix_mode = "--fix" in sys.argv

    orphans = orphaned_docs()
    if orphans:
        print("ERROR: DOCS in scripts/ci/check_config_docs.py describes keys that aren't declared:")
        for path in orphans:
            print(f"  {path}")
        return 1

    if not DOCS_PATH.exists():
        print(f"ERROR: {DOCS_PATH} does not exist.")
        return 1

    raw = DOCS_PATH.read_bytes().decode("utf-8")
    newline = "\r\n" if "\r\n" in raw else "\n"
    page = raw.replace("\r\n", "\n")
    try:
        updated = splice(page, generate_blocks())
    except ValueError as exc:
        print(f"ERROR: {DOCS_PATH.name}: {exc}.")
        return 1

    if updated == page:
        print(f"{DOCS_PATH.name} key tables are up to date.")
        return 0
    if fix_mode:
        DOCS_PATH.write_bytes(updated.replace("\n", newline).encode("utf-8"))
        print(f"Updated {DOCS_PATH}")
        return 0
    print(f"ERROR: the key tables in {DOCS_PATH.name} are out of date with argus/core/config_options.py.")
    print(f"Run: {FIX_COMMAND}")
    return 1


if __name__ == "__main__":
    sys.exit(main())

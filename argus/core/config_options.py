"""Machine-readable description of every Argus config knob — the *config surface*.

Argus config is otherwise free-form passthrough: each scanner reads whatever keys
it wants from its ``config`` dict. That's flexible but opaque — a UI (the Console,
Argus Cloud) can't know that Checkov's rule-skip knob is ``skip_check`` while
Gitleaks' is a native ``.gitleaksignore``. This module makes those knobs explicit
and *versioned in the wheel*, so any consumer renders an accurate config editor
for the exact installed Argus version — no separate schema to keep in sync.

Two layers:

* **Common options** (:data:`BASE_OPTIONS`) apply to every scanner.
* **Per-scanner options** are declared on the scanner class as ``config_options``
  (a list of :class:`ConfigOption`), merged on top of the base. A scanner with no
  declaration still surfaces the base knobs, so a newly added scanner needs no
  change here.

:func:`config_surface` assembles everything (version + JSON schema + registry +
per-scanner options) into one dict — the single call an external consumer makes.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

#: How a knob is edited — drives the input widget a UI renders.
OPTION_KINDS = (
    "bool",
    "string",
    "path",
    "path_globs",  # comma-separated paths/globs (Argus ``exclude``)
    "rule_ids",  # comma-separated rule/check IDs (e.g. Checkov ``skip_check``)
    "severity",  # one of SEVERITY_LEVELS
    "enum",  # one of ``choices``
    "config_file",  # path to a tool-native config file
    "string_list",  # list of strings
    "port_list",  # list of "PORT/PROTO"
)

#: Kinds that only describe argus.yml's shape (for ``argus validate`` and the
#: editor schema). :func:`config_surface` leaves options of these kinds out, so
#: a UI is only offered knobs it knows how to render.
SCHEMA_ONLY_KINDS = (
    "int",
    "mapping",  # free-form map of string keys
    "object",  # nested block; ``children`` lists its keys (None = free-form)
    "object_list",  # list of nested blocks described by ``children``
)

SEVERITY_LEVELS = ("critical", "high", "medium", "low", "none")


@dataclass(frozen=True)
class ConfigOption:
    """One ``argus.yml`` key: a scanner knob or a key in a top-level block.

    These declarations are the single source for which keys exist (ADR-622):
    ``argus validate`` takes its key sets from them, and
    ``argus-config.schema.json`` is generated from them.
    """

    key: str
    label: str
    kind: str = "string"
    help: str = ""
    #: True when setting this knob SUPPRESSES findings (rule/CVE/path ignore).
    #: A UI surfaces these as the "ignore this" controls.
    ignore: bool = False
    example: str | None = None
    choices: tuple[str, ...] | None = None
    default: Any = None
    #: A credential: either ``<key>`` (a literal) or ``<key>_env`` (the name of
    #: an environment variable) is accepted, resolved by
    #: ``argus.core.secrets.resolve_secret``.
    secret: bool = False
    #: Keys of an ``object`` / ``object_list`` option. None means free-form.
    children: tuple["ConfigOption", ...] | None = None
    #: Accepted for compatibility but read by nothing; ``argus validate`` warns.
    no_effect: bool = False
    #: The runtime lowercases an enum value before using it, so any case is valid.
    ignore_case: bool = False
    #: JSON-schema fragment that replaces the one derived from ``kind``, for
    #: keys that accept more than one shape (for example a path or a list).
    schema: dict[str, Any] | None = field(default=None, compare=False, hash=False)

    @property
    def keys(self) -> tuple[str, ...]:
        """The argus.yml keys this option accepts (credentials take two)."""
        return (self.key, f"{self.key}_env") if self.secret else (self.key,)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("schema", None)
        d.pop("ignore_case", None)
        return {
            k: v for k, v in d.items()
            if v not in (None, "", False) or k in ("key", "label", "kind") or (k == "default" and v is not None)
        }


@dataclass(frozen=True)
class NativeIgnore:
    """A scanner's *native* suppression mechanism, when Argus has no direct knob.

    e.g. Trivy respects a ``.trivyignore`` file and ``#trivy:ignore:<id>`` comments.
    A UI uses this to tell a user exactly how to ignore a finding at the source
    even when there's no ``argus.yml`` key for it.
    """

    file: str | None = None  # native ignore file, committed to the repo
    comment: str | None = None  # inline suppression comment
    help: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v}


#: Schema for keys that take one string or a list of strings.
_STRING_OR_LIST: dict[str, Any] = {
    "oneOf": [{"type": "string"}, {"type": "array", "items": {"type": "string"}}],
}


# ── Common knobs on every scanner ────────────────────────────────────────────

BASE_OPTIONS: tuple[ConfigOption, ...] = (
    ConfigOption("enabled", "Enabled", "bool", "Run this scanner. Disabled scanners are skipped.", default=True),
    ConfigOption("path", "Path", "path", "Path to scan, relative to the repo root.", example="src", default="."),
    ConfigOption(
        "severity_threshold",
        "Severity threshold",
        "severity",
        "Fail the scan at or above this severity (overrides the global threshold).",
        choices=SEVERITY_LEVELS,
    ),
    ConfigOption(
        "config_file",
        "Native config file",
        "config_file",
        "Path to the underlying tool's own config file.",
    ),
    ConfigOption(
        "exclude",
        "Exclude paths",
        "path_globs",
        "Comma-separated paths/globs to skip. A name like `build` matches a whole "
        "file or folder name at any depth; `src/vendor` matches whole folders in a row.",
        ignore=True,
        example="tests,docs,*.min.js",
    ),
    ConfigOption(
        "skip_check",
        "Skip rules",
        "rule_ids",
        "Comma-separated rule IDs to drop from results. Passed to the tool "
        "when it has a skip flag; filtered after the scan otherwise.",
        ignore=True,
        example="AVD-AWS-0017,CKV_AWS_1",
    ),
)


# ── Curated per-scanner knobs (source of truth, versioned in the wheel) ───────
#
# Keyed by registry name. A scanner MAY instead declare ``config_options`` /
# ``native_ignore`` on its class (merged first, so it wins) — new scanners can
# own their metadata; the current set is curated centrally for one-file review.
# Only knobs the scanner's ``build_args``/``scan`` actually READS are listed, so
# the UI never offers a no-op key.

_SCANNER_EXTRAS: dict[str, tuple[ConfigOption, ...]] = {
    "bandit": (
        ConfigOption("check", "Only these tests", "rule_ids", "Run only these bandit test IDs.", example="B201,B301"),
        ConfigOption(
            "skip_check", "Skip tests", "rule_ids",
            "Bandit test IDs to ignore (e.g. B311).", ignore=True, example="B311,B404",
        ),
    ),
    "checkov": (
        ConfigOption("framework", "Framework", "string", "Limit to one framework.", example="terraform"),
        ConfigOption("check", "Only these checks", "rule_ids", "Run only these check IDs.", example="CKV_AWS_20"),
        ConfigOption(
            "skip_check", "Skip checks", "rule_ids",
            "Check IDs to ignore (e.g. CKV_AWS_1).", ignore=True, example="CKV_AWS_1,CKV_AWS_20",
        ),
    ),
    "opengrep": (
        ConfigOption("config", "Rules", "string", "Semgrep-compatible rules (path or registry).", example="p/ci"),
    ),
    "osv": (
        ConfigOption("lockfile", "Lockfile", "path", "Scan a specific lockfile."),
        ConfigOption("recursive", "Recursive", "bool", "Recurse into subdirectories for lockfiles."),
    ),
    "grype": (
        ConfigOption(
            "vex", "OpenVEX docs", "config_file",
            "OpenVEX document(s) — path or list — to drop not_affected / fixed "
            "findings via grype --vex.", ignore=True, example=".vex/argus.openvex.json",
            schema=_STRING_OR_LIST,
        ),
    ),
    "trivy": (
        ConfigOption(
            "vex", "OpenVEX docs", "config_file",
            "OpenVEX document(s) — path or list — to drop not_affected / fixed "
            "findings via trivy --vex.", ignore=True, example=".vex/argus.openvex.json",
            schema=_STRING_OR_LIST,
        ),
        ConfigOption(
            "ignore_file", "Ignore file", "config_file",
            "Trivy ignore file. Defaults to .trivyignore / .trivyignore.yaml "
            "at the scan root.", ignore=True, example=".trivyignore",
        ),
    ),
    "trivy-iac": (
        ConfigOption(
            "ignore_file", "Ignore file", "config_file",
            "Trivy ignore file. Defaults to .trivyignore / .trivyignore.yaml "
            "at the scan root.", ignore=True, example=".trivyignore",
        ),
    ),
    "guarddog": (
        ConfigOption("rules", "Only these rules", "string_list", "Run only these GuardDog rules.", example="threat-npm-preinstall-script,typosquatting"),
        ConfigOption(
            "exclude_rules", "Exclude rules", "string_list",
            "GuardDog rule names to skip.", ignore=True, example="bundled_binary",
        ),
    ),
    "container": (
        ConfigOption("image_ref", "Image", "string", "Container image to scan.", example="myapp:latest"),
        ConfigOption(
            "scanners", "Sub-scanners", "string", "Comma-separated.",
            example="trivy,grype,syft,exposure,services", schema=_STRING_OR_LIST,
        ),
        ConfigOption(
            "expose_ignore_ports", "Ignore ports", "port_list",
            "Exposed ports to suppress entirely.", ignore=True, example="22/tcp,3306/tcp",
        ),
        ConfigOption(
            "services_ignore", "Ignore services", "string_list",
            "Declared services to suppress (case-insensitive).", ignore=True, example="cron,rsyslog",
        ),
        ConfigOption("expose_warn_ports", "Warn ports", "port_list", "Override the WARN-list of exposed ports."),
        ConfigOption("services_warn", "Warn services", "string_list", "Override the WARN-list of services."),
        ConfigOption(
            "vex", "OpenVEX docs", "config_file",
            "OpenVEX document(s) — path or list — passed to trivy + grype to drop "
            "not_affected / fixed findings.", ignore=True, example=".vex/argus.openvex.json",
            schema=_STRING_OR_LIST,
        ),
        ConfigOption(
            "platform", "Platform", "string",
            "Image platform to scan, as os/arch[/variant].", example="linux/arm64",
        ),
        ConfigOption("registry_username", "Registry username", help="Registry login for the image.", secret=True),
        ConfigOption("registry_password", "Registry password", help="Registry password or token.", secret=True),
    ),
    "zap": (
        ConfigOption("target_url", "Target URL", "string", "URL of the running app to scan."),
        ConfigOption("scan_type", "Scan type", "enum", choices=("baseline", "full", "api"), default="baseline"),
        ConfigOption("api_spec", "API spec", "string", "OpenAPI/Swagger spec URL or path (switches to API scan)."),
        ConfigOption(
            "rules_file", "Ignore rules", "config_file",
            "ZAP ignore-rules .tsv (suppress alert IDs).", ignore=True, example=".zap/rules.tsv",
        ),
        ConfigOption("max_duration_minutes", "Max duration (minutes)", "int", "Stop the scan after this many minutes."),
        ConfigOption("cmd_options", "Extra ZAP options", "string_list", "Passed verbatim to the ZAP command line."),
        ConfigOption("spider", "Spider", "bool", "Crawl the target first. Local backend only.", default=False),
        ConfigOption(
            "auth", "Web-app authentication", "object",
            "ZAP context file and the login it substitutes for {%username%} / {%password%}.",
            children=(
                ConfigOption("context_file", "Context file", "path", "ZAP context file (selectors, logged-in regex)."),
                ConfigOption("username", "Username", secret=True),
                ConfigOption("password", "Password", secret=True),
            ),
        ),
        ConfigOption("registry_username", "Registry username", help="Registry login for app images.", secret=True),
        ConfigOption("registry_password", "Registry password", help="Registry password or token.", secret=True),
        ConfigOption("healthcheck_url", "Health-check URL", no_effect=True),
        ConfigOption("app_image_ref", "App image", no_effect=True),
        ConfigOption("app_ports", "App ports", no_effect=True),
    ),
    "supply-chain": (
        ConfigOption(
            "zizmor_config", "Zizmor config", "config_file",
            "zizmor config file with rule suppressions.", ignore=True, example=".zizmor.yml",
        ),
        ConfigOption("run_actionlint", "Run actionlint", "bool", "Also run actionlint. Local backend only.", default=True),
        ConfigOption("persona", "zizmor persona", "string", "zizmor audit persona.", example="pedantic"),
        ConfigOption(
            "github_token", "GitHub token",
            help="Token for zizmor's online audits. Local backend only; defaults to $GITHUB_TOKEN.",
            secret=True,
        ),
    ),
    "promptfoo": (
        ConfigOption("openai_api_key", "OpenAI API key", secret=True),
        ConfigOption("anthropic_api_key", "Anthropic API key", secret=True),
        ConfigOption(
            "api_keys", "Other provider keys", "mapping",
            "Map of provider environment variable to the host variable that holds it.",
        ),
        ConfigOption("cmd_options", "Extra promptfoo options", "string_list", "Passed verbatim to promptfoo."),
    ),
    "mumps": (
        ConfigOption("extensions", "File extensions", "string_list", "Extensions treated as MUMPS source.", default=[".m"]),
        ConfigOption("profile", "Rule profile", "string", "One of the built-in rule profiles.", example="security-only"),
        ConfigOption(
            "rules", "Per-rule settings", "object",
            "Keyed by rule ID (for example M202): enabled, severity and rule-specific keys.",
        ),
        ConfigOption(
            "interprocedural", "Interprocedural analysis", "object",
            children=(
                ConfigOption("enabled", "Enabled", "bool", default=False),
                ConfigOption("max_depth", "Max depth", "int", default=1),
            ),
        ),
        ConfigOption(
            "taint_sources", "Taint sources", "object",
            children=(
                ConfigOption("formals_untrusted", "Treat formal parameters as untrusted", "bool", default=False),
                ConfigOption("patterns", "Source patterns", "string_list", "Regexes for extra taint sources."),
            ),
        ),
        ConfigOption("sanitizers", "Sanitizers", "string_list"),
        ConfigOption("known_external_vars", "Known external variables", "string_list"),
        ConfigOption("flag_generic_indirection", "Flag generic indirection", "bool", default=False),
        ConfigOption("scratch_globals", "Scratch globals", "string_list", default=["^TMP", "^UTILITY"]),
        ConfigOption("max_line_length", "Max line length", "int", default=245),
        ConfigOption(
            "extra_args", "Extra arguments", "string_list",
            "Passed to the nested scan on the container backend.",
        ),
    ),
    "lint-python": (
        ConfigOption("max_line_length", "Max line length", "int"),
        ConfigOption(
            "ignore", "Ignore codes", "rule_ids", "flake8 codes to ignore.", ignore=True, example="E501,W503",
        ),
    ),
    "lint-dockerfile": (
        ConfigOption(
            "ignore_rules", "Ignore rules", "string_list", "hadolint rule IDs to ignore.", ignore=True, example="DL3008",
        ),
    ),
    "lint-terraform": (
        ConfigOption("run_tflint", "Run tflint", "bool", default=True),
        ConfigOption("tflint_config", "tflint config", "config_file"),
    ),
    "lint-shell": (
        ConfigOption("shell", "Shell dialect", "string", example="bash"),
        ConfigOption("severity", "Minimum severity", "enum", choices=("error", "warning", "info", "style")),
        ConfigOption(
            "exclude_codes", "Exclude codes", "string_list", "ShellCheck codes to ignore.", ignore=True, example="SC2086",
        ),
    ),
}

#: Native (source-file) suppression for scanners Argus doesn't expose a key for.
_NATIVE_IGNORE: dict[str, NativeIgnore] = {
    "bandit": NativeIgnore(file="pyproject.toml ([tool.bandit] skips)", comment="# nosec: B101", help="Bandit skips via native config or inline # nosec."),
    "gitleaks": NativeIgnore(file="gitleaks.toml (allowlist) / .gitleaksignore", comment="#gitleaks:allow"),
    "opengrep": NativeIgnore(comment="# nosem: <rule-id>"),
    "osv": NativeIgnore(file="osv-scanner.toml (IgnoredVulns)", help="Ignore a CVE by id in the OSV config."),
    "guarddog": NativeIgnore(help="Exclude heuristics via scanners.guarddog.exclude_rules."),
    "checkov": NativeIgnore(comment="# checkov:skip=CKV_AWS_1:reason"),
    "trivy-iac": NativeIgnore(file=".trivyignore", comment="#trivy:ignore:AVD-AWS-0017"),
    "trivy": NativeIgnore(file=".trivyignore", help="Ignore CVE ids, one per line."),
    "grype": NativeIgnore(file=".grype.yaml (ignore rules)"),
    "container": NativeIgnore(
        file="containers.trivy_ignore_file / containers.grype_config_file",
        help="Image-layer CVEs: pass a trivy ignore file (--ignorefile) and a grype "
             "config (-c) via the containers block. Both can scope a rule to one "
             "file in the image (trivy paths, grype package.location), which "
             "OpenVEX cannot.",
    ),
    "lint-yaml": NativeIgnore(file=".yamllint", comment="# yamllint disable-line rule:line-length"),
    "lint-python": NativeIgnore(file="ruff.toml / setup.cfg / .flake8", comment="# noqa: E501"),
}


def scanner_config_options(name: str, cls: type) -> list[ConfigOption]:
    """Full option list for a scanner: its own class-declared ``config_options``
    (highest priority) + the curated central extras + the common base, deduped by
    key (earliest wins)."""
    merged: list[ConfigOption] = []
    seen: set[str] = set()
    for source in (
        getattr(cls, "config_options", ()) or (),
        _SCANNER_EXTRAS.get(name, ()),
        BASE_OPTIONS,
    ):
        for opt in source:
            if opt.key not in seen:
                merged.append(opt)
                seen.add(opt.key)
    return merged


def scanner_native_ignore(name: str, cls: type) -> NativeIgnore | None:
    """The scanner's native (source-file) suppression mechanism, if any."""
    declared = getattr(cls, "native_ignore", None)
    if isinstance(declared, NativeIgnore):
        return declared
    return _NATIVE_IGNORE.get(name)


# ── Top-level blocks of argus.yml ─────────────────────────────────────────────
#
# ``scanners`` is described per scanner by scanner_config_options(); every other
# top-level key is declared here. Only keys the code reads belong here, except
# the ones marked no_effect, which are accepted for old configs.

BLOCK_OPTIONS: dict[str, tuple[ConfigOption, ...]] = {
    "reporting": (
        ConfigOption(
            "formats", "Formats", "string_list",
            "Report formats. 'terminal' prints to stdout; the others write files to output_dir.",
            default=["terminal"],
        ),
        ConfigOption(
            "severity_threshold", "Severity threshold", "severity",
            "Exit non-zero when a finding is at or above this severity.", choices=SEVERITY_LEVELS,
        ),
        ConfigOption("output_dir", "Output directory", "path", default="./argus-results"),
        ConfigOption("keep_raw", "Keep raw output", "bool", "Keep each tool's raw output next to the reports.", default=False),
        ConfigOption("attest", "Attest", "bool", "Write an attestation for the scan results.", default=False),
    ),
    "execution": (
        ConfigOption(
            "backend", "Backend", "enum", "Where scanners run.",
            choices=("auto", "local", "docker"), default="auto",
        ),
        ConfigOption("registry", "Registry mirror", "string", "Rewrite every image to <registry>/<path>."),
        ConfigOption(
            "registry_map", "Registry map", "mapping",
            "Mirror per upstream registry host (docker.io, ghcr.io). Wins over registry.",
        ),
        ConfigOption(
            "pull_policy", "Pull policy", "enum",
            choices=("always", "if-not-present", "never"), default="if-not-present",
        ),
        ConfigOption("prewarm_images", "Pre-pull images", "bool", default=True),
        ConfigOption("prewarm_workers", "Pre-pull workers", "int", default=4),
        ConfigOption(
            "verify_image_signatures", "Verify image signatures", "bool",
            "Verify scanner image signatures before running them.", default=True,
        ),
    ),
    "view": (
        ConfigOption(
            "cve_source", "CVE link target", "enum",
            choices=("nvd", "cve_org", "github", "mitre"), default="nvd", ignore_case=True,
        ),
        ConfigOption(
            "open_location", "Open location", "enum",
            choices=("ask", "local", "remote"), default="ask", ignore_case=True,
        ),
        ConfigOption("editor", "Editor", "string", "Command used to open a finding's file."),
    ),
    "containers": (
        ConfigOption(
            "images", "Images", "object_list",
            "Images to scan. Each entry sets image or dockerfile, not both.",
            children=(
                ConfigOption("image", "Image", "string", "Image reference to scan."),
                ConfigOption("dockerfile", "Dockerfile", "path", "Dockerfile to build, then scan."),
                ConfigOption("context", "Build context", "path", "Build context for dockerfile."),
                ConfigOption("name", "Name", "string", "Tag for the built image (dockerfile entries)."),
                ConfigOption("cleanup", "Clean up", "bool", "Remove the image after the scan."),
            ),
        ),
        ConfigOption("discover", "Discover Dockerfiles", "bool", default=False),
        ConfigOption("search_paths", "Search paths", "string_list", default=["."]),
        ConfigOption(
            "scanners", "Sub-scanners", "string", "Comma-separated sub-scanners.",
            example="trivy,grype,exposure,services", schema=_STRING_OR_LIST,
            # Same as argus.scanners.container.DEFAULT_SUB_SCANNERS (a test
            # pins them together; argus.core doesn't import argus.scanners).
            default="trivy,grype,exposure,services",
        ),
        ConfigOption("sbom", "SBOM", "bool", "Generate an SBOM for each image.", default=True),
        ConfigOption("cleanup", "Clean up", "bool", "Remove built images after the scan.", default=True),
        ConfigOption("platform", "Platform", "string", "Image platform, as os/arch[/variant].", example="linux/arm64"),
        ConfigOption("vex", "OpenVEX docs", "config_file", ignore=True, schema=_STRING_OR_LIST),
        ConfigOption("trivy_ignore_file", "Trivy ignore file", "config_file", ignore=True),
        ConfigOption("grype_config_file", "Grype config", "config_file", ignore=True),
        ConfigOption(
            "registry_auth", "Registry credentials", "mapping",
            "Credentials per registry or path prefix; the longest match wins.",
            schema={
                "type": "object",
                "additionalProperties": {
                    "type": "object",
                    "properties": {
                        k: {"type": "string"}
                        for k in ("username", "username_env", "password", "password_env")
                    },
                    "additionalProperties": False,
                },
            },
        ),
        ConfigOption("registry_username", "Registry username", secret=True),
        ConfigOption("registry_password", "Registry password", secret=True),
        ConfigOption("expose_warn_ports", "Warn ports", "port_list"),
        ConfigOption("expose_ignore_ports", "Ignore ports", "port_list", ignore=True),
        ConfigOption("services_warn", "Warn services", "string_list"),
        ConfigOption("services_ignore", "Ignore services", "string_list", ignore=True),
        ConfigOption("output_dir", "Output directory", "path", default="./argus-results"),
        ConfigOption("keep_raw", "Keep raw output", "bool", "Older spelling of reporting.keep_raw."),
        ConfigOption("backend", "Backend", "string", "Recorded in the scan manifest only."),
    ),
    "dast": (),
}

#: Top-level keys besides ``scanners`` and the blocks above.
_VERSION = ConfigOption(
    "version", "Config version", "enum", choices=("1.0",), default="1.0",
    # An unquoted ``version: 1.0`` is a YAML float; ``argus validate`` accepts it.
    schema={"type": ["string", "number"], "enum": ["1.0", "1", 1]},
)
NO_EFFECT_BLOCKS = frozenset({"dast"})


def top_level_keys() -> frozenset[str]:
    """Every top-level argus.yml key."""
    return frozenset({_VERSION.key, "scanners", *BLOCK_OPTIONS})


def option_keys(options: tuple[ConfigOption, ...] | list[ConfigOption]) -> frozenset[str]:
    """The argus.yml keys a list of options accepts, ``<key>_env`` forms included."""
    return frozenset(k for o in options for k in o.keys)


def child_options(options, key: str) -> tuple[ConfigOption, ...]:
    """The nested options of ``key`` in ``options`` (empty if it has none)."""
    for o in options:
        if o.key == key:
            return o.children or ()
    return ()


def _on_surface(opt: ConfigOption) -> bool:
    """Whether config_surface() offers this option to a UI."""
    return not (opt.secret or opt.no_effect or opt.kind in SCHEMA_ONLY_KINDS)


# ── JSON schema for editors (argus-config.schema.json) ────────────────────────

_KIND_SCHEMA: dict[str, dict[str, Any]] = {
    "bool": {"type": "boolean"},
    "string": {"type": "string"},
    "path": {"type": "string"},
    "config_file": {"type": "string"},
    "path_globs": {"type": "string"},
    "rule_ids": _STRING_OR_LIST,
    "string_list": {"type": "array", "items": {"type": "string"}},
    "port_list": {"type": "array", "items": {"type": "string"}},
    "int": {"type": "integer"},
    "mapping": {"type": "object", "additionalProperties": {"type": "string"}},
}


def _any_case(choices) -> str:
    """A regex matching any of ``choices`` in any letter case (draft-07 has no (?i))."""
    def one(word: str) -> str:
        return "".join(f"[{c.lower()}{c.upper()}]" if c.isalpha() else re.escape(c) for c in word)
    return "^(" + "|".join(one(c) for c in choices) + ")$"


def _option_schema(opt: ConfigOption) -> dict[str, Any]:
    if opt.schema is not None:
        out = dict(opt.schema)
    elif opt.kind in ("severity", "enum"):
        out = {"type": "string", "enum": list(opt.choices or ())}
        if opt.ignore_case or opt.kind == "severity":
            # Editors still suggest the enum; the pattern accepts other cases.
            out = {"type": "string", "anyOf": [{"enum": list(opt.choices or ())}, {"pattern": _any_case(opt.choices or ())}]}
    elif opt.kind == "object":
        out = _object_schema(opt.children) if opt.children is not None else {"type": "object"}
    elif opt.kind == "object_list":
        out = {"type": "array", "items": _object_schema(opt.children or ())}
    else:
        out = dict(_KIND_SCHEMA.get(opt.kind, {"type": "string"}))
    description = opt.help or opt.label
    if opt.no_effect:
        description = f"{description}. Accepted but has no effect."
    out["description"] = description
    if opt.default is not None:
        out["default"] = opt.default
    if opt.example is not None:
        out["examples"] = [opt.example]
    return out


def _object_schema(options, *, nullable: bool = False) -> dict[str, Any]:
    properties: dict[str, Any] = {}
    for opt in options:
        properties[opt.key] = _option_schema(opt)
        if opt.secret:
            properties[f"{opt.key}_env"] = {
                "type": "string",
                "pattern": "^[A-Za-z_][A-Za-z0-9_]*$",
                "description": f"Name of the environment variable that holds {opt.key}.",
            }
    return {
        "type": ["object", "null"] if nullable else "object",
        "properties": properties,
        "additionalProperties": False,
    }


def json_schema() -> dict[str, Any]:
    """The editor schema for argus.yml, built from the declarations above.

    ``scripts/ci/check_config_schema.py`` writes it to argus-config.schema.json.
    """
    from argus import __version__
    from argus.reporters import _BUILTIN_NAMES
    from argus.scanners import SCANNER_REGISTRY

    blocks: dict[str, Any] = {}
    for block, options in BLOCK_OPTIONS.items():
        if block in NO_EFFECT_BLOCKS:
            blocks[block] = {"type": "object", "description": "Accepted but has no effect."}
            continue
        blocks[block] = _object_schema(options)
    # Built-in reporters only, so the generated file doesn't depend on which
    # reporter plugins happen to be installed.
    formats = blocks["reporting"]["properties"]["formats"]
    formats["items"] = {"type": "string", "enum": sorted(_BUILTIN_NAMES)}

    scanners = {
        name: _object_schema(scanner_config_options(name, cls), nullable=True)
        for name, cls in sorted(SCANNER_REGISTRY.items())
    }
    return {
        "$schema": "http://json-schema.org/draft-07/schema#",
        "$id": f"https://raw.githubusercontent.com/huntridge-labs/argus/{__version__}/argus-config.schema.json",
        "title": "Argus Security Scanner Configuration",
        "description": (
            "Configuration schema for argus.yml, generated from argus/core/config_options.py. "
            "Docs: https://huntridge-labs.github.io/argus/"
        ),
        "type": "object",
        "properties": {
            "version": _option_schema(_VERSION),
            "scanners": {
                "type": "object",
                "description": "Scanner settings, keyed by scanner name.",
                "properties": scanners,
                "additionalProperties": False,
            },
            **blocks,
        },
        "additionalProperties": False,
    }


def _load_schema() -> dict[str, Any] | None:
    """The packaged ``argus-config.schema.json`` (repo root / wheel data), or None."""
    try:
        import argus

        schema_path = Path(argus.__file__).resolve().parent.parent / "argus-config.schema.json"
        if schema_path.is_file():
            return json.loads(schema_path.read_text(encoding="utf-8"))
    except Exception:
        pass
    return None


def config_surface(*, include_schema: bool = True) -> dict[str, Any]:
    """The complete, versioned config surface — the one call a UI makes.

    Returns Argus version, the config-format version, the JSON schema, the
    severity levels, and every scanner with its knobs (incl. how to ignore
    findings). Assembled from the live registry, so it always matches the
    installed Argus version.
    """
    from argus import __version__
    from argus.scanners import SCANNER_REGISTRY

    scanners: list[dict[str, Any]] = []
    for name, cls in sorted(SCANNER_REGISTRY.items()):
        options = scanner_config_options(name, cls)
        native = scanner_native_ignore(name, cls)
        scanners.append(
            {
                "name": name,
                "description": getattr(cls, "description", ""),
                "category": getattr(cls, "category", "other"),
                "languages": list(getattr(cls, "languages", []) or []),
                "supports_sbom": bool(getattr(cls, "supports_sbom", False)),
                "options": [o.to_dict() for o in options if _on_surface(o)],
                "ignore_keys": [o.key for o in options if o.ignore and _on_surface(o)],
                "native_ignore": native.to_dict() if native else None,
            }
        )

    surface: dict[str, Any] = {
        "argus_version": __version__,
        "config_version": "1.0",
        "severity_levels": list(SEVERITY_LEVELS),
        "scanners": scanners,
    }
    if include_schema:
        surface["schema"] = _load_schema()
    return surface

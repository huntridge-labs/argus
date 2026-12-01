"""One declaration of argus.yml keys drives validation and the editor schema (ADR-622).

Regression lock for #622: ``argus validate`` warned that keys Argus reads were
unknown (errors under --strict), and the editor schema rejected valid blocks,
because each kept its own hand-written key list.
"""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
import yaml

from argus.core.config_options import (
    BLOCK_OPTIONS,
    config_surface,
    json_schema,
    option_keys,
    scanner_config_options,
)
from argus.core.schema import validate_config
from argus.scanners import SCANNER_REGISTRY

REPO_ROOT = Path(__file__).resolve().parents[2]


def _problems(data: dict) -> list[str]:
    return [f"{e.level} {e.path}: {e.message}" for e in validate_config(data)]


def _schema_errors(data: dict) -> list[str]:
    validator = jsonschema.Draft7Validator(json_schema())
    return [f"{'/'.join(map(str, e.path))}: {e.message}" for e in validator.iter_errors(data)]


# Keys Argus reads that ``argus validate`` or the editor schema used to reject.
READ_BUT_WAS_FLAGGED = {
    "version": "1.0",
    "reporting": {"keep_raw": True, "attest": False},
    "view": {"cve_source": "github", "open_location": "local", "editor": "code"},
    "execution": {"verify_image_signatures": True, "prewarm_workers": 2},
    "containers": {
        "images": [{"image": "alpine:3.19", "cleanup": False}],
        "vex": [".vex/a.json", ".vex/b.json"],
        "platform": "linux/arm64",
        "sbom": True,
        "output_dir": "./out",
        "registry_username_env": "REG_USER",
        "registry_password_env": "REG_PASS",
        "registry_auth": {"ghcr.io/acme": {"username_env": "GHCR_USER", "password_env": "GHCR_TOKEN"}},
        "expose_ignore_ports": ["22/tcp"],
        "services_ignore": ["cron"],
    },
    "scanners": {
        "zap": {"target_url": "https://app.example.com", "spider": True,
                "auth": {"context_file": ".zap/ctx.xml", "username_env": "U", "password_env": "P"}},
        "container": {"image_ref": "app:1", "platform": "linux/amd64"},
        "supply-chain": {"persona": "pedantic", "github_token": "x"},
        "promptfoo": {"config_file": "pf.yaml", "openai_api_key_env": "OPENAI_API_KEY",
                      "api_keys": {"GROQ_API_KEY": "MY_GROQ"}},
        "mumps": {"profile": "security-only", "rules": {"M202": {"enabled": False}},
                  "interprocedural": {"enabled": True, "max_depth": 2},
                  "taint_sources": {"patterns": ["^IN"]}, "sanitizers": ["$$ESC^X"]},
        "lint-shell": {"shell": "bash", "severity": "warning", "exclude_codes": ["SC2086"]},
        "lint-dockerfile": {"ignore_rules": ["DL3008"]},
        "lint-python": {"max_line_length": 100, "ignore": "E501"},
    },
}


class TestKeysArgusReadsAreAccepted:
    def test_argus_validate_is_clean(self):
        assert _problems(READ_BUT_WAS_FLAGGED) == []

    def test_editor_schema_is_clean(self):
        assert _schema_errors(READ_BUT_WAS_FLAGGED) == []


class TestUnknownAndNoEffectKeys:
    def test_key_another_scanner_reads_warns(self):
        """Unknown keys are per scanner now, not one set shared by all."""
        problems = _problems({"scanners": {"bandit": {"spider": True}}})
        assert any(p.startswith("warning scanners.bandit.spider") for p in problems)
        assert _schema_errors({"scanners": {"bandit": {"spider": True}}})

    def test_dast_block_warns_no_effect(self):
        assert any("no effect" in p for p in _problems({"dast": {"targets": []}}))

    def test_typo_still_warns(self):
        problems = _problems({"reporting": {"keep_rwa": True}})
        assert any("keep_rwa" in p and p.startswith("warning") for p in problems)


class TestCredentials:
    def test_literal_api_key_gets_the_secret_warning(self):
        cfg = {"scanners": {"promptfoo": {"openai_api_key": "ghp_" + "a" * 36}}}
        assert any("openai_api_key" in p and "literal" in p.lower() for p in _problems(cfg))

    def test_containers_env_name_is_checked(self):
        cfg = {"containers": {"images": [{"image": "a:1"}], "registry_password_env": "not valid"}}
        assert any(p.startswith("error containers.registry_password_env") for p in _problems(cfg))

    def test_credentials_stay_off_the_ui_surface(self):
        for entry in config_surface(include_schema=False)["scanners"]:
            keys = {o["key"] for o in entry["options"]}
            assert not {"registry_password", "openai_api_key", "github_token", "auth"} & keys, entry["name"]

    def test_literal_github_token_gets_the_secret_warning(self):
        cfg = {"scanners": {"supply-chain": {"github_token": "ghp_" + "a" * 36}}}
        assert any("github_token" in p and "literal" in p.lower() for p in _problems(cfg))


class TestRegistryAuth:
    def _cfg(self, value):
        return {"containers": {"images": [{"image": "a:1"}], "registry_auth": value}}

    def test_literal_password_warns(self):
        problems = _problems(self._cfg({"ghcr.io": {"password": "ghp_" + "a" * 36}}))
        assert any(p.startswith("warning containers.registry_auth.ghcr.io.password") for p in problems)

    def test_bad_env_name_errors(self):
        problems = _problems(self._cfg({"ghcr.io": {"password_env": "not valid"}}))
        assert any(p.startswith("error containers.registry_auth.ghcr.io.password_env") for p in problems)

    @pytest.mark.parametrize("value", ["oops", {"ghcr.io": "oops"}])
    def test_non_mapping_errors(self, value):
        assert any(p.startswith("error containers.registry_auth") for p in _problems(self._cfg(value)))

    def test_unknown_entry_key_warns(self):
        problems = _problems(self._cfg({"ghcr.io": {"token": "x"}}))
        assert any(p.startswith("warning containers.registry_auth.ghcr.io.token") for p in problems)


class TestValidateAndEditorAgree:
    """Shapes where the editor and ``argus validate`` used to disagree."""

    def test_containers_scanners_comma_string(self):
        cfg = {"containers": {"images": [{"image": "a:1"}], "scanners": "trivy,grype"}}
        assert _problems(cfg) == [] and _schema_errors(cfg) == []

    def test_integer_port_rejected_by_both(self):
        cfg = {"scanners": {"container": {"image_ref": "a:1", "expose_ignore_ports": [22]}}}
        assert any(p.startswith("error") for p in _problems(cfg))
        assert _schema_errors(cfg)

    @pytest.mark.parametrize("cfg", [
        {"view": {"cve_source": "GitHub"}},
        {"reporting": {"severity_threshold": "HIGH"}},
    ])
    def test_case_the_runtime_lowercases_is_accepted_by_both(self, cfg):
        assert _problems(cfg) == [] and _schema_errors(cfg) == []

    def test_unquoted_version_number(self):
        assert _problems({"version": 1.0}) == [] and _schema_errors({"version": 1.0}) == []

    @pytest.mark.parametrize("scanner,key", [
        ("mumps", "extensions"), ("lint-shell", "exclude_codes"), ("lint-dockerfile", "ignore_rules"),
    ])
    def test_string_for_a_list_key_errors(self, scanner, key):
        """A scanner would read the string one character at a time."""
        cfg = {"scanners": {scanner: {key: ".m"}}}
        assert any(p.startswith(f"error scanners.{scanner}.{key}") for p in _problems(cfg))
        assert _schema_errors(cfg)


def test_surface_keeps_a_false_default():
    zap = next(s for s in config_surface(include_schema=False)["scanners"] if s["name"] == "zap")
    spider = next(o for o in zap["options"] if o["key"] == "spider")
    assert spider["default"] is False


class TestGeneratedSchema:
    def test_is_a_valid_draft7_schema(self):
        jsonschema.Draft7Validator.check_schema(json_schema())

    def test_covers_every_scanner_and_block(self):
        props = json_schema()["properties"]
        assert set(props["scanners"]["properties"]) == set(SCANNER_REGISTRY)
        assert set(BLOCK_OPTIONS) <= set(props)

    @pytest.mark.parametrize("name", sorted(SCANNER_REGISTRY))
    def test_scanner_keys_match_validate(self, name):
        """The editor and ``argus validate`` accept exactly the same keys."""
        schema_keys = set(json_schema()["properties"]["scanners"]["properties"][name]["properties"])
        assert schema_keys == option_keys(scanner_config_options(name, SCANNER_REGISTRY[name]))

    def test_committed_file_is_generated(self):
        committed = json.loads((REPO_ROOT / "argus-config.schema.json").read_text(encoding="utf-8"))
        assert committed == json_schema()

    def test_example_config_passes_both(self):
        data = yaml.safe_load((REPO_ROOT / "argus.example.yml").read_text(encoding="utf-8"))
        assert _schema_errors(data) == []
        assert [p for p in _problems(data) if not p.startswith("warning scanners.")] == []


def test_containers_scanners_default_matches_runtime():
    """The declared default must be what argus scan container runs (ADR-622)."""
    from argus.scanners.container import DEFAULT_SUB_SCANNERS

    declared = next(o for o in BLOCK_OPTIONS["containers"] if o.key == "scanners").default
    assert tuple(declared.split(",")) == DEFAULT_SUB_SCANNERS

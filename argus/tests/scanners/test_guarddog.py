"""Tests for the GuardDog malicious-package scanner.

Fixtures under tests/fixtures/scanner-outputs/guarddog/ follow the real
``guarddog <eco> verify --output-format=json`` shape of v3.2.0: a list of
``{dependency, version, result{issues, errors, results, risks, ...}}``, with
benign ``capability-*`` noise next to real ``threat-*`` rules. The malicious
payloads inside them are fake.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from argus.containers import OFFICIAL_IMAGES, get_image
from argus.core.config import ArgusConfig
from argus.core.models import Severity
from argus.core.scanner_template import ScanPaths
from argus.init import generate_config
from argus.scanners import SCANNER_REGISTRY
from argus.scanners.guarddog import GuardDogScanner, _run_manifests

FIXTURES = Path(__file__).parent.parent.parent.parent / "tests" / "fixtures" / "scanner-outputs" / "guarddog"

LEAKED_STRINGS = (
    "ZXZpbC1wYXlsb2FkLWRvLW5vdC1sZWFr",  # base64 payload in the match code
    "exfil.example",
    "os.system",
    "payload-do-not-leak",  # free text of the bundled_binary metadata rule
)


def _load(name: str) -> list:
    return json.loads((FIXTURES / name).read_text())


def _parse(name: str):
    return GuardDogScanner().parse_verify(_load(name), "pypi", "requirements.txt")


# --------------------------------------------------------------------- #
# registration, opt-in and container wiring                             #
# --------------------------------------------------------------------- #


def test_registered_with_capabilities():
    assert SCANNER_REGISTRY["guarddog"] is GuardDogScanner
    assert GuardDogScanner.category == "supply-chain"
    assert GuardDogScanner.supports_vex is False
    assert GuardDogScanner.supports_sbom is False
    assert "pip install guarddog" in GuardDogScanner().install_command()


def test_image_is_digest_pinned_official_image():
    image = get_image("guarddog")
    assert image == OFFICIAL_IMAGES["guarddog"]
    assert GuardDogScanner.container_image == image
    assert image.startswith("ghcr.io/datadog/guarddog:v")
    assert "@sha256:" in image


def test_not_enabled_by_argus_init_even_with_manifests():
    signals = {"python": ["a.py"], "dependencies": ["requirements.txt"], "node": ["package.json"]}
    assert "guarddog" not in generate_config(signals)


def test_not_in_auto_detected_default_scanner_set(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")
    monkeypatch.chdir(tmp_path)
    config = ArgusConfig._auto_detect_config()
    assert config.scanners
    assert not config.get_scanner_config("guarddog").enabled


def test_unavailable_without_binary(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: None)
    scanner = GuardDogScanner()
    assert scanner.is_available() is False
    assert scanner.tool_version() is None


def test_tool_version_parsed_when_available(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/guarddog")
    monkeypatch.setattr(
        "argus.scanners.guarddog.parse_tool_version", lambda cmd, pattern: "3.2.0",
    )
    assert GuardDogScanner().tool_version() == "3.2.0"


def test_container_entrypoint_is_python_and_argv0_is_dropped_by_engine():
    scanner = GuardDogScanner()
    assert scanner.container_entrypoint == "python"
    args = scanner.build_args(ScanPaths(workspace="/workspace", output="/output/results.json"), {})
    assert args[:2] == ["python", "-c"]
    assert "'/workspace'" in args[2]
    assert "'/output/results.json'" in args[2]
    assert "guarddog" in args[2]


def test_build_args_embeds_rule_flags_as_literals():
    paths = ScanPaths(workspace="/workspace", output="/output/results.json")
    script = GuardDogScanner().build_args(
        paths, {"rules": "typosquatting", "exclude_rules": ["bundled_binary", "x'; import os"]},
    )[2]
    compile(script, "<runner>", "exec")  # always valid Python, even with hostile values
    assert "['typosquatting']" in script
    assert "bundled_binary" in script


# --------------------------------------------------------------------- #
# parse_verify                                                          #
# --------------------------------------------------------------------- #


def test_one_finding_per_triggered_threat_rule_and_capabilities_skipped():
    findings = _parse("verify-with-findings.json")
    by_rule = {f.metadata["rule"]: f for f in findings}
    assert set(by_rule) == {
        "threat-setup-network-in-install",
        "threat-runtime-obfuscation-base64exec",
        "bundled_binary",
    }
    assert by_rule["threat-setup-network-in-install"].severity is Severity.HIGH
    assert by_rule["threat-runtime-obfuscation-base64exec"].severity is Severity.CRITICAL
    assert by_rule["bundled_binary"].severity is Severity.MEDIUM
    for finding in findings:
        assert finding.id == f"GUARDDOG-{finding.metadata['rule']}"
        assert finding.location == "requirements.txt"  # no line map passed
        assert finding.metadata["ecosystem"] == "pypi"
        assert finding.metadata["manifest"] == "requirements.txt"


def test_finding_carries_rule_description_and_package_locations():
    findings = {f.metadata["rule"]: f for f in _parse("verify-with-findings.json")}
    finding = findings["threat-setup-network-in-install"]
    assert "network activity during package installation" in finding.description
    assert finding.metadata["package_locations"] == ["evil_typosquat/setup.py:12"]


def test_matched_code_never_leaks_into_findings():
    """GuardDog match excerpts must not reach argus-results.json."""
    findings = _parse("verify-with-findings.json")
    assert findings
    blob = json.dumps([f.to_dict() for f in findings])
    for leaked in LEAKED_STRINGS:
        assert leaked not in blob


def test_capability_only_package_yields_no_findings():
    assert _parse("verify-zero-findings.json") == []


def test_parse_tolerates_malformed_input():
    scanner = GuardDogScanner()
    assert scanner.parse_verify({}, "pypi", "x") == []
    assert scanner.parse_verify(["not-a-dict"], "pypi", "x") == []
    odd = [{"dependency": "p", "result": {"results": {"typosquatting": True}, "risks": "bad"}}]
    findings = scanner.parse_verify(odd, "pypi", "x")
    assert [f.severity for f in findings] == [Severity.MEDIUM]
    assert findings[0].location == "x"


# --------------------------------------------------------------------- #
# parse_runs / parse_results                                            #
# --------------------------------------------------------------------- #


def _run(data=None, error=None, manifest="requirements.txt", ecosystem="pypi"):
    return {"ecosystem": ecosystem, "manifest": manifest, "data": data, "error": error}


def test_parse_runs_without_manifests_notes_it():
    findings, metadata = GuardDogScanner().parse_runs([])
    assert findings == []
    assert "no supported dependency manifests" in metadata["note"]


def test_parse_runs_collects_findings_and_scanned_manifests():
    findings, metadata = GuardDogScanner().parse_runs(
        [_run(_load("verify-with-findings.json")), _run(error="boom", manifest="package.json", ecosystem="npm")],
    )
    assert len(findings) == 3
    assert metadata["manifests_scanned"] == ["pypi:requirements.txt"]
    assert metadata["errors"] == {"package.json": "boom"}
    assert "execution_failed" not in metadata


def test_parse_runs_flags_execution_failure_when_every_manifest_fails():
    _, metadata = GuardDogScanner().parse_runs([_run(error="no network")])
    assert metadata["execution_failed"] is True
    assert "no network" in metadata["execution_failure_reason"]


def test_parse_results_reads_runner_output(tmp_path):
    out = tmp_path / "results.json"
    out.write_text(json.dumps([_run(_load("verify-with-findings.json"))]))
    findings, metadata = GuardDogScanner().parse_results(out)
    assert len(findings) == 3
    assert metadata["manifests_scanned"] == ["pypi:requirements.txt"]


def test_parse_results_empty_file(tmp_path):
    out = tmp_path / "results.json"
    out.write_text("")
    findings, metadata = GuardDogScanner().parse_results(out)
    assert findings == []
    assert "note" in metadata


# --------------------------------------------------------------------- #
# _run_manifests (shared by the local path and the container runner)    #
# --------------------------------------------------------------------- #

_MANIFESTS = {"requirements.txt": "pypi", "go.mod": "go"}
_SKIP = ["node_modules"]


def _completed(stdout="", stderr=""):
    return subprocess.CompletedProcess(args=[], returncode=0, stdout=stdout, stderr=stderr)


def test_run_manifests_maps_ecosystems_and_skips_vendored(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")
    (tmp_path / "go.mod").write_text("module x\n")
    vendored = tmp_path / "node_modules" / "dep"
    vendored.mkdir(parents=True)
    (vendored / "requirements.txt").write_text("x==1\n")
    commands = []

    def fake_run(cmd, **kwargs):
        commands.append(cmd)
        return _completed(stdout="[]")

    monkeypatch.setattr(subprocess, "run", fake_run)
    runs = _run_manifests(str(tmp_path), _MANIFESTS, _SKIP, ["a-rule"], ["b-rule"], 5)
    assert sorted(r["manifest"] for r in runs) == ["go.mod", "requirements.txt"]
    pypi = next(c for c in commands if c[1] == "pypi")
    assert pypi[:3] == ["guarddog", "pypi", "verify"]
    assert "--output-format=json" in pypi
    assert pypi[pypi.index("--rules") + 1] == "a-rule"
    assert pypi[pypi.index("--exclude-rules") + 1] == "b-rule"


def test_run_manifests_accepts_a_single_manifest_file(tmp_path, monkeypatch):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("requests==2.31.0\n")
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: _completed(stdout="[]"))
    runs = _run_manifests(str(manifest), _MANIFESTS, _SKIP, [], [], 5)
    assert [r["manifest"] for r in runs] == ["requirements.txt"]
    assert runs[0]["data"] == []


@pytest.mark.parametrize(
    ("behavior", "expected"),
    [
        (lambda cmd, **kw: _completed(stdout="", stderr="boom"), "boom"),
        (lambda cmd, **kw: _completed(stdout="{not json"), "JSON parse error"),
        (lambda cmd, **kw: (_ for _ in ()).throw(FileNotFoundError()), "not found"),
        (lambda cmd, **kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(cmd, 5)), "timed out"),
    ],
    ids=["empty-output", "bad-json", "missing-binary", "timeout"],
)
def test_run_manifests_records_errors_per_manifest(tmp_path, monkeypatch, behavior, expected):
    (tmp_path / "requirements.txt").write_text("x\n")
    monkeypatch.setattr(subprocess, "run", behavior)
    runs = _run_manifests(str(tmp_path), _MANIFESTS, _SKIP, [], [], 5)
    assert runs[0]["data"] is None
    assert expected in runs[0]["error"]


def test_scan_wires_local_runs_through_parser(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\nevil_typosquat==6.6.6\n")
    payload = (FIXTURES / "verify-with-findings.json").read_text()
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: _completed(stdout=payload))
    result = GuardDogScanner().scan(str(tmp_path), {"exclude_rules": "bundled_binary"})
    assert result.scanner == "guarddog"
    assert len(result.findings) == 3
    assert result.metadata["manifests_scanned"] == ["pypi:requirements.txt"]
    # location is the manifest path plus the dependency's line (PEP 503 names).
    assert {f.location for f in result.findings} == {"requirements.txt:2"}


def test_scan_notes_when_no_manifests(tmp_path):
    result = GuardDogScanner().scan(str(tmp_path))
    assert result.findings == []
    assert "no supported dependency manifests" in result.metadata["note"]


@pytest.mark.skipif(os.name == "nt", reason="fake guarddog is a POSIX shell script")
def test_container_runner_script_end_to_end_with_fake_guarddog(tmp_path):
    """Execute the exact script the container runs, with a stub ``guarddog``."""
    workspace = tmp_path / "workspace"
    (workspace / "app").mkdir(parents=True)
    (workspace / "app" / "requirements.txt").write_text("evil-typosquat==6.6.6\n")
    output = tmp_path / "results.json"
    stub = tmp_path / "bin" / "guarddog"
    stub.parent.mkdir()
    stub.write_text(f"#!/bin/sh\ncat '{FIXTURES / 'verify-with-findings.json'}'\n")
    stub.chmod(stub.stat().st_mode | stat.S_IEXEC)

    args = GuardDogScanner().build_args(
        ScanPaths(workspace=str(workspace), output=str(output)), {},
    )
    env = {**os.environ, "PATH": f"{stub.parent}{os.pathsep}{os.environ['PATH']}"}
    subprocess.run([sys.executable, *args[1:]], env=env, check=True, timeout=60)

    findings, metadata = GuardDogScanner().parse_results(output)
    assert len(findings) == 3
    assert metadata["manifests_scanned"] == ["pypi:app/requirements.txt"]
    blob = json.dumps([f.to_dict() for f in findings])
    for leaked in LEAKED_STRINGS:
        assert leaked not in blob


# --------------------------------------------------------------------- #
# Review fixes: location is a path, skip_check, exclude at discovery     #
# --------------------------------------------------------------------- #


def _verify_entry(dependency, rule="typosquatting"):
    return {"dependency": dependency, "version": "1.0.0",
            "result": {"results": {rule: True}, "risks": []}}


def test_location_is_manifest_line_and_keeps_packages_apart():
    data = [_verify_entry("left-pad"), _verify_entry("right-pad")]
    findings = GuardDogScanner().parse_verify(
        data, "npm", "web/package.json", {"left-pad": 4, "right-pad": 5},
    )
    assert [f.location for f in findings] == ["web/package.json:4", "web/package.json:5"]
    assert findings[0].metadata["package"] == "left-pad"
    assert findings[0].metadata["installed_version"] == "1.0.0"


def test_location_is_matched_by_path_exclusions():
    from argus.core.exclusions import filter_findings
    findings = GuardDogScanner().parse_verify(
        [_verify_entry("evil")], "pypi", "tests/fixtures/requirements.txt", {"evil": 3},
    )
    kept, dropped = filter_findings(findings, ["tests/**"])
    assert (kept, dropped) == ([], 1)


def test_skip_check_accepts_bare_rule_name_and_full_id():
    from argus.core.exclusions import filter_skipped_rules
    finding = GuardDogScanner().parse_verify([_verify_entry("evil")], "pypi", "r.txt")[0]
    assert GuardDogScanner.rule_ids(finding) == {"GUARDDOG-typosquatting", "typosquatting"}
    for skip in (["typosquatting"], ["GUARDDOG-typosquatting"]):
        kept, _ = filter_skipped_rules([finding], skip, GuardDogScanner.rule_ids)
        assert kept == []


def test_run_manifests_maps_dependencies_to_manifest_lines(tmp_path, monkeypatch):
    (tmp_path / "go.mod").write_text(
        "module example.com/app\n\nrequire (\n\tgithub.com/evil/pkg v1.0.0\n)\n",
    )
    payload = json.dumps([{"dependency": "github.com/evil/pkg", "result": {}},
                          {"dependency": "not-listed", "result": {}}])
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: _completed(stdout=payload))
    runs = _run_manifests(str(tmp_path), _MANIFESTS, _SKIP, [], [], 5)
    assert runs[0]["lines"] == {"github.com/evil/pkg": 4}


def test_manifest_location_without_a_line_is_the_bare_manifest():
    import argus.scanners.guarddog as gd
    assert gd._manifest_location("package.json", None) == "package.json"
    assert gd._manifest_location("package.json", 0) == "package.json"


def test_run_manifests_whole_name_match(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("left-pad==1\npad==2\n")
    payload = json.dumps([{"dependency": "pad", "result": {}}])
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: _completed(stdout=payload))
    runs = _run_manifests(str(tmp_path), _MANIFESTS, _SKIP, [], [], 5)
    assert runs[0]["lines"] == {"pad": 2}


def test_run_manifests_honours_exclude_before_downloading(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("x\n")
    fixtures = tmp_path / "tests" / "fixtures"
    fixtures.mkdir(parents=True)
    (fixtures / "requirements.txt").write_text("x\n")
    commands = []
    monkeypatch.setattr(
        subprocess, "run", lambda cmd, **kw: commands.append(cmd) or _completed(stdout="[]"),
    )
    runs = _run_manifests(str(tmp_path), _MANIFESTS, _SKIP, [], [], 5, ["tests/**"])
    assert [r["manifest"] for r in runs] == ["requirements.txt"]
    assert len(commands) == 1


def test_build_args_passes_exclude_to_the_runner():
    from argus.core.scanner_template import ScanPaths
    paths = ScanPaths(workspace="/workspace", output="/output/results.json")
    argv = GuardDogScanner().build_args(paths, {"exclude": "tests/**,docs"})
    assert "['tests/**', 'docs']" in argv[-1]


def _lines_for(tmp_path, monkeypatch, filename, text, deps):
    (tmp_path / filename).write_text(text)
    payload = json.dumps([{"dependency": d, "result": {}} for d in deps])
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: _completed(stdout=payload))
    manifests = {"requirements.txt": "pypi", "package.json": "npm", "Gemfile.lock": "rubygems"}
    return _run_manifests(str(tmp_path), manifests, _SKIP, [], [], 5)[0]["lines"]


def test_package_json_line_is_the_declaration_not_a_script(tmp_path, monkeypatch):
    text = (
        '{\n  "scripts": {\n    "lint": "eslint . && prettier --check ."\n  },\n'
        '  "devDependencies": {\n    "eslint": "^9.0.0",\n    "prettier": "^3.0.0"\n  }\n}\n'
    )
    lines = _lines_for(tmp_path, monkeypatch, "package.json", text, ["eslint", "prettier"])
    assert lines == {"eslint": 6, "prettier": 7}


def test_package_json_line_skips_a_script_named_after_its_tool(tmp_path, monkeypatch):
    text = (
        '{\n  "scripts": {\n    "prettier": "prettier --write ."\n  },\n'
        '  "devDependencies": {\n    "prettier": "^3.0.0"\n  }\n}\n'
    )
    lines = _lines_for(tmp_path, monkeypatch, "package.json", text, ["prettier"])
    assert lines == {"prettier": 6}


def test_package_json_line_skips_top_level_config_keys(tmp_path, monkeypatch):
    text = (
        '{\n  "lint-staged": {\n    "*.js": "eslint"\n  },\n'
        '  "jest": {\n    "testEnvironment": "node"\n  },\n'
        '  "dependencies": {\n    "left-pad": "{weird}"\n  },\n'
        '  "devDependencies": {\n    "lint-staged": "^15.0.0",\n    "jest": "^29.0.0"\n  }\n}\n'
    )
    lines = _lines_for(
        tmp_path, monkeypatch, "package.json", text, ["lint-staged", "jest", "left-pad"],
    )
    assert lines == {"lint-staged": 12, "jest": 13, "left-pad": 9}


def test_package_json_falls_back_to_any_key_outside_dependency_blocks(tmp_path, monkeypatch):
    text = '{\n  "name": "app",\n  "bundled": {\n    "vendored-pkg": "1.0.0"\n  }\n}\n'
    lines = _lines_for(tmp_path, monkeypatch, "package.json", text, ["vendored-pkg"])
    assert lines == {"vendored-pkg": 4}


def test_requirements_line_skips_comments(tmp_path, monkeypatch):
    text = "# requests is needed by the client\nurllib3==2.0  # pulled in by requests\nrequests==2.31\n"
    lines = _lines_for(tmp_path, monkeypatch, "requirements.txt", text, ["requests"])
    assert lines == {"requests": 3}


def test_gemfile_lock_line_is_the_spec_not_a_sub_dependency(tmp_path, monkeypatch):
    text = (
        "GEM\n  remote: https://rubygems.org/\n  specs:\n"
        "    rack-test (2.1.0)\n      rack (>= 1.3)\n    rack (3.0.8)\n"
    )
    lines = _lines_for(tmp_path, monkeypatch, "Gemfile.lock", text, ["rack", "rack-test"])
    assert lines == {"rack": 6, "rack-test": 4}


def test_early_exclude_star_does_not_cross_directories(tmp_path, monkeypatch):
    # The runner skips less than the engine filter does (the filter also
    # drops docs/site, a directory below "docs/*"), which is the safe way
    # round: only docs/package.json is skipped before scanning.
    for rel in ("docs/package.json", "docs/site/package.json"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("{}\n")
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: _completed(stdout="[]"))
    runs = _run_manifests(str(tmp_path), {"package.json": "npm"}, _SKIP, [], [], 5, ["docs/*"])
    assert [r["manifest"] for r in runs] == ["docs/site/package.json"]

    from argus.core.exclusions import is_excluded
    assert is_excluded("docs/package.json", ["docs/*"])
    assert is_excluded("docs/site/package.json", ["docs/*"])

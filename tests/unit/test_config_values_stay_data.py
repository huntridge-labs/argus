"""Config file values reach the scan unchanged, through the real step scripts.

Each step is the script text from ``action.yml`` or the workflow, run in bash.
Every value below would create ``MARK`` if a shell or Python read it as code.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[2]
ACTIONS = ROOT / ".github" / "actions"

VALUES = [
    pytest.param("it's", id="apostrophe"),
    pytest.param('a "b" c', id="quotes"),
    pytest.param("$(touch MARK)", id="dollar"),
    pytest.param("`touch MARK`", id="backtick"),
    pytest.param("; touch MARK", id="semicolon"),
    pytest.param("x & touch MARK", id="ampersand"),
    pytest.param("line one\n::set-output name=matrix::MARK", id="two-lines"),
    pytest.param("'); open('MARK', 'w'); ('", id="python"),
]


def run_script(path, step_name, cwd, env, *, job=None):
    """Run one step of an action, or of a workflow job, as the runner would."""
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    steps = doc["jobs"][job]["steps"] if job else doc["runs"]["steps"]
    script = next(s["run"] for s in steps if s.get("name") == step_name)
    script = script.replace("${{ github.action_path }}", str(path.parent))
    assert "${{" not in script, "values must reach the script through env"

    bin_dir = cwd / "bin"
    bin_dir.mkdir(exist_ok=True)
    python3 = bin_dir / "python3"
    python3.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    python3.chmod(0o755)
    # ``python`` is how the steps start Argus. Record what it was given.
    python = bin_dir / "python"
    python.write_text('#!/bin/sh\nprintf "%s\\0" "$@" > "$ARGV_FILE"\n')
    python.chmod(0o755)

    proc = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        cwd=cwd,
        env={
            "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
            "GITHUB_OUTPUT": str(cwd / "github_output"),
            "GITHUB_STEP_SUMMARY": str(cwd / "summary"),
            "ARGV_FILE": str(cwd / "argv"),
            **env,
        },
        capture_output=True,
        text=True,
    )
    assert not (cwd / "MARK").exists(), "a value was run as code"
    return proc


def read_outputs(cwd):
    """``GITHUB_OUTPUT`` as the runner reads it, ``name<<DELIMITER`` included."""
    lines = (cwd / "github_output").read_text(encoding="utf-8").split("\n")
    outputs = {}
    i = 0
    while i < len(lines):
        line = lines[i]
        name, sep, delimiter = line.partition("<<")
        if sep and "=" not in name:
            end = lines.index(delimiter, i + 1)
            outputs[name] = "\n".join(lines[i + 1:end])
            i = end
        elif line:
            name, _, value = line.partition("=")
            outputs[name] = value
        i += 1
    return outputs


def parse(action, config, cwd):
    """Run a parser action's real step over ``config``."""
    (cwd / "config.yml").write_text(yaml.safe_dump(config), encoding="utf-8")
    schema = next((ACTIONS / action / "schemas").iterdir())
    name = {
        "parse-zap-config": "Parse ZAP config",
        "parse-container-config": "Parse container config",
    }[action]
    proc = run_script(ACTIONS / action / "action.yml", name, cwd, {
        "CONFIG_FILE": "config.yml",
        "SCHEMA_FILE": str(schema),
    })
    assert proc.returncode == 0, proc.stdout + proc.stderr
    # A value on its own log line could be taken as a workflow command.
    assert "\n::set-output" not in proc.stdout + proc.stderr
    return read_outputs(cwd)


@pytest.mark.parametrize("value", VALUES)
def test_container_config(value, tmp_path):
    outputs = parse("parse-container-config", {"containers": [
        {
            "name": "one",
            "image": value,
            "registry": {"username": value, "auth_secret": value},
            "allow_failure": value,
            "enable_code_security": value,
            "post_pr_comment": value,
        },
        {
            "name": "two",
            "image": {"repository": value, "name": value, "tag": value},
            "registry": {"host": value},
        },
    ]}, tmp_path)

    first, second = json.loads(outputs["matrix"])["include"]
    for key in ("image", "registry_username", "registry_auth_secret",
                "allow_failure", "post_pr_comment"):
        assert first[key] == value
    assert second["image"].count(value) == 4
    assert outputs["has_containers"] == "true"
    assert outputs["container_count"] == "2"


ZAP_SCAN_FIELDS = (
    "target_url", "api_spec", "healthcheck_url", "max_duration_minutes",
    "rules_file", "context_file", "cmd_options", "fail_on_severity",
)


@pytest.mark.parametrize("value", VALUES)
def test_zap_config(value, tmp_path):
    outputs = parse("parse-zap-config", {"scan_groups": [{
        "name": value,
        "description": value,
        "target": {
            "mode": value,
            "healthcheck_url": value,
            "image": value,
            "ports": [value],
            "registry": {
                "host": value, "username": value, "auth_secret": value,
            },
        },
        "scans": [{
            "name": value,
            "type": "baseline",
            **{field: value for field in ZAP_SCAN_FIELDS},
            "auth": {
                "header_name": value, "header_value": value,
                "header_secret": value, "site": value,
            },
        }],
    }]}, tmp_path)

    [scan] = json.loads(outputs["matrix"])["include"]
    for key in (*ZAP_SCAN_FIELDS, "name", "image", "ports", "mode",
                "registry_username", "auth_header_value", "group_name"):
        assert scan[key] == value, key
    for key in ("name", "description", "mode", "image", "ports"):
        assert outputs[f"group_0_{key}"] == value
    assert outputs["total_scan_count"] == "1"


def scan_argv(cwd):
    return (cwd / "argv").read_text(encoding="utf-8").split("\0")[:-1]


def zap_action(cwd, **env):
    proc = run_script(
        ACTIONS / "scanner-zap" / "action.yml", "Run ZAP via Argus SDK", cwd,
        {
            "SCAN_TYPE": "baseline", "TARGET_URL": "", "APP_IMAGE_REF": "",
            "APP_PORTS": "", "APP_ENV": "", "STARTUP_TIMEOUT": "60",
            "FAIL_ON_SEVERITY": "none", **env,
        },
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return scan_argv(cwd)


@pytest.mark.parametrize("value", VALUES)
class TestZapAction:
    def test_target_url(self, value, tmp_path):
        argv = zap_action(
            tmp_path, TARGET_URL=value, SCAN_TYPE=value,
            FAIL_ON_SEVERITY=value,
        )
        for flag in ("--target", "--scan-type", "--severity-threshold"):
            assert f"{flag}={value}" in argv

    def test_image(self, value, tmp_path):
        argv = zap_action(
            tmp_path, APP_IMAGE_REF=value, APP_PORTS=value,
            STARTUP_TIMEOUT=value,
        )
        for flag in ("--image", "--port", "--startup-timeout"):
            assert f"{flag}={value}" in argv

    def test_app_env(self, value, tmp_path):
        """One ``KEY=VALUE`` per line; each line arrives as it was written."""
        lines = [f"A={value.splitlines()[0]}", f"B={value.splitlines()[-1]}"]
        argv = zap_action(
            tmp_path, TARGET_URL="http://app",
            APP_ENV=f"  {lines[0]}\n\n  {lines[1]}\n",
        )
        assert [a for a in argv if a.startswith("--env=")] == [
            f"--env={line}" for line in lines
        ]


@pytest.mark.parametrize("value", VALUES)
@pytest.mark.parametrize(("variable", "flag"), [
    ("TARGET_URL", "--target"), ("APP_IMAGE_REF", "--image"),
])
@pytest.mark.parametrize("workflow", [
    "scanner-zap.yml", "scanner-zap-from-config.yml",
])
def test_zap_workflow(workflow, variable, flag, value, tmp_path):
    proc = run_script(
        ROOT / ".github" / "workflows" / workflow,
        "Run scan", tmp_path,
        {
            "TARGET_URL": "", "APP_IMAGE_REF": "", variable: value,
            "SCAN_TYPE": value, "SEVERITY_THRESHOLD": value,
        },
        job="zap-scan",
    )

    assert proc.returncode == 0, proc.stdout + proc.stderr
    argv = scan_argv(tmp_path)
    for expected in (flag, "--scan-type", "--severity-threshold"):
        assert f"{expected}={value}" in argv


@pytest.mark.parametrize("example", [
    "actions-container-scan-matrix.yml",
    "actions-scanner-zap-from-config.yml",
])
def test_examples_pass_parsed_values_through_env(example):
    doc = yaml.safe_load(
        (ROOT / "examples" / "workflows" / example).read_text(encoding="utf-8"),
    )
    for job in doc["jobs"].values():
        for step in job.get("steps", []):
            script = step.get("run", "")
            for source in ("matrix.", "steps.parse.", "needs.setup.outputs."):
                assert "${{ " + source not in script, step.get("name")

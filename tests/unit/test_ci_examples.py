"""The SDK pipeline examples must run a real scan and report its real result.

They once installed only PyYAML and ended the scan with ``|| true``, so nothing
was scanned and the GitLab and Azure copies still passed. These tests run the
example steps with a stand-in ``argus`` that exits with a chosen code.
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
from pathlib import Path

import pytest
import yaml

from argus import __version__
from argus.cli import build_parser

REPO = Path(__file__).resolve().parents[2]
GITHUB = "examples/workflows/sdk-github-actions.yml"
GITLAB = "examples/ci-platforms/gitlab-ci.yml"
AZURE = "examples/ci-platforms/azure-devops.yml"
JENKINS = "examples/ci-platforms/Jenkinsfile"
PIPELINES = [GITHUB, GITLAB, AZURE, JENKINS]


def _read(path: str) -> str:
    return (REPO / path).read_text(encoding="utf-8")


def _scan_script(path: str) -> str:
    """The shell script of the step that runs the scan."""
    data = yaml.safe_load(_read(path))
    if path == GITHUB:
        scripts = [s.get("run", "") for s in data["jobs"]["security-scan"]["steps"]]
    elif path == AZURE:
        scripts = [s.get("script", "") for s in data["steps"]]
    else:
        scripts = ["\n".join(data["argus-scan"]["script"])]
    found = [s for s in scripts if "argus scan" in s]
    assert len(found) == 1, f"{path}: expected one scan step, found {len(found)}"
    return found[0]


def _scan_args(path: str) -> list[str]:
    """The arguments after ``argus``, up to the end of the command."""
    text = _read(path).replace("${ARGUS_RESULTS}", "argus-results")
    match = re.search(r"^[ \t-]*(?:python -m )?argus (scan\b.*(?:\n[ \t]*(?:\\|--).*)*)", text, re.M)
    assert match, f"{path}: no `argus scan` command"
    command = match.group(1).rstrip(" \\").replace("\\\n", " ")
    return shlex.split(command)


@pytest.mark.parametrize("path", PIPELINES)
def test_installs_this_release_of_argus(path):
    assert re.findall(r"pip install (\S+?)'?$", _read(path), re.M) == [
        f"argus-security=={__version__}"
    ]


@pytest.mark.parametrize("path", PIPELINES)
def test_scan_command_uses_real_flags_and_fails_on_a_broken_scanner(path):
    args = build_parser().parse_args(_scan_args(path))

    assert args.command == "scan"
    assert args.fail_on_scanner_error
    assert args.output_vars


@pytest.mark.parametrize("path", PIPELINES)
def test_scan_failure_is_never_hidden(path):
    assert "|| true" not in _read(path)


@pytest.mark.parametrize("exit_code", [0, 1, 2])
@pytest.mark.parametrize("path", [GITHUB, GITLAB, AZURE])
def test_step_exits_with_the_scan_result(path, exit_code, tmp_path):
    result, _ = _run_step(path, tmp_path, exit_code=exit_code)

    assert result.returncode == exit_code, result.stderr


@pytest.mark.parametrize("path", [GITHUB, GITLAB, AZURE])
def test_step_fails_when_argus_is_missing(path, tmp_path):
    result, _ = _run_step(path, tmp_path, exit_code=None)

    assert result.returncode != 0


def test_jenkins_acts_on_every_exit_code():
    """No Groovy runner here, so check the handling is wired up."""
    text = _read(JENKINS)

    assert "env.SCAN_EXIT = sh(returnStatus: true" in text
    assert re.search(r"if \(env\.SCAN_EXIT == '1'\) \{\s*unstable\(", text)
    assert re.search(r"else if \(env\.SCAN_EXIT != '0'\) \{\s*error\(", text)


def test_counts_are_passed_on_even_when_the_scan_fails(tmp_path):
    (tmp_path / "gh").mkdir()
    (tmp_path / "az").mkdir()
    _, outputs = _run_step(GITHUB, tmp_path / "gh", exit_code=1)
    azure, _ = _run_step(AZURE, tmp_path / "az", exit_code=1)

    assert "high_count=3" in outputs
    assert "##vso[task.setvariable variable=high_count]3" in azure.stdout


def _run_step(path: str, tmp_path: Path, *, exit_code: int | None):
    """Run the example's scan step. ``exit_code=None`` leaves argus out."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    if exit_code is not None:
        stub = bin_dir / "argus"
        stub.write_text(
            "#!/bin/sh\n"
            "mkdir -p argus-results\n"
            "echo high_count=3 > argus-results/counts.env\n"
            f"exit {exit_code}\n"
        )
        stub.chmod(0o755)
    outputs = tmp_path / "outputs"
    outputs.touch()
    result = subprocess.run(
        # Azure runs `script:` steps without -e, so the script itself has to
        # pass the exit code on.
        ["bash", *([] if path == AZURE else ["-e"]), "-c", _scan_script(path)],
        cwd=tmp_path,
        env={
            "PATH": os.pathsep.join([str(bin_dir), "/usr/bin", "/bin"]),
            "GITHUB_OUTPUT": str(outputs),
        },
        capture_output=True,
        text=True,
        timeout=30,
    )
    return result, outputs.read_text()

"""``scan container`` and ``scan zap`` exit 2 when a target was not scanned."""

import json
import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from argus.cli import EXIT_ERROR, EXIT_FINDINGS, main
from argus.core.models import Finding, Severity

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def fresh_argus_logger():
    """Earlier tests can leave a handler on a stream that is since closed."""
    logger = logging.getLogger("argus")
    saved = logger.handlers[:]
    logger.handlers.clear()
    yield
    logger.handlers[:] = saved


def shim(directory, name, body):
    directory.mkdir(exist_ok=True)
    path = directory / name
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(0o755)


@pytest.fixture
def broken_docker(tmp_path):
    """PATH where ``docker`` always fails and no scanner is installed."""
    bin_dir = tmp_path / "bin"
    shim(bin_dir, "docker", "exit 1")
    shim(bin_dir, "python", f'exec "{sys.executable}" "$@"')
    return f"{bin_dir}:/usr/bin:/bin"


def argus(args, cwd, path):
    return subprocess.run(
        [sys.executable, "-m", "argus", *args, "--output-dir", "out",
         "--no-timestamp"],
        cwd=cwd,
        env={"PATH": path, "ARGUS_NO_UPDATE_CHECK": "1", "HOME": str(cwd)},
        capture_output=True,
        text=True,
    )


@pytest.mark.parametrize("extra", [[], ["--fail-on-scanner-error"]])
@pytest.mark.parametrize("args", [
    pytest.param(["scan", "zap", "--target", "http://localhost:9"], id="scan"),
    pytest.param(["scan", "zap", "--image", "app:1", "--port", "80"], id="start"),
    pytest.param(["scan", "container", "--discover", "."], id="build"),
])
def test_unscanned_target_exits_2(args, extra, tmp_path, broken_docker):
    (tmp_path / "Dockerfile").write_text("FROM scratch\n")

    proc = argus([*args, *extra], tmp_path, broken_docker)

    assert proc.returncode == EXIT_ERROR, proc.stdout + proc.stderr


def _zap_summary(findings, **result):
    from argus.dast.engine import DastScanResult, DastScanSummary
    return DastScanSummary(results=[DastScanResult(
        name="app", image_ref="", findings=findings, **result,
    )])


def _container_summary(findings, **result):
    from argus.container.scanner import (
        ContainerScanResult, ContainerScanSummary,
    )
    return ContainerScanSummary(results=[ContainerScanResult(
        name="app", image_ref="app:1", combined_findings=findings, **result,
    )])


HIGH = Finding(id="X-1", title="t", severity=Severity.HIGH, scanner="x")
UNSCANNED = [
    pytest.param("zap", {"healthy": False}, id="zap-unhealthy"),
    pytest.param("zap", {"healthy": True, "scan_error": "boom"}, id="zap-error"),
    pytest.param("container", {"build_success": False}, id="container-build"),
    pytest.param("container", {"scan_error": "boom"}, id="container-crash"),
    pytest.param(
        "container", {"scanner_errors": {"trivy": "boom"}}, id="container-tool",
    ),
]


@pytest.mark.parametrize(("findings", "expected"), [
    pytest.param([], EXIT_ERROR, id="nothing-found"),
    pytest.param([HIGH], EXIT_FINDINGS, id="findings-first"),
])
@pytest.mark.parametrize(("kind", "result"), UNSCANNED)
def test_findings_over_the_limit_still_exit_1(
    kind, result, findings, expected, tmp_path, monkeypatch,
):
    summary = (_zap_summary if kind == "zap" else _container_summary)(
        findings, **result,
    )
    engine = type("Engine", (), {
        "__init__": lambda self, *a, **k: None,
        "run": lambda self: summary,
    })
    monkeypatch.setattr("argus.dast.DastEngine", engine)
    monkeypatch.setattr("argus.container.ContainerEngine", engine)
    monkeypatch.chdir(tmp_path)
    target = (
        ["--target", "http://localhost:9"] if kind == "zap"
        else ["--image", "app:1"]
    )

    with pytest.raises(SystemExit) as exit_info:
        main([
            "scan", kind, *target, "--severity-threshold", "high",
            "--output-dir", "out", "--no-timestamp",
        ])

    assert exit_info.value.code == expected


def run_action(action, step_name, cwd, path, env):
    steps = yaml.safe_load(
        (ROOT / ".github/actions" / action / "action.yml").read_text(),
    )["runs"]["steps"]
    script = next(s["run"] for s in steps if s.get("name") == step_name)
    proc = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        cwd=cwd,
        env={
            "PATH": f"{path}:{os.path.dirname(_which('jq'))}",
            "HOME": str(cwd),
            "ARGUS_NO_UPDATE_CHECK": "1",
            "GITHUB_OUTPUT": str(cwd / "output"),
            "GITHUB_STEP_SUMMARY": str(cwd / "summary"),
            **env,
        },
        capture_output=True,
        text=True,
    )
    outputs = dict(
        line.split("=", 1)
        for line in (cwd / "output").read_text().splitlines()
    )
    return proc, outputs


def _which(tool):
    import shutil
    found = shutil.which(tool)
    if not found:
        pytest.skip(f"{tool} is not installed")
    return found


def test_zap_action_is_red_and_incomplete(tmp_path, broken_docker):
    proc, outputs = run_action(
        "scanner-zap", "Run ZAP via Argus SDK", tmp_path, broken_docker,
        {
            "SCAN_TYPE": "baseline", "TARGET_URL": "http://localhost:9",
            "APP_IMAGE_REF": "", "APP_PORTS": "", "APP_ENV": "",
            "STARTUP_TIMEOUT": "60", "FAIL_ON_SEVERITY": "none",
        },
    )

    assert proc.returncode == EXIT_ERROR, proc.stdout + proc.stderr
    assert outputs["scan_status"] == "incomplete"


CONTAINER_ENV = {
    "IMAGE_REF": "app:1", "CONTAINER_NAME": "app", "SCANNERS": "trivy",
    "FAIL_ON_SEVERITY": "high",
}


def test_container_action_is_red(tmp_path, broken_docker):
    proc, outputs = run_action(
        "scanner-container", "Run container scan via Argus SDK",
        tmp_path, broken_docker, CONTAINER_ENV,
    )

    assert proc.returncode == EXIT_ERROR, proc.stdout + proc.stderr
    assert outputs["scan_status"] == "error"
    assert outputs["scan_error"] == "true"


def test_container_action_reports_the_error_beside_findings(tmp_path):
    """Exit 1 (findings) must not hide that a target was not scanned."""
    from argus.cli import _write_container_json

    _write_container_json(
        _container_summary([HIGH], scan_error="boom"), tmp_path / "written",
    )
    data = json.loads((tmp_path / "written/container-scan.json").read_text())
    (tmp_path / "data.json").write_text(json.dumps(data))
    bin_dir = tmp_path / "bin"
    shim(bin_dir, "python",
         "cp data.json container-reports/container-scan.json\nexit 1")

    proc, outputs = run_action(
        "scanner-container", "Run container scan via Argus SDK",
        tmp_path, f"{bin_dir}:/usr/bin:/bin", CONTAINER_ENV,
    )

    assert proc.returncode == EXIT_FINDINGS
    assert outputs["scan_status"] == "fail"
    assert outputs["scan_error"] == "true"

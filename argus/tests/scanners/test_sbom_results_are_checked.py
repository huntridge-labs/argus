"""Grype and Trivy SBOM scans that leave a bad report or exit in error are failed."""

import json
import stat
import subprocess
from pathlib import Path

import pytest

from argus.core.config import ArgusConfig
from argus.core.engine import ArgusEngine
from argus.scanners.grype import GrypeScanner
from argus.scanners.trivy import TrivyScanner

GOOD = {
    GrypeScanner: json.dumps({"matches": []}),
    TrivyScanner: json.dumps({"Results": []}),
}
SCANNERS = [
    pytest.param(GrypeScanner, id="grype"),
    pytest.param(TrivyScanner, id="trivy"),
]
UNREADABLE = [
    pytest.param('{"matches": [', id="cut-off"),
    pytest.param("", id="empty"),
    pytest.param("[]", id="list"),
    pytest.param("null", id="null"),
]


def run_local(scanner, report, code, tmp_path, monkeypatch):
    """Run ``scan()`` against a stand-in tool on PATH."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    tool = bin_dir / scanner.name
    (tmp_path / "report").write_text(report, encoding="utf-8")
    tool.write_text(
        "#!/bin/sh\n"
        'while [ $# -gt 0 ]; do\n'
        '  case "$1" in --file|--output) out="$2";; esac\n'
        "  shift\n"
        "done\n"
        f'cat "{tmp_path}/report" > "$out"\n'
        f"exit {code}\n",
        encoding="utf-8",
    )
    tool.chmod(tool.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_dir}:/usr/bin:/bin")
    return scanner().scan(str(tmp_path), {"sbom_path": "sbom.json"})


def run_container(scanner, report, code, tmp_path, monkeypatch):
    """Run the engine's container path with ``docker run`` stood in."""
    engine = ArgusEngine(ArgusConfig.from_dict({
        "execution": {"backend": "docker", "verify_image_signatures": False},
    }))
    monkeypatch.setattr(engine, "_pull_image", lambda image: True)
    monkeypatch.setattr(engine, "_get_image_digest", lambda image: "sha256:abc")

    def docker_run(cmd, **kwargs):
        output = next(a for a in cmd if a.endswith(":/output"))
        Path(output.removesuffix(":/output"), "results.json").write_text(report)
        return subprocess.CompletedProcess(cmd, code, "", "tool error text")

    monkeypatch.setattr(subprocess, "run", docker_run)
    sbom = tmp_path / "sbom.json"
    sbom.write_text("{}")
    return engine._run_in_container(
        scanner(), str(tmp_path), {"sbom_path": str(sbom)},
    )


MODES = [
    pytest.param(run_local, id="local"),
    pytest.param(run_container, id="container"),
]


def failed(result):
    return bool(
        result.metadata.get("parse_failed")
        or result.metadata.get("execution_failed")
    )


@pytest.mark.parametrize("run", MODES)
@pytest.mark.parametrize("scanner", SCANNERS)
@pytest.mark.parametrize("report", UNREADABLE)
def test_unreadable_report_is_a_failed_scan(
    run, scanner, report, tmp_path, monkeypatch,
):
    assert failed(run(scanner, report, 0, tmp_path, monkeypatch))


@pytest.mark.parametrize("run", MODES)
@pytest.mark.parametrize("scanner", SCANNERS)
def test_good_report_passes(run, scanner, tmp_path, monkeypatch):
    assert not failed(run(scanner, GOOD[scanner], 0, tmp_path, monkeypatch))


@pytest.mark.parametrize("run", MODES)
@pytest.mark.parametrize("scanner", SCANNERS)
def test_error_exit_with_a_report_is_a_failed_scan(
    run, scanner, tmp_path, monkeypatch,
):
    result = run(scanner, GOOD[scanner], 1, tmp_path, monkeypatch)

    assert result.metadata["execution_failed"] is True
    assert "exit=1" in result.metadata["execution_failure_reason"]


@pytest.mark.parametrize("run", MODES)
def test_grype_severity_exit_is_not_a_failure(run, tmp_path, monkeypatch):
    """``fail-on-severity`` in a Grype config file makes Grype exit 2."""
    assert not failed(
        run(GrypeScanner, GOOD[GrypeScanner], 2, tmp_path, monkeypatch),
    )


@pytest.mark.parametrize("args", [
    pytest.param(
        TrivyScanner().container_args({"sbom_path": "sbom.json"}), id="container",
    ),
])
def test_trivy_findings_never_change_the_exit_code(args):
    assert args[args.index("--exit-code") + 1] == "0"
    assert args[args.index("--exit-on-eol") + 1] == "0"

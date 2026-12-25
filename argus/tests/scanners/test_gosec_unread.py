"""gosec exits 0 with no issues when it cannot load the code (#711 marking).

The fixtures are real gosec reports.
"""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from argus.cli import main
from argus.core.config import ArgusConfig
from argus.core.engine import ArgusEngine
from argus.scanners.gosec import GosecScanner

FIXTURES = Path(__file__).parents[3] / "tests" / "fixtures" / "scanner-outputs" / "gosec"

# fixture, findings, failed
CASES = [
    ("go-too-old.json", 0, True),
    ("one-module-unread.json", 2, True),
    ("two-packages-one-dir.json", 0, True),
    ("missing-deps.json", 2, False),
    ("syntax-errors.json", 2, False),
    # Go's own tools skip testdata, so a broken package there doesn't count,
    # unless nothing at all was read.
    ("broken-testdata.json", 2, False),
    ("broken-testdata-and-unread.json", 2, True),
    ("only-broken-testdata.json", 0, True),
]


def _fake_run(monkeypatch, fixture):
    """Answer the gosec (or ``docker run``) call with a saved report."""
    real_run = subprocess.run

    def run(command, **kwargs):
        if command[0] == "gosec":
            out = next(a for a in command if a.startswith("-out="))[len("-out="):]
        elif command[1:2] == ["run"]:
            mount = next(a for a in command if a.endswith(":/output"))
            out = Path(mount[: -len(":/output")]) / "results.json"
        else:
            return real_run(command, **kwargs)
        shutil.copy(FIXTURES / fixture, out)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(subprocess, "run", run)


def _local(monkeypatch, fixture):
    monkeypatch.setattr(GosecScanner, "is_available", lambda self: True)
    monkeypatch.setattr(ArgusEngine, "_verify_tool_version", lambda self, s: None)
    monkeypatch.setattr(ArgusEngine, "_get_tool_version", lambda self, s: "2.24.6")
    _fake_run(monkeypatch, fixture)


def _container(monkeypatch, fixture):
    monkeypatch.setattr(ArgusEngine, "_is_docker_available", lambda self: True)
    monkeypatch.setattr(ArgusEngine, "_start_prewarm", lambda self, jobs: None)
    monkeypatch.setattr(ArgusEngine, "_pull_image", lambda self, image: True)
    monkeypatch.setattr(ArgusEngine, "_get_image_digest", lambda self, image: "sha256:0")
    _fake_run(monkeypatch, fixture)


def _scan(tmp_path, backend):
    engine = ArgusEngine(ArgusConfig.from_dict({"execution": {"backend": backend}}))
    engine.register_scanner(GosecScanner())
    return engine.run(scanner_names=["gosec"], path=str(tmp_path))


@pytest.mark.parametrize("fixture,count,failed", CASES)
@pytest.mark.parametrize("backend,fake", [("local", _local), ("docker", _container)])
def test_unread_code_fails_the_scanner(
    tmp_path, monkeypatch, backend, fake, fixture, count, failed,
):
    fake(monkeypatch, fixture)
    summary = _scan(tmp_path, backend)
    result = summary.results[0]
    assert len(result.findings) == count
    assert bool(result.metadata.get("execution_failed")) is failed
    assert summary.failed_scanners == (["gosec"] if failed else [])


def test_reason_says_what_to_do(tmp_path, monkeypatch):
    _local(monkeypatch, "go-too-old.json")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "argus.yml").write_text("execution:\n  backend: local\n")
    with pytest.raises(SystemExit):
        main(["scan", "gosec", "-f", "json", "-o", str(tmp_path / "out")])
    report = next((tmp_path / "out").rglob("argus-results.json"))
    metadata = json.loads(report.read_text())["results"][0]["metadata"]
    assert metadata["execution_failure_reason"] == (
        "gosec could not read code that needs Go 1.99.0 because it runs Go 1.26.0. "
        "Use a newer gosec."
    )

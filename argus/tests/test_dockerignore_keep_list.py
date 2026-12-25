"""A .dockerignore keep list says what goes into the image, not what to scan."""

import logging

import pytest

from argus.core.config import ArgusConfig
from argus.core.engine import ArgusEngine
from argus.core.exclusions import build_exclusion_set
from argus.core.models import Finding, ScanResult, Severity

LOCATIONS = [
    "Dockerfile:1",
    "main.py:1",
    "cmd/app.py:2",
    "lib/tool.py:1",
    "lib/testdata/sample.py:1",
    "cmd/node_modules/pkg/index.js:1",
    ".github/workflows/ci.yml:3",
]

MATCH_ALL = ["*", "**", "/*", "./*", "**/*", "*/", "/**"]


class _Scanner:
    """Reports one finding per location; records the exclude list it was given."""

    def __init__(self, name):
        self.name = name
        self.exclude = None

    def is_available(self):
        return True

    def scan(self, path, config=None):
        self.exclude = (config or {}).get("exclude", "")
        return ScanResult(scanner=self.name, findings=[
            Finding(id=loc, severity=Severity.HIGH, title="t", location=loc)
            for loc in LOCATIONS
        ])


def _scan(tmp_path, backend, monkeypatch):
    """(kept locations, exclude list the tool got) for one engine run."""
    engine = ArgusEngine(ArgusConfig.from_dict({"execution": {"backend": backend}}))
    scanner = _Scanner("fake")
    engine.register_scanner(scanner)
    if backend != "local":
        scanner.container_image = "example/fake:1"
        scanner.container_args = lambda config=None: []
        monkeypatch.setattr(engine, "_is_docker_available", lambda: True)
        monkeypatch.setattr(engine, "_start_prewarm", lambda jobs: None)
        monkeypatch.setattr(
            engine, "_run_in_container",
            lambda s, path, config: s.scan(path, config),
        )
    summary = engine.run(scanner_names=["fake"], path=str(tmp_path))
    return [f.location for f in summary.results[0].findings], scanner.exclude


@pytest.mark.parametrize("backend", ["local", "docker"])
@pytest.mark.parametrize("line", MATCH_ALL)
def test_keep_list_changes_nothing(tmp_path, monkeypatch, backend, line):
    without = _scan(tmp_path, backend, monkeypatch)
    (tmp_path / ".dockerignore").write_text(f"# image\n{line}\n!cmd\n!go.mod\n")
    assert _scan(tmp_path, backend, monkeypatch) == without


def test_other_lines_still_count(tmp_path, monkeypatch):
    (tmp_path / ".dockerignore").write_text("*\n!cmd\n**/testdata\n")
    kept, exclude = _scan(tmp_path, "local", monkeypatch)
    assert "lib/testdata/sample.py:1" not in kept
    assert "lib/tool.py:1" in kept
    assert "**/testdata" in exclude.split(",")


def test_reinclude_of_an_ordinary_line_still_works(tmp_path):
    (tmp_path / ".dockerignore").write_text("*\n!cmd\nlib\n!lib/tool.py\n")
    patterns = build_exclusion_set(str(tmp_path), use_defaults=True)
    assert patterns[-2:] == ["lib", "!lib/tool.py"]
    assert "!cmd" not in patterns


def test_file_without_a_match_all_line_is_unchanged(tmp_path):
    (tmp_path / ".dockerignore").write_text("!cmd\n*.log\nDockerfile\n")
    patterns = build_exclusion_set(str(tmp_path))
    assert patterns[-3:] == ["!cmd", "*.log", "Dockerfile"]


def test_gitignore_keeps_gits_meaning(tmp_path, monkeypatch):
    (tmp_path / ".gitignore").write_text("*\n!cmd\n")
    kept, _ = _scan(tmp_path, "local", monkeypatch)
    assert kept == ["cmd/app.py:2", "cmd/node_modules/pkg/index.js:1"]


def test_said_once_per_run(tmp_path, monkeypatch, caplog):
    (tmp_path / ".dockerignore").write_text("*\n!cmd\n")
    with caplog.at_level(logging.INFO, logger="argus"):
        _scan(tmp_path, "local", monkeypatch)
    said = [r for r in caplog.records if "what goes into the image" in r.getMessage()]
    assert len(said) == 1

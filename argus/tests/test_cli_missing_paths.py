"""A named path or config that isn't there stops the run with exit code 2."""

from __future__ import annotations

import asyncio
import json
import logging
import os

import pytest

from argus import cli
from argus.cli import EXIT_ERROR, EXIT_SUCCESS, main


@pytest.fixture(autouse=True)
def project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "app.py").write_text("x = 1\n")
    logger = logging.getLogger("argus")
    before = list(logger.handlers)
    yield tmp_path
    # A handler added here writes to this test's captured stderr.
    logger.handlers[:] = before


def _run(capsys, *argv):
    """Exit code and stderr of ``argus <argv>``."""
    try:
        code = main(list(argv))
    except SystemExit as exc:
        code = exc.code
    return code, capsys.readouterr().err


def _config(project, text):
    (project / "argus.yml").write_text(text)


@pytest.mark.parametrize("argv, expected", [
    (["scan", "--path", "nope"], "path not found: nope (--path)"),
    (["scan", "bandit", "--path", "nope"], "path not found: nope (--path)"),
    (["scan", "--config", "nope.yml"], "config file not found: nope.yml (--config)"),
    (["scan", "--config", "."], "config file not found: . (--config)"),
    (["scan", "container", "--config", "nope.yml"], "config file not found: nope.yml"),
    (["scan", "container", "--discover", "nope"], "path not found: nope (--discover)"),
    (["scan", "container", "--discover", ""], "--discover needs a path"),
    (["scan", "--dry-run", "--path", "nope"], "path not found: nope (--path)"),
    (["collect", "nope"], "input directory not found: nope"),
])
def test_one_line_and_exit_2(argv, expected, project, capsys):
    code, err = _run(capsys, *argv)
    assert code == EXIT_ERROR
    assert expected in err
    assert len(err.strip().splitlines()) == 1
    # Nothing was written: no results folder, no empty audit package.
    assert sorted(p.name for p in project.iterdir()) == ["app.py"]


class TestPathInConfig:
    def test_missing_path_names_the_scanner(self, project, capsys):
        _config(project, "scanners:\n  bandit:\n    path: nope\n")
        code, err = _run(capsys, "scan", "--dry-run")
        assert code == EXIT_ERROR
        assert "path not found: nope (scanners.bandit.path" in err

    @pytest.mark.parametrize("text, argv", [
        # Not used by this run: turned off, another scanner, or --path wins.
        ("scanners:\n  bandit:\n    enabled: false\n    path: nope\n", []),
        ("scanners:\n  bandit:\n    path: nope\n  osv: {}\n", ["osv"]),
        ("scanners:\n  bandit:\n    path: nope\n", ["--path", "."]),
    ])
    def test_unused_paths_are_ignored(self, text, argv, project, capsys):
        _config(project, text)
        code, _ = _run(capsys, "scan", *argv, "--dry-run")
        assert code == EXIT_SUCCESS


def test_missing_search_path_in_config(project, capsys):
    _config(project, "containers:\n  discover: true\n  search_paths: [nope]\n")
    code, err = _run(capsys, "scan", "container")
    assert code == EXIT_ERROR
    assert "path not found: nope (containers.search_paths" in err


def test_config_from_a_pipe_still_works(capsys):
    read, write = os.pipe()
    os.write(write, b"scanners:\n  bandit: {}\n")
    os.close(write)
    try:
        code, _ = _run(capsys, "scan", "--config", f"/dev/fd/{read}", "--dry-run")
    finally:
        os.close(read)
    assert code == EXIT_SUCCESS


def test_mcp_scan_reports_a_missing_path():
    pytest.importorskip("mcp")
    from argus.mcp import argus_scan

    reply = json.loads(asyncio.run(argus_scan(path="nope")))
    assert reply["error"] == "path not found: nope"


def test_a_file_is_a_valid_path(capsys):
    code, _ = _run(capsys, "scan", "bandit", "--path", "app.py", "--dry-run")
    assert code == EXIT_SUCCESS


def test_list_ignores_a_missing_path(capsys):
    code, _ = _run(capsys, "scan", "--list", "--path", "nope")
    assert code == EXIT_SUCCESS


class TestContainersBlock:
    IMAGES = "containers:\n  images:\n    - image: app:1\n"

    @pytest.mark.parametrize("block", ["{}", "{enabled: true}"])
    def test_stops_when_images_were_asked_for(self, block, project, capsys):
        _config(project, f"scanners:\n  container: {block}\n{self.IMAGES}")
        code, err = _run(capsys, "scan", "--dry-run")
        assert code == EXIT_ERROR
        assert "Run 'argus scan container'" in err

    def test_note_when_the_file_serves_both_commands(self, project, capsys):
        _config(project, f"scanners:\n  bandit: {{}}\n{self.IMAGES}")
        code, err = _run(capsys, "scan", "--dry-run")
        assert code == EXIT_SUCCESS
        assert "Note: argus.yml lists container images" in err

    @pytest.mark.parametrize("text", [
        "scanners:\n  container: {enabled: false}\n" + IMAGES,
        "scanners:\n  container: {image_ref: app:1}\n" + IMAGES,
        "scanners:\n  bandit: {}\n",
    ])
    def test_quiet_otherwise(self, text, project, capsys):
        _config(project, text)
        code, err = _run(capsys, "scan", "--dry-run")
        assert code == EXIT_SUCCESS
        assert "container images" not in err

    def test_command_keeps_the_config_flag(self, project, capsys):
        (project / "ci.yml").write_text(f"scanners:\n  bandit: {{}}\n{self.IMAGES}")
        _, err = _run(capsys, "scan", "--config", "ci.yml", "--dry-run")
        assert "argus scan container --config ci.yml" in err


def test_exit_code_is_the_documented_one():
    assert cli.EXIT_ERROR == 2

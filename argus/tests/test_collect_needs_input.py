"""``argus collect`` exits 2 and writes nothing when there is nothing to collect."""

import subprocess
import sys

import pytest

from argus.cli import EXIT_ERROR, EXIT_SUCCESS


def collect(cwd):
    return subprocess.run(
        [sys.executable, "-m", "argus", "collect", "in", "--no-update-check",
         "-o", "package"],
        cwd=cwd, capture_output=True, text=True,
    )


def local_layout(root):
    run = root / "2026-05-17T01-46-56Z"
    run.mkdir()
    (run / "argus-results.json").write_text("{}")


@pytest.mark.parametrize("fill", [
    pytest.param(lambda root: None, id="empty"),
    pytest.param(lambda root: (root / "notes.txt").write_text("x"), id="stray-file"),
    pytest.param(lambda root: (root / "other").mkdir(), id="unrelated-folder"),
    pytest.param(
        lambda root: (root / "argus-results-bandit").mkdir(), id="empty-result-folder",
    ),
    pytest.param(local_layout, id="local-layout"),
])
def test_nothing_to_collect(fill, tmp_path):
    (tmp_path / "in").mkdir()
    fill(tmp_path / "in")

    proc = collect(tmp_path)

    output = proc.stdout + proc.stderr
    assert proc.returncode == EXIT_ERROR, output
    assert "nothing to collect in in" in output
    assert "package written" not in output.lower()
    assert "package created" not in output.lower()
    assert not (tmp_path / "package").exists()


def test_a_scanner_with_no_files_is_named(tmp_path):
    result = tmp_path / "in" / "argus-results-bandit"
    result.mkdir(parents=True)
    (result / "argus-results.json").write_text("{}")
    (tmp_path / "in" / "argus-results-zizmor").mkdir()

    proc = collect(tmp_path)

    assert proc.returncode == EXIT_SUCCESS, proc.stderr
    assert "no result files from zizmor" in proc.stdout + proc.stderr
    assert (tmp_path / "package/scanners/zizmor").is_dir()


def test_results_are_collected(tmp_path):
    result = tmp_path / "in" / "argus-results-bandit"
    result.mkdir(parents=True)
    (result / "argus-results.json").write_text("{}")

    proc = collect(tmp_path)

    assert proc.returncode == EXIT_SUCCESS, proc.stderr
    assert (tmp_path / "package/scanners/bandit/argus-results.json").is_file()

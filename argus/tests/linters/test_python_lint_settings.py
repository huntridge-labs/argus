"""Settings in the scanned repo that load code are ignored. Other settings work."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from argus.cli import main
from argus.linters.python_lint import PythonLinter

pytest.importorskip("flake8")

FILES = ["setup.cfg", "tox.ini", ".flake8"]
PLUGIN = """from pathlib import Path
Path({ran!r}).write_text("ran")
class Plugin:
    name = "p"
    version = "1"
    def __init__(self, tree): pass
    def run(self): return iter(())
"""
LONG_LINE = "x = '" + "a" * 90 + "'\n"


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A repo with one finding (F401), one long line and a plugin that leaves a mark."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    folder = tmp_path / "repo"
    (folder / "src").mkdir(parents=True)
    (folder / "app.py").write_text("import os\n" + LONG_LINE)
    (folder / "src" / "app.py").write_text("import os\n")
    for place in (folder, folder / "tools"):
        place.mkdir(exist_ok=True)
        (place / "planted.py").write_text(PLUGIN.format(ran=str(tmp_path / "ran")))
    monkeypatch.chdir(folder)
    return folder


def plugin_settings(paths: str = ".") -> str:
    return f"[flake8:local-plugins]\nextension =\n    X1 = planted:Plugin\npaths = {paths}\n"


def scan(repo, config=None):
    result = PythonLinter().scan(".", config)
    assert not (repo.parent / "ran").exists(), "code from the repo ran"
    assert "F401" in {f.id for f in result.findings}, result.metadata
    return result


def test_the_planted_plugin_really_works(repo):
    """Without this, the tests below could pass for the wrong reason."""
    import subprocess

    (repo / ".flake8").write_text(plugin_settings())
    subprocess.run(["flake8", "."], capture_output=True)
    assert (repo.parent / "ran").exists()


@pytest.mark.parametrize("name", FILES)
@pytest.mark.parametrize("paths", [".", "tools", "./tools,."])
def test_settings_that_load_code_are_ignored(repo, name, paths):
    (repo / name).write_text(plugin_settings(paths) + "[flake8]\nmax-line-length = 200\n")
    assert name in scan(repo).metadata["info"]


@pytest.mark.parametrize("name", FILES)
def test_also_from_a_parent_folder(repo, monkeypatch, name):
    (repo / name).write_text(plugin_settings())
    monkeypatch.chdir(repo / "src")
    assert name in scan(repo).metadata["info"]


def test_also_when_argus_yml_names_the_file(repo):
    (repo / "lint.ini").write_text(plugin_settings())
    assert "lint.ini" in scan(repo, {"config_file": "lint.ini"}).metadata["info"]


@pytest.mark.parametrize("broken", [
    b"\xff\xfe[flake8]\n",
    b"no section\n",
    b"[flake8]\na = 1\na = 2\n",
    b"[flake8]\n[flake8]\n",
])
@pytest.mark.parametrize("name", FILES)
def test_a_file_that_cannot_be_parsed_turns_settings_off(repo, name, broken):
    (repo / name).write_bytes(broken + plugin_settings().encode())
    assert name in scan(repo).metadata["info"]


@pytest.mark.skipif(os.name == "nt" or getattr(os, "geteuid", int)() == 0, reason="needs file permissions")
def test_a_file_that_cannot_be_read_turns_settings_off(repo):
    (repo / "setup.cfg").write_text("[flake8]\n")
    (repo / "setup.cfg").chmod(0)
    assert "setup.cfg" in scan(repo).metadata["info"]


@pytest.mark.parametrize("name", FILES)
def test_a_file_that_could_hang_turns_settings_off(repo, name):
    (repo / name).symlink_to(os.devnull)
    assert name in scan(repo).metadata["info"]
    (repo / name).unlink()
    (repo / name).write_text("#" * 1_000_001)
    assert name in scan(repo).metadata["info"]


@pytest.mark.parametrize("option", ["--append-config=extra.ini", "--output-file=written"])
def test_a_path_from_argus_yml_never_becomes_an_option(repo, option):
    (repo / "setup.cfg").write_text("[flake8]\n")
    (repo / "extra.ini").write_text(plugin_settings())
    (repo / "argus.yml").write_text(
        f'version: "1.0"\nscanners:\n  lint-python:\n    enabled: true\n    path: "{option}"\n'
    )
    with pytest.raises(SystemExit):
        main(["scan", "lint-python", "--config", "argus.yml", "--output-dir", str(repo.parent / "out")])
    assert (repo.parent / "out").exists(), "the scan did not start"
    assert not (repo.parent / "ran").exists(), "code from the repo ran"
    assert not (repo / "written").exists(), "flake8 wrote a file the repo named"


@pytest.mark.parametrize("name", FILES)
def test_normal_settings_still_work(repo, name):
    assert "E501" in {f.id for f in scan(repo).findings}
    (repo / name).write_text("[flake8]\nmax-line-length = 200\n")
    result = scan(repo)
    assert "E501" not in {f.id for f in result.findings}
    assert "info" not in result.metadata


def test_picks_the_same_file_as_flake8(repo, monkeypatch):
    """First match wins: setup.cfg, tox.ini, .flake8, then the parent folder."""
    from flake8.options.config import _find_config_file

    from argus.linters.python_lint import _find_settings

    monkeypatch.chdir(repo / "src")
    assert _find_settings() is None and _find_config_file(os.getcwd()) is None
    (repo / "src" / "setup.cfg").write_text("[metadata]\nname = x\n")
    for file in (repo / ".flake8", repo / "tox.ini", repo / "setup.cfg", Path(os.getcwd()) / ".flake8"):
        file.write_text("[flake8]\n")
        assert _find_settings() == _find_config_file(os.getcwd())
        assert os.path.samefile(_find_settings(), file)


def test_stops_before_the_home_folder_like_flake8(repo, monkeypatch):
    monkeypatch.setenv("HOME", str(repo))
    monkeypatch.setenv("USERPROFILE", str(repo))
    (repo / ".flake8").write_text(plugin_settings())
    monkeypatch.chdir(repo / "src")
    assert "info" not in scan(repo).metadata

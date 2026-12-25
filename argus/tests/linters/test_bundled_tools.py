"""yamllint and flake8 come with argus, so they work without being on PATH."""

from __future__ import annotations

import os
import subprocess
import sys
import sysconfig
from pathlib import Path

import pytest

from argus.core.scanner_template import find_bundled_tool
from argus.linters.python_lint import PythonLinter
from argus.linters.yamllint import YamllintLinter

LINTERS = [
    (YamllintLinter, "yamllint", "data.yaml", "a:   1\n"),
    (PythonLinter, "flake8", "app.py", "x=1\n"),
]


@pytest.fixture
def only_argus_on_path(monkeypatch, tmp_path):
    """What pipx and ``uv tool install`` leave on PATH: none of the tools."""
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))


@pytest.mark.parametrize("linter, tool, name, text", LINTERS)
def test_bundled_linter_runs_when_it_is_not_on_path(only_argus_on_path, tmp_path, linter, tool, name, text):
    pytest.importorskip(tool)
    (tmp_path / name).write_text(text)
    assert linter().is_available()
    assert linter().tool_version()
    result = linter().scan(str(tmp_path))
    assert not result.metadata.get("execution_failed")
    assert result.findings


@pytest.mark.parametrize("linter, tool, name, text", LINTERS)
def test_a_tool_on_path_still_wins(monkeypatch, tmp_path, linter, tool, name, text):
    own = tmp_path / (f"{tool}.bat" if os.name == "nt" else tool)
    own.write_text("")
    own.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    assert linter()._build_command(".", {})[0] == tool


@pytest.mark.parametrize("linter, tool, name, text", LINTERS)
def test_a_missing_tool_is_still_missing(only_argus_on_path, monkeypatch, tmp_path, linter, tool, name, text):
    monkeypatch.setattr(sysconfig, "get_path", lambda *_: str(tmp_path / "nothing"))
    assert not linter().is_available()
    assert linter().tool_version() is None
    assert linter().scan(str(tmp_path)).metadata["execution_failed"]


def test_the_windows_fallback_lints_too(monkeypatch, tmp_path):
    """Windows can block yamllint.exe. Argus then starts it through Python."""
    pytest.importorskip("yamllint")
    from argus.linters import yamllint as module

    (tmp_path / "data.yaml").write_text("a:   1\n")
    monkeypatch.chdir(tmp_path)
    real_run, commands = subprocess.run, []

    def blocked_program(cmd, **kwargs):
        commands.append(cmd)
        if cmd[0] != sys.executable:
            raise PermissionError(13, "Access is denied", cmd[0])
        with monkeypatch.context() as real_platform:
            real_platform.setattr(sys, "platform", platform)
            return real_run(cmd, **kwargs)

    platform = sys.platform
    monkeypatch.setattr(module, "find_bundled_tool", lambda name: name)
    monkeypatch.setattr(module.subprocess, "run", blocked_program)
    monkeypatch.setattr(sys, "platform", "win32")
    result = YamllintLinter().scan(".")
    assert commands[-1][0] == sys.executable
    assert any(f.id == "colons" for f in result.findings)


def test_looks_in_the_environment_argus_runs_from(only_argus_on_path):
    found = find_bundled_tool("yamllint")
    assert found and Path(found).parent == Path(sysconfig.get_path("scripts"))


def test_a_match_in_the_current_folder_does_not_count(monkeypatch):
    """Windows looks in the current folder before PATH."""
    monkeypatch.setattr("shutil.which", lambda name: f"{os.curdir}{os.sep}{name}")
    found = find_bundled_tool("yamllint")
    assert found and Path(found).parent == Path(sysconfig.get_path("scripts"))


@pytest.mark.skipif(os.name == "nt", reason="uses a POSIX program file")
def test_finds_a_user_install(only_argus_on_path, monkeypatch, tmp_path):
    folders = {(): tmp_path / "python", (sysconfig.get_preferred_scheme("user"),): tmp_path / "user"}
    monkeypatch.setattr(sysconfig, "get_path", lambda _, *scheme: str(folders[scheme]))
    tool = tmp_path / "user" / "flake8"
    tool.parent.mkdir()
    tool.write_text("")
    tool.chmod(0o755)
    monkeypatch.setattr("site.ENABLE_USER_SITE", False)
    assert find_bundled_tool("flake8") is None
    monkeypatch.setattr("site.ENABLE_USER_SITE", True)
    assert find_bundled_tool("flake8") == str(tool)

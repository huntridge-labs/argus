"""Our GitHub Actions install only what uv.lock lists, with checksums."""

from __future__ import annotations

import importlib.util
import re
import subprocess
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
ACTIONS = ROOT / ".github" / "actions"
SCRIPT = ACTIONS / "setup-argus" / "install.py"

spec = importlib.util.spec_from_file_location("action_install", SCRIPT)
install = importlib.util.module_from_spec(spec)
spec.loader.exec_module(install)


@pytest.fixture
def pip_calls(monkeypatch):
    """Run install.py without pip. Gives each pip command and the list it got."""
    calls = []

    def run(command, env):
        listed = [Path(command[i + 1]).read_text() for i, arg in enumerate(command) if arg == "-r"]
        calls.append((command, "".join(listed), env))
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(install.subprocess, "run", run)
    install.main()
    return calls


def test_every_dependency_is_listed_with_version_and_checksum(pip_calls):
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    wanted = {re.split(r"[^\w.-]", d)[0].lower() for d in project["dependencies"]}
    lines = pip_calls[1][1].splitlines()
    assert wanted <= {line.split("==")[0] for line in lines}
    assert all(re.fullmatch(r"\S+==\S+( --hash=sha256:[0-9a-f]{64})+", line) for line in lines)


def test_the_build_tool_is_locked_too_and_stays_out_of_the_job(pip_calls):
    command, listed, _ = pip_calls[0]
    assert re.match(r"setuptools==\S+ --hash=sha256:", listed)
    assert "--no-user" in command
    folder = command[command.index("--target") + 1]
    for command, _, env in pip_calls[1:]:
        assert "--no-build-isolation" in command
        assert env["PYTHONPATH"] == folder


def test_pip_never_picks_a_version_itself(pip_calls):
    assert all({"--require-hashes", "--no-deps"} & set(command) for command, _, _ in pip_calls)


def test_every_step_starts_pip_the_same_way(pip_calls):
    assert all(command[1:4] == ["-P", "-m", "pip"] for command, _, _ in pip_calls)


@pytest.mark.parametrize("need", [
    {"name": "a", "marker": "sys_platform == 'win32'"},
    {"name": "a", "extra": ["b"]},
    {"name": "missing"},
])
def test_stops_on_a_lock_entry_it_cannot_read(need):
    with pytest.raises(SystemExit, match="can't read"):
        install.requirements([{"name": "a", "version": "1"}], [need])


def test_a_failed_install_fails_the_step(monkeypatch):
    monkeypatch.setattr(install.subprocess, "run", lambda c, env: subprocess.CompletedProcess(c, 3))
    with pytest.raises(SystemExit) as stop:
        install.main()
    assert stop.value.code == 3


@pytest.mark.parametrize("action", sorted(ACTIONS.glob("*/action.yml")), ids=lambda p: p.parent.name)
def test_actions_do_not_download_moving_code(action):
    code = "\n".join(line for line in action.read_text().splitlines() if not line.lstrip().startswith("#"))
    assert not re.search(r"pip install [\"']?\$\{\{", code), "use setup-argus/install.py"
    assert not re.search(r"(curl|wget)\b.*\|\s*(sudo\s+)?(ba)?sh\b", code), "pin it and check it first"

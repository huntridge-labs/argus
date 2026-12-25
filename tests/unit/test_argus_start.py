"""Argus starts the same way everywhere: ``python -P -m argus``."""

from __future__ import annotations

import re
import runpy
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
ACTIONS = sorted((ROOT / ".github/actions").glob("*/action.yml"))
WORKFLOWS = sorted((ROOT / ".github/workflows").glob("*.yml"))
IMAGES = sorted((ROOT / "docker").glob("Dockerfile.*"))
SDK = sorted(p for p in (ROOT / "argus").rglob("*.py") if "tests" not in p.parts)

REUSABLE = [p for p in WORKFLOWS if "workflow_call" in p.read_text(encoding="utf-8")]

# A Python program in a shell line or an argument list, then its arguments.
START = re.compile(
    r"""(?:\bpython[0-9.]*(?:\.exe)?|\bpy(?=\s+-)|\$\{?PYTHON\w*\}?|\bsys\.executable)(?![\w/.-])["']?(?P<rest>[^\n;)\]]*)"""
)


def without_p(text: str) -> list[str]:
    """Python starts with ``-m``, ``-c`` or stdin that have no ``-P`` or ``-I``."""
    found = []
    for match in START.finditer(re.sub(r"\\\n\s*", " ", text)):
        words = [w.strip("\"'") for w in re.split(r"[\s,]+", match["rest"]) if w.strip("\"'")]
        while words:
            word = words.pop(0)
            if word == "-" or word.startswith("<<"):
                found.append(match[0])
            if not re.match(r"-[A-Za-z0-9]", word):
                break
            # Options can share a dash: -um, -Sc. Stop at -m or -c.
            flags = re.match(r"-([A-Za-z0-9]*?)([mcXW]|$|[^A-Za-z0-9])", word)
            if set(flags[1]) & set("PI"):
                break
            if flags[2] in ("m", "c"):
                found.append(match[0])
                break
            if flags[2] in ("X", "W") and word.endswith(flags[2]) and words:
                words.pop(0)
    return found


def code(path: Path) -> str:
    """The file without comment lines, descriptions and ``quoted`` commands."""
    text = re.sub(r"`+python[^`\n]*`+", "", path.read_text(encoding="utf-8"))
    return "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith(("#", "description:")))


def ids(path: Path) -> str:
    return str(path.relative_to(ROOT))


@pytest.mark.parametrize("text", [
    "python -m argus scan bandit",
    'CMD="python3 -m argus scan zap"',
    'ENTRYPOINT ["python", "-m", "argus"]',
    'argv = [sys.executable, "-m", "argus", "scan"]',
    "python -u -m argus scan",
    "python -um argus scan",
    "python3.12 -m argus",
    "python -X utf8 -m argus",
    "python -W ignore -m argus",
    '"$PYTHON" -m argus',
    "py -3 -m argus",
    "python \\\n  -m argus",
    "python -m argus.cli",
    "python -m pip install x",
    'python3 -c "import json"',
    'python3 -c"import json"',
    'python3 -Sc "import json"',
    "python3 - <<EOF",
    "python3 <<EOF",
])
def test_starts_without_p_are_found(text):
    assert without_p(text)


@pytest.mark.parametrize("text", [
    "python -P -m argus scan bandit",
    "python -u -P -m argus scan",
    "python -X utf8 -P -m argus scan",
    'ENTRYPOINT ["python", "-P", "-m", "argus"]',
    'argv = [sys.executable, "-P", "-m", "argus", "scan"]',
    'python3 -I -c "import json"',
    "python3 -I -m json.tool",
    'python3 "$DIR/scripts/generate_summary.py" -m x',
    "argus scan bandit",
    "uses: actions/setup-python@v7",
])
def test_starts_with_p_are_not(text):
    assert not without_p(text)


@pytest.mark.parametrize("path", [*ACTIONS, *REUSABLE, *IMAGES], ids=ids)
def test_python_starts_with_p(path):
    assert not without_p(code(path)), "use 'python -P -m', or 'python3 -I -c' for a snippet"


@pytest.mark.parametrize("path", [p for p in WORKFLOWS if p not in REUSABLE], ids=ids)
def test_our_own_workflows_start_argus_with_p(path):
    assert not [m for m in without_p(code(path)) if re.search(r"-m argus\b", m)]


def test_the_sdk_starts_python_with_p():
    # Only argument lists, so quoted. Messages may say "python -m argus".
    found = {ids(p): bad for p in SDK if (bad := [m for m in without_p(code(p)) if re.search(r"""["']-""", m)])}
    # Runs inside GuardDog's own image.
    found.pop("argus/scanners/guarddog.py", None)
    assert not found


@pytest.mark.skipif(sys.flags.safe_path, reason="nothing to change when Python runs with -P")
def test_argus_as_a_module_gets_the_same_import_path(monkeypatch):
    before = list(sys.path)
    monkeypatch.setattr(sys, "path", ["", *before])
    monkeypatch.setattr(sys, "argv", ["argus", "--version"])
    monkeypatch.delitem(sys.modules, "argus.__main__", raising=False)
    with pytest.raises(SystemExit) as stop:
        runpy.run_module("argus", run_name="__main__")
    assert not stop.value.code
    assert sys.path == before


def test_a_path_in_argus_yml_stays_a_path(tmp_path):
    from argus.core.config import ArgusConfig

    file = tmp_path / "argus.yml"
    file.write_text('version: "1.0"\nscanners:\n  bandit:\n    path: "-src"\n  trivy:\n    path: src\n')
    config = ArgusConfig.load(file)
    assert config.get_scanner_config("bandit").path == "./-src"
    assert config.get_scanner_config("trivy").path == "src"


def test_file_names_stay_file_names():
    from argus.linters.hadolint import HadolintLinter
    from argus.linters.shellcheck import ShellcheckLinter

    files = [Path("-a.sh"), Path("-d/b.sh"), Path("a.sh")]
    expected = ["./-a.sh", "./-d/b.sh", "a.sh"]
    for linter in (HadolintLinter(), ShellcheckLinter()):
        assert linter._build_local_args(files, {})[-3:] == expected

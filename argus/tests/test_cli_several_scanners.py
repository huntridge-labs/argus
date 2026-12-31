"""``argus scan bandit gitleaks``: several scanners named in one command."""

import subprocess

import pytest

from argus.cli import EXIT_ERROR, EXIT_SUCCESS, _generate_bash_completion, build_parser, cmd_scan


def _scan(*argv: str) -> int:
    return cmd_scan(build_parser().parse_args(["scan", *argv]))


@pytest.fixture(autouse=True)
def _empty_project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


def test_only_the_named_scanners_are_planned(capsys):
    assert _scan("gitleaks", "bandit", "--dry-run") == EXIT_SUCCESS
    assert "Scanners:    gitleaks, bandit\n" in capsys.readouterr().out


def test_flags_can_follow_the_names(capsys):
    assert _scan("gitleaks", "bandit", "--dry-run", "--severity-threshold", "high") == EXIT_SUCCESS
    assert "Scanners:    gitleaks, bandit\n" in capsys.readouterr().out


def test_a_repeated_name_runs_once(capsys):
    assert _scan("bandit", "bandit", "--dry-run") == EXIT_SUCCESS
    assert "Scanners:    bandit\n" in capsys.readouterr().out


def test_every_named_scanner_reaches_the_engine(monkeypatch):
    seen = {}

    def fake_run(self, **kwargs):
        seen.update(kwargs)
        raise RuntimeError("stop here")

    monkeypatch.setattr("argus.core.engine.ArgusEngine.run", fake_run)
    _scan("bandit", "osv", "--no-spinner")

    assert seen["scanner_names"] == ["bandit", "osv"]


def test_one_unknown_name_stops_the_scan(capsys):
    assert _scan("bandit", "gitleeks") == EXIT_ERROR
    assert "unknown scanner 'gitleeks'. Did you mean 'gitleaks'?" in capsys.readouterr().err


@pytest.mark.parametrize("flag", [
    ["--image", "nginx:1"], ["--discover", "."], ["--target", "http://localhost"],
])
def test_image_and_target_flags_need_one_scanner(flag, capsys):
    assert _scan("bandit", "zap", *flag) == EXIT_ERROR
    assert "work with one scanner" in capsys.readouterr().err


def test_container_next_to_others_needs_an_image(tmp_path, capsys):
    """It can't see the `containers:` block there, and would still pass."""
    (tmp_path / "argus.yml").write_text("containers:\n  images:\n    - image: nginx:1\n")
    assert _scan("gitleaks", "container") == EXIT_ERROR
    assert "'argus scan container' in a separate command" in capsys.readouterr().err


def test_container_next_to_others_runs_with_image_ref(tmp_path, capsys):
    (tmp_path / "argus.yml").write_text("scanners:\n  container:\n    image_ref: nginx:1\n")
    assert _scan("gitleaks", "container", "--dry-run") == EXIT_SUCCESS
    assert "Scanners:    gitleaks, container\n" in capsys.readouterr().out


@pytest.mark.parametrize("words,expected", [
    ("argus scan bandit gi", "gitleaks"),
    ("argus scan bandit --sbom gi", ""),
    ("argus scan bandit -v gi", ""),
])
def test_bash_completes_names_only_where_they_are_accepted(words, expected):
    script = _generate_bash_completion("bandit gitleaks osv") + (
        f"\nCOMP_WORDS=({words}); COMP_CWORD=$((${{#COMP_WORDS[@]}} - 1))\n"
        '_argus_completions; echo "${COMPREPLY[@]}"\n'
    )
    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=10)

    assert result.stderr == ""
    assert result.stdout.strip() == expected

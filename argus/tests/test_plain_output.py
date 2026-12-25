"""What the plain commands print: short errors, little noise, a clear ending."""

from __future__ import annotations

import io
import logging

import pytest

from argus import cli
from argus.core.exclusions import log_exclusion_set
from argus.core.models import Finding, ScanResult, ScanSummary, Severity
from argus.core.terminal_caps import strip_color, supports_color
from argus.core.tool_config import ConfigResolution, log_resolutions
from argus.reporters.terminal import TerminalReporter


class _Terminal(io.StringIO):
    def isatty(self):
        return True


def _use_terminal(monkeypatch):
    """Make stdout a color terminal. Not a fixture: pytest swaps stdout after setup."""
    out = _Terminal()
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setattr("sys.stdout", out)
    return out


def _summary(threshold=None, **metadata):
    found = Finding(id="B1", severity=Severity.HIGH, title="t", location="a.py:1")
    return ScanSummary(
        results=[ScanResult("bandit", [found], metadata=metadata)], severity_threshold=threshold,
    )


@pytest.mark.parametrize("argv, command, mistake", [
    (["scan", "--format", "pdf"], "argus scan", "'pdf'"),
    (["scan", "--bogus"], "argus scan", "--bogus"),
    (["scna"], "argus", "scna"),
    (["cache", "nope"], "argus cache", "nope"),
    (["cache", "info", "--bogus"], "argus cache info", "--bogus"),
])
def test_a_mistake_gets_two_lines(argv, command, mistake, capsys):
    with pytest.raises(SystemExit) as stop:
        cli.build_parser().parse_args(argv)
    assert stop.value.code == cli.EXIT_ERROR
    error, hint = capsys.readouterr().err.splitlines()
    assert error.startswith(f"{command}: error: ") and mistake in error
    assert hint == f"Run '{command} --help' to see every option."


def test_totals_and_status_come_after_the_findings(capsys):
    TerminalReporter().report(_summary())
    out = capsys.readouterr().out
    assert out.index("B1 a.py:1") < out.index("Summary:") < out.index("Status: PASS")
    assert out.strip().splitlines()[-1] == "Status: PASS"


@pytest.mark.parametrize("summary, color, text", [
    (_summary(), "32", "Status: PASS"),
    (_summary(Severity.HIGH), "31", "Status: FAIL"),
    (_summary(execution_failed=True), "33", "Status: INCOMPLETE"),
])
def test_the_final_line_stands_out(monkeypatch, summary, color, text):
    terminal = _use_terminal(monkeypatch)
    TerminalReporter().report(summary)
    last = terminal.getvalue().strip().splitlines()[-1]
    assert last.startswith(f"\033[1;{color}m{text}") and last.endswith("\033[0m")


@pytest.mark.parametrize("env", [{"NO_COLOR": "1"}, {"TERM": "dumb"}])
def test_color_can_be_turned_off(monkeypatch, env):
    terminal = _use_terminal(monkeypatch)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    TerminalReporter().report(_summary())
    assert "\033" not in terminal.getvalue()


def test_supports_color():
    assert supports_color(_Terminal(), {"TERM": "xterm"})
    assert supports_color(_Terminal(), {"NO_COLOR": ""})  # empty means not set
    assert not supports_color(io.StringIO(), {"TERM": "xterm"})
    assert strip_color("\033[1;32mA\033[0m b") == "A b"


@pytest.mark.parametrize("no_color", [True, False])
def test_init_follows_no_color(monkeypatch, tmp_path, no_color):
    from argus.init import run_init

    terminal, errors = _use_terminal(monkeypatch), _Terminal()
    monkeypatch.setattr("sys.stderr", errors)
    if no_color:
        monkeypatch.setenv("NO_COLOR", "1")
    assert run_init(target_dir=str(tmp_path)) == 0
    assert ("\033" in terminal.getvalue()) is not no_color
    assert ("\033" in errors.getvalue()) is not no_color


def test_init_saved_to_a_file_has_no_color_codes(tmp_path, capsys):
    from argus.init import run_init

    run_init(target_dir=str(tmp_path))
    assert "\033" not in capsys.readouterr().out


def test_only_a_config_file_that_exists_is_worth_a_line(caplog):
    caplog.set_level(logging.DEBUG, logger="argus")
    log_resolutions([
        ConfigResolution("bandit", "none", candidates_tried=[".bandit"]),
        ConfigResolution("osv", "discovered", "osv-scanner.toml"),
    ])
    log_exclusion_set(["node_modules"])
    shown = [r.getMessage() for r in caplog.records if r.levelno >= logging.INFO]
    assert shown == ["Config for osv: auto-discovered osv-scanner.toml"]
    # The rest is still in argus.log, which keeps every level.
    assert len(caplog.records) == 4


@pytest.mark.parametrize("parallel", [True, False])
def test_the_log_names_each_scanner_before_it_runs(caplog, parallel):
    """So the log of a job that got stuck shows where."""
    from types import SimpleNamespace

    from argus.core.config import ArgusConfig
    from argus.core.engine import ArgusEngine

    engine = ArgusEngine(ArgusConfig())
    seen = []

    def run(scanner, *_):
        seen.append([r.getMessage() for r in caplog.records if r.levelno >= logging.INFO])
        return ScanResult(scanner.name, [])

    engine._run_one_scanner = run
    jobs = [(SimpleNamespace(name=n), ".", {}, []) for n in ("bandit", "osv")]
    caplog.set_level(logging.DEBUG, logger="argus")
    (engine._run_parallel if parallel else engine._run_sequential)(jobs, None, False)
    assert "bandit" in seen[0][0]
    assert "osv" in seen[-1][-1] or "osv" in seen[-1][0]

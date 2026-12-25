"""The terminal viewer stays usable in small windows and without a terminal."""

from __future__ import annotations

import asyncio
import io
import json
import re
import sys

import pytest

from argus import cli
from argus.core.models import Finding, ScanResult, ScanSummary, Severity

PATH = "src/services/orders/handlers/a_long_module_name.py:75"


@pytest.fixture
def results(tmp_path):
    findings = [
        Finding(id="B602", severity=Severity.HIGH, title="shell", location=PATH, scanner="bandit"),
        *(Finding(id=f"CVE-2026-1000{i}", severity=Severity.LOW, title="t", scanner="osv",
                  metadata={"package": "zlib", "installed_version": "1.2.3"}) for i in range(8)),
    ]
    for name in ("one", "two"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "argus-results.json").write_text(
            json.dumps(ScanSummary(results=[ScanResult("bandit", findings)]).to_dict()),
        )
    return tmp_path / "one"


@pytest.fixture
def drive(real_textual, results):
    """Run ``check(app, pilot)`` in a window of the given size."""
    from argus.viewers.terminal.app import BrowseApp

    def run(size, check, *keys):
        async def go():
            app = BrowseApp(results_dir=str(results))
            async with app.run_test(size=size) as pilot:
                await pilot.pause()
                await pilot.press(*keys)
                await pilot.pause()
                return await check(app, pilot)

        return asyncio.run(go())

    return run


def _screen_text(app):
    """What a person sees: the characters on the screen, line by line."""
    return "\n".join(
        "".join(segment.text for segment in strip) for strip in app.screen._compositor.render_strips()
    )


@pytest.mark.parametrize("size", [(60, 20), (80, 24), (120, 34), (200, 50)])
def test_every_size_shows_what_where_and_how_many(drive, size):
    async def check(app, pilot):
        return _screen_text(app)

    text = drive(size, check)
    for expected in ("9 of 9 findings", "B602", "module_name.py:75", "CVE-2026-10000",
                     "q Quit", "? Help", "b Runs"):
        assert expected in text, f"{expected!r} missing at {size}:\n{text}"


def test_past_runs_wait_for_b_in_a_small_window(drive):
    async def check(app, pilot):
        pane = app.query_one("#runs-pane")
        seen = [pane.display]
        await pilot.press("b")
        seen.append(pane.display)
        await pilot.resize_terminal(200, 50)
        await pilot.press("b")
        await pilot.resize_terminal(80, 24)
        await pilot.resize_terminal(200, 50)
        await pilot.pause()
        seen.append(pane.display)
        return seen

    # Hidden, opened, and still closed after the user closed it.
    assert drive((80, 24), check) == [False, True, False]


def test_resizing_shows_runs_and_keeps_the_row(drive):
    async def check(app, pilot):
        await pilot.press("down", "down")
        await pilot.resize_terminal(200, 50)
        await pilot.pause()
        return app.query_one("#runs-pane").display, app.query_one("#findings").cursor_row

    assert drive((80, 24), check) == (True, 2)


def test_count_line_names_the_filter(drive):
    async def check(app, pilot):
        return _screen_text(app)

    assert "1 of 9 findings · high and up (4 for all)" in drive((80, 24), check, "2")


def test_brackets_in_a_search_are_plain_text(drive):
    async def check(app, pilot):
        return _screen_text(app)

    assert "0 of 9 findings" in drive((80, 24), check, "slash", "left_square_bracket", "slash", "b")


def test_count_line_keeps_everything_in_a_small_window(drive):
    async def check(app, pilot):
        return " ".join(_screen_text(app).split())

    text = drive((60, 20), check, "2", "space")
    assert "1 selected" in text and "sort: severity desc" in text


def test_links_in_the_count_line_work(drive):
    async def check(app, pilot):
        links = re.findall(r"@click=([^\]]+)", app.query_one("#status").content)
        return [await app.run_action(link) for link in links], app.view_state

    worked, state = drive((80, 24), check, "2")
    assert worked == [True, True]
    assert state.min_severity is None and state.sort_key != "severity_desc"


def test_shrinking_the_window_keeps_the_keyboard_working(drive):
    async def check(app, pilot):
        app.query_one("#runs-list").focus()
        await pilot.resize_terminal(80, 24)
        await pilot.pause()
        return app.focused.id

    assert drive((200, 50), check) == "findings"


def test_short_ids_can_still_be_told_apart(real_textual):
    from argus.viewers.terminal.app import _cell_widths, _fit

    for window in (60, 80):
        width = _cell_widths(window)[0]
        assert _fit("GHSA-abcd-efgh-ijkl", width) == "GHSA-abcd-efgh-ijkl"
    assert _fit("python.lang.audit.rule-1", 10, keep_end=True) == "…it.rule-1"
    assert _fit("src/deep/app.py:7", 10) == "…/app.py:7"
    assert _fit("spring-core@1.2.3", 10) == "spring-co…"


class _Stream(io.StringIO):
    def __init__(self, terminal):
        super().__init__()
        self.isatty = lambda: terminal


def _streams(monkeypatch, *, stdin, stdout, stderr):
    monkeypatch.delenv("TEXTUAL_DRIVER", raising=False)
    monkeypatch.setattr(sys, "platform", "linux")
    for name, terminal in (("stdin", stdin), ("stdout", stdout), ("stderr", stderr)):
        monkeypatch.setattr(sys, f"__{name}__", _Stream(terminal))


def test_without_a_terminal_it_stops_and_says_what_to_run(results, real_textual, capsys, monkeypatch):
    """It used to wait forever for keys."""
    _streams(monkeypatch, stdin=False, stdout=False, stderr=False)
    with pytest.raises(SystemExit) as stop:
        cli.main(["view", "terminal", str(results)])
    assert stop.value.code == cli.EXIT_ERROR
    assert f"argus report terminal --results-dir {results}" in capsys.readouterr().err


def test_saving_a_copy_of_the_output_is_fine(monkeypatch):
    from argus.viewers.terminal import _require_terminal

    _streams(monkeypatch, stdin=True, stdout=False, stderr=True)
    _require_terminal()  # argus view terminal | tee log

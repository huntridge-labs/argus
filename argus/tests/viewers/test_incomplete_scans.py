"""Neither viewer shows a scan as clean when a scanner did not run (ADR-037)."""

from __future__ import annotations

import asyncio
import json
import sys

import pytest

from argus.core.models import Finding, ScanResult, ScanSummary, Severity
from argus.core.run_discovery import discover_runs, list_directory
from argus.core.trends import run_count_series, trend_summary
from argus.viewers.terminal.results_picker import picker_rows
from argus.viewers.terminal.runs_sidebar import format_run_row

# Looks like markup to Textual, and like HTML to a browser.
REASON = "[Errno 2] No such file: 'docker' [/b] C:\\x <b>"
FAILED = ScanResult(
    "bandit", metadata={"execution_failed": True, "execution_failure_reason": REASON},
)
FOUND = Finding(id="B1", severity=Severity.HIGH, title="t", location="a.py:1", scanner="osv")


def _write(root, name, *results):
    run = root / name
    run.mkdir(parents=True)
    (run / "argus-results.json").write_text(json.dumps(ScanSummary(results=list(results)).to_dict()))
    return run


@pytest.fixture
def runs(tmp_path):
    _write(tmp_path, "clean", ScanResult("osv"))
    _write(tmp_path, "failed", ScanResult("osv"), FAILED)
    _write(tmp_path, "mixed", ScanResult("osv", findings=[FOUND]), FAILED)
    broken = tmp_path / "broken"
    broken.mkdir()
    (broken / "argus-results.json").write_text("{not json")
    return tmp_path


class TestPastScans:
    def test_discovery_names_the_scanners(self, runs):
        found = {r["label"]: r for r in discover_runs(runs)}
        assert found["failed"]["not_finished"] == ["bandit"]
        assert found["clean"]["not_finished"] == []
        assert found["clean"]["readable"] is True
        assert found["broken"]["readable"] is False

    def test_rows_never_tick_a_failed_scan(self, runs):
        rows = {r["label"]: format_run_row(r, current=False) for r in discover_runs(runs)}
        assert "✓" in rows["clean"]
        assert "✓" not in rows["failed"] and "incomplete" in rows["failed"]
        assert "HIGH" in rows["mixed"] and "incomplete" in rows["mixed"]
        assert "✓" not in rows["broken"] and "unreadable" in rows["broken"]

    def test_picker_rows(self, runs):
        entries, _ = list_directory(runs, show_hidden=False)
        rows = {label for _, label in picker_rows(entries, include_parent=False)}
        assert any("failed/" in r and "0 findings, incomplete" in r for r in rows)
        assert any("clean/" in r and "incomplete" not in r for r in rows)

    def test_picker_rows_for_the_file_itself_and_a_broken_one(self, runs):
        inside, _ = list_directory(runs / "failed", show_hidden=False)
        assert "incomplete" in picker_rows(inside, include_parent=False)[0][1]
        entries, _ = list_directory(runs, show_hidden=False)
        rows = [label for _, label in picker_rows(entries, include_parent=False)]
        assert any("broken/" in r and "unreadable" in r and "green" not in r for r in rows)

    def test_a_failed_scan_is_not_an_improvement(self):
        old, older = {"count": 12}, {"count": 14}
        failed = {"count": 0, "not_finished": ["osv"]}
        assert trend_summary([failed, old, older]).startswith("the latest run is incomplete")
        assert run_count_series([failed, old, older]) == [14, 12]
        assert "↓2" in trend_summary([old, failed, older])
        assert run_count_series([{"count": 0, "readable": False}, old]) == [12]

    def test_odd_results_files_do_not_crash(self, tmp_path):
        run = tmp_path / "odd"
        run.mkdir()
        (run / "argus-results.json").write_text(json.dumps({"results": [
            None, {"scanner": None, "metadata": "x", "phase_results": ["y"]},
            {"scanner": "a", "phase_results": 5}, {"scanner": "ok", "metadata": None},
            {"scanner": "b", "phase_results": [{"status": "failed", "error": 5}]},
            {"metadata": {"execution_failed": True}},
        ]}))
        assert discover_runs(tmp_path)[0]["not_finished"] == ["unknown", "a", "b", "unknown"]

    def test_null_metadata_loads(self):
        assert ScanResult.from_dict({"scanner": "a", "metadata": None}).failure_reasons == []


class TestBrowser:
    @pytest.fixture
    def get(self, runs):
        pytest.importorskip("fastapi")
        from fastapi.testclient import TestClient
        from argus.viewers.browser.app import create_app

        client = TestClient(create_app(root=runs))
        return lambda url: client.get(url.replace("@", str(runs) + "/")).text

    def test_dashboard_names_scanner_and_reason(self, get):
        page = get("/?scan=@failed")
        assert "This scan is incomplete" in page
        assert "1 of 2 scanners did not finish" in page
        assert "[Errno 2] No such file" in page and "<b>" not in page
        assert "clean-mark" not in page and "reported nothing" not in page

    def test_dashboard_warns_even_with_findings(self, get):
        assert "This scan is incomplete" in get("/?scan=@mixed")

    def test_clean_dashboard_keeps_its_tick(self, get):
        page = get("/?scan=@clean")
        assert "clean-mark" in page and "reported nothing" in page
        assert "This scan is incomplete" not in page

    def test_findings_page_says_why_it_is_empty(self, get):
        assert "this scan is incomplete" in get("/findings?scan=@failed")
        assert "This scan has no findings" in get("/findings?scan=@clean")
        assert "match the current filter" in get("/findings?scan=@mixed&q=zzz")
        assert "this scan is incomplete" in get("/findings?scan=@failed&partial=1")

    def test_diff_warns_that_fixed_may_not_be_fixed(self, get):
        page = get("/diff?a=@mixed&b=@failed")
        assert "some fixed findings may still be there" in page
        assert "some new findings may be old" in page
        assert "incomplete</h3>" not in get("/diff?a=@clean&b=@clean")

    def test_picker_and_recent_runs(self, get):
        page = get("/picker")
        assert page.count("incomplete</span>") >= 2
        assert "unreadable</span>" in page and "None finding" not in page
        assert "incomplete</span>" in get("/picker?path=@failed")


def _terminal_modules():
    return [
        name for name in sys.modules
        if name.split(".")[0] == "textual" or name == "argus.viewers.terminal.app"
    ]


@pytest.fixture
def screen(monkeypatch):
    """Drive the real app. Other tests leave a stubbed textual behind, so
    load a fresh one and put theirs back afterwards."""
    import argus.viewers.terminal as package

    before = vars(package).get("app")
    for name in _terminal_modules():
        monkeypatch.delitem(sys.modules, name)
    pytest.importorskip("textual")
    from textual.widgets import Static
    from argus.viewers.terminal.app import BrowseApp

    def run_app(run, *keys):
        """The text of the detail pane, the banner, and the summary screen."""
        async def go():
            app = BrowseApp(results_dir=str(run))
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.pause()
                banner = app.query_one("#incomplete", Static)
                shown = str(banner.render()) if banner.display else ""
                await pilot.press(*keys)
                await pilot.pause()
                detail = str(app.query_one("#detail", Static).render())
                await pilot.press("d")
                await pilot.pause()
                summary = str(app.screen.query(Static).first().render())
                return detail, shown, summary

        return asyncio.run(go())

    yield run_app
    for name in _terminal_modules():
        del sys.modules[name]
    vars(package).pop("app", None)
    if before is not None:
        package.app = before


class TestTerminal:
    def test_failed_scan(self, runs, screen):
        detail, banner, summary = screen(runs / "failed")
        assert "1 of 2 scanners did not finish: bandit" in banner
        for text in (detail, summary):
            assert "This scan is incomplete" in text
            assert REASON in text

    def test_banner_shows_with_findings_too(self, runs, screen):
        detail, banner, _ = screen(runs / "mixed")
        assert "INCOMPLETE" in banner
        assert "B1" in detail

    def test_clean_scan(self, runs, screen):
        detail, banner, summary = screen(runs / "clean")
        assert "1 scanner ran and reported nothing" in detail
        assert banner == ""
        assert "incomplete" not in summary

    def test_long_reasons_can_be_scrolled_to(self, tmp_path, screen):
        many = [
            ScanResult(f"tool{i}", metadata={
                "execution_failed": True, "execution_failure_reason": "long reason " * 30,
            }) for i in range(6)
        ]
        run = _write(tmp_path, "many", *many)
        from argus.viewers.terminal.app import BrowseApp

        async def go():
            app = BrowseApp(results_dir=str(run))
            async with app.run_test(size=(80, 24)) as pilot:
                await pilot.pause()
                pane = app.query_one("#detail-pane")
                await pilot.press("d")
                await pilot.pause()
                await pilot.press("end")
                await pilot.pause(0.5)
                return pane.max_scroll_y, app.focused.id, app.focused.scroll_y

        pane_scroll, focused, scrolled = asyncio.run(go())
        assert pane_scroll > 0
        assert focused == "dashboard-body" and scrolled > 0

    def test_no_match_differs_from_nothing_found(self, runs, screen):
        detail, _, _ = screen(runs / "mixed", "1")
        assert "No match" in detail and "None of the 1 findings" in detail

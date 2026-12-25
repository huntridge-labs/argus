"""The findings page shows 100 rows at a time and stays readable on a phone."""

from __future__ import annotations

import json
import re
from html import unescape

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient   # noqa: E402

from argus.core.models import Finding, ScanResult, ScanSummary, Severity   # noqa: E402
from argus.viewers.browser.app import create_app   # noqa: E402


@pytest.fixture
def get(tmp_path):
    """1,234 findings: 250 from bandit, the rest from osv."""
    findings = [
        Finding(
            id=f"ID-{i:04}", severity=Severity.LOW, title="t", location=f"a.py:{i}",
            scanner="bandit" if i < 250 else "osv",
            metadata={"package": "zlib"} if i == 1200 else {},
        )
        for i in range(1234)
    ]
    summary = ScanSummary(results=[ScanResult("all", findings)])
    (tmp_path / "argus-results.json").write_text(json.dumps(summary.to_dict()))
    client = TestClient(create_app(root=str(tmp_path)))

    def fetch(url):
        response = client.get(url)
        assert response.status_code == 200
        return response.text

    return fetch


def _ids(page):
    return re.findall(r"ID-\d{4}", page)


def _link(page, label):
    found = re.search(rf'<a href="([^"]+)">{label}</a>', page)
    return unescape(found.group(1)) if found else None


def test_next_walks_through_every_finding_once(get):
    url, seen, pages = "/findings?sort=id", [], 0
    while url:
        page = get(url)
        assert len(_ids(page)) <= 100
        seen += _ids(page)
        pages += 1
        url = _link(page, "Next")
    assert pages == 13
    assert seen == [f"ID-{i:04}" for i in range(1234)]


def test_first_and_last_page(get):
    first = get("/findings?sort=id")
    assert "<strong>1 to 100</strong> of 1,234 findings" in first
    assert _link(first, "Previous") is None
    last = get(_link(first, "Last"))
    assert "<strong>1,201 to 1,234</strong> of 1,234 findings" in last
    assert _link(last, "Next") is None


def test_links_keep_the_filters(get):
    page = get("/findings?scanner=bandit&min_severity=low&q=a.py&sort=id")
    assert "of 250 matches. The scan has 1,234 findings." in page
    second = get(_link(page, "Next"))
    assert _ids(second) == [f"ID-{i:04}" for i in range(100, 200)]
    assert "page=" not in re.search(r'class="sort-link" href="([^"]+)"', second).group(1)


@pytest.mark.parametrize("page, first", [
    ("0", "ID-0000"), ("-5", "ID-0000"), ("abc", "ID-0000"), ("", "ID-0000"), ("999", "ID-1200"),
])
def test_a_page_that_does_not_exist_gives_the_nearest(get, page, first):
    assert _ids(get(f"/findings?sort=id&page={page}"))[0] == first


def test_one_page_has_no_links(get):
    assert 'class="pager"' not in get("/findings?q=ID-000")


def test_live_filter_fragment_has_the_links_too(get):
    fragment = get("/findings?partial=1")
    assert "<html" not in fragment
    assert "partial" not in _link(fragment, "Next")


def test_columns_stay_the_same_on_every_page(get):
    # Only one finding, far from page 1, has a package.
    assert "<th>Package</th>" in get("/findings?sort=id")


def test_export_still_has_every_finding(get):
    assert len(set(_ids(get("/export?format=csv")))) == 1234


def test_empty_cells_are_marked_so_phones_can_hide_them(get):
    page = get("/findings?sort=id&page=13")
    assert page.count('class="col-pkg is-empty"') == 33
    assert page.count('class="col-pkg" data-label="Package"') == 1


def test_changing_a_filter_keeps_the_sort(get):
    # The live filter sends the form's fields, so the sort must be one of them.
    assert '<input type="hidden" name="sort" value="location" />' in get("/findings?sort=location")
    assert 'name="sort"' not in get("/findings")

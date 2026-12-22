"""Scan-supplied text must reach every viewer page HTML-escaped.

Starlette's default autoescape skips ``.html.j2`` files, so ``create_app``
turns it on itself. These tests fail if that ever gets lost.
"""

from __future__ import annotations

import json

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient   # noqa: E402 — pytest importorskip above

from argus.viewers.browser.app import create_app   # noqa: E402


def _markup(field):
    """Breaks out of a quoted attribute as well as element text."""
    return f"\"'><img src=x id=inject-{field}>"


def _write_scan(dir_path, prefix=""):
    dir_path.mkdir(exist_ok=True)
    finding = {
        "id": prefix + _markup("id"),
        "severity": "critical",
        "title": _markup("title"),
        "description": _markup("description"),
        "location": _markup("location"),
        "cwe": None,
        "cve": None,
        "scanner": _markup("scanner"),
        "metadata": {
            "package": _markup("package"),
            "installed_version": _markup("installed"),
            "fixed_version": _markup("fixed"),
            "sbom_source": _markup("sbom"),
        },
    }
    (dir_path / "argus-results.json").write_text(json.dumps({
        "severity_threshold": None,
        "results": [{"scanner": _markup("scanner"), "findings": [finding], "metadata": {}}],
    }))
    (dir_path / "argus.log").write_text(json.dumps({
        "timestamp": "2026-01-01T00:00:00Z", "level": "INFO",
        "logger": "argus", "message": _markup("log"),
    }) + "\n")


@pytest.fixture
def client(tmp_path):
    _write_scan(tmp_path / "a")
    _write_scan(tmp_path / "b", prefix="other-")
    return TestClient(create_app(root=str(tmp_path)))


@pytest.mark.parametrize("url", [
    "/?scan={a}",
    "/findings?scan={a}",
    "/findings?scan={a}&partial=1",
    "/diff?a={a}&b={b}",
    "/log?scan={a}",
])
def test_scan_text_is_escaped(client, tmp_path, url):
    resp = client.get(url.format(a=tmp_path / "a", b=tmp_path / "b"))
    assert resp.status_code == 200
    assert "<img src=x" not in resp.text
    # The text did render, so the check above isn't passing on an empty page.
    assert "&lt;img src=x id=inject-" in resp.text


@pytest.mark.parametrize("url", ["/findings", "/picker"])
def test_query_text_is_escaped(client, tmp_path, url):
    resp = client.get(url, params={
        "scan": str(tmp_path / "a"), "q": _markup("q"), "path": _markup("path"),
    })
    assert "<img src=x" not in resp.text
    assert "&lt;img src=x id=inject-" in resp.text


def test_charts_still_render_as_svg(client, tmp_path):
    resp = client.get("/", params={"scan": str(tmp_path / "a")})
    assert "<svg" in resp.text
    assert "&lt;svg" not in resp.text


def test_csp_limits_form_targets_and_base(client):
    resp = client.get("/")
    csp = resp.headers["Content-Security-Policy"]
    assert "form-action 'self'" in csp
    assert "base-uri 'none'" in csp
    # The meta fallback in base.html.j2 has to match the header.
    assert f'content="{csp}"' in resp.text

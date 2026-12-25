"""Shared fixtures for the viewer tests."""

from __future__ import annotations

import sys

import pytest


def _terminal_modules():
    return [
        name for name in sys.modules
        if name.split(".")[0] == "textual" or name == "argus.viewers.terminal.app"
    ]


@pytest.fixture
def real_textual(monkeypatch):
    """Drive the real app. Other tests leave a stubbed textual behind, so
    load a fresh one and put theirs back afterwards."""
    import argus.viewers.terminal as package

    before = vars(package).get("app")
    for name in _terminal_modules():
        monkeypatch.delitem(sys.modules, name)
    pytest.importorskip("textual")
    yield
    for name in _terminal_modules():
        del sys.modules[name]
    vars(package).pop("app", None)
    if before is not None:
        package.app = before

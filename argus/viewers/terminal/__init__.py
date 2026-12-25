"""Terminal interface for ``argus view`` — Textual-based findings TUI.

A full-screen terminal app for triaging an argus scan result set.
Loads ``argus-results.json`` (produced by the ``json`` reporter) and
presents a two-pane layout: findings list on the left, selected-finding
detail on the right, plus keyboard-driven filter/sort/search.

Selected by ``argus view --interface=terminal`` (or simply
``argus view terminal``). Optional install:

    pip install 'argus-security[terminal]'

Importing this package without the ``textual`` extra raises
:class:`argus.viewers.ViewerUnavailable` with an actionable install
hint instead of a bare ``ImportError`` deep in the CLI stack.
"""

from __future__ import annotations

from argus.viewers import ViewerUnavailable


def _require_textual() -> None:
    """Import-guard so the CLI can surface a friendly message on missing deps."""
    try:
        import textual  # noqa: F401
    except ImportError as exc:
        raise ViewerUnavailable(
            "The terminal interface needs the 'terminal' extra. "
            "Install it with: pip install 'argus-security[terminal]'"
        ) from exc


def _require_terminal(results_dir: str | None = None) -> None:
    """Without a real terminal the viewer waits for keys that never come."""
    import os
    import shlex
    import sys

    if os.environ.get("TEXTUAL_DRIVER"):  # served to a browser, for example
        return
    # Textual draws on stderr, except on Windows, so `| tee log` still works.
    screen = sys.__stdout__ if sys.platform == "win32" else sys.__stderr__
    if not all(s is not None and s.isatty() for s in (sys.__stdin__, screen)):
        command = "argus report terminal"
        if results_dir:
            command += f" --results-dir {shlex.quote(str(results_dir))}"
        raise ViewerUnavailable(
            "The terminal viewer needs an interactive terminal. "
            f"To print the results here, run: {command}"
        )


def launch(results_dir: str | None = None) -> int:
    """Launch the terminal interface against ``results_dir``.

    Returns the process-style exit code suitable for ``sys.exit()``. The
    import of the app module is deferred so importing
    ``argus.viewers.terminal.launch`` doesn't crash when ``textual`` isn't
    installed.
    """
    _require_textual()
    _require_terminal(results_dir)
    from argus.viewers.terminal.app import run_app
    return run_app(results_dir)


__all__ = ["ViewerUnavailable", "launch"]

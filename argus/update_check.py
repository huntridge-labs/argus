"""Background update check — surface a soft notice when a newer argus is available.

A security tool that's months out of date is missing CVE-database
updates, new severity-classification rules, and bug fixes that affect
scan correctness. This module polls PyPI once per day per machine,
compares the published version to the installed one, and prints a
``pip``-style notice at the end of every command when a newer release
exists. ``argus.cli.main`` starts it and prints the result.

Design constraints (in priority order):

1. **Air-gap friendly.** Silently skip on any network error. Air-gapped
   environments and offline CI runners must not see a tool slowdown,
   error message, or visible failure because PyPI is unreachable.
2. **Privacy-respectful.** One successful request per machine per 24
   hours (a failed one is retried after an hour), cached in ``~/.cache/argus/update-check.json``. The same data PyPI
   already gets from ``pip install argus-security``.
3. **Barely noticeable.** Runs in a daemon thread alongside the command;
   the result is consumed at the end. A scan always outlasts it. A quick
   command waits up to ``NOTICE_WAIT`` for a request still in flight,
   because exiting would kill the thread before it could cache the
   answer and the next quick command would start from nothing again.
4. **Override-friendly.** Three suppression hooks for different
   audiences:
     * ``ARGUS_NO_UPDATE_CHECK=1`` env var — set once for CI / air-gap
     * ``--no-update-check`` flag — per-invocation
     * ``--quiet`` flag — auto-respects explicit silence
   Plus ``ARGUS_UPDATE_CHECK_URL`` to point at TestPyPI / private
   mirrors when the user knows their distribution channel differs from
   the public PyPI.
5. **Pre-release-aware.** Editable / dev / RC installs auto-skip — a
   contributor on ``0.7.2.dev0+g123abc`` doesn't want to be told
   ``0.7.2`` is "available."
"""

from __future__ import annotations

import json
import logging
import os
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional
from urllib.error import URLError
from urllib.request import Request, urlopen

from argus import __version__

logger = logging.getLogger("argus.update_check")

DEFAULT_PYPI_URL = "https://pypi.org/pypi/argus-security/json"
CACHE_TTL = timedelta(hours=24)
RETRY_AFTER = timedelta(hours=1)  # so an offline machine doesn't wait every time
HTTP_TIMEOUT = 2.0  # seconds
NOTICE_WAIT = 1.0  # seconds a finished command waits for a request in flight


def _pypi_url() -> str:
    """Resolve the index URL — env var override wins."""
    return os.environ.get("ARGUS_UPDATE_CHECK_URL", DEFAULT_PYPI_URL)


def _cache_path() -> Path:
    """Locate the on-disk cache file. Honors XDG_CACHE_HOME."""
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "argus" / "update-check.json"


def _is_dev_install() -> bool:
    """Return True for editable / pre-release / dirty installs.

    These users typically don't want update notifications — they're
    on bleeding-edge or experimenting. ``__version__`` strings like
    ``0.7.2.dev0+g123abc`` or ``0.7.2+dirty`` indicate non-release.
    """
    v = __version__
    return any(marker in v for marker in (".dev", "+", "rc"))


def should_check(args=None) -> bool:
    """Honor every suppression hook in order of preference.

    Order matters — env var wins so air-gapped/CI users with one
    persistent setting don't have to add ``--no-update-check`` to
    every invocation.
    """
    if os.environ.get("ARGUS_NO_UPDATE_CHECK"):
        return False
    if args is not None and getattr(args, "no_update_check", False):
        return False
    if args is not None and getattr(args, "quiet", False):
        # User explicitly asked for less output — respect it.
        return False
    if _is_dev_install():
        return False
    return True


def _read_cache() -> Optional[dict]:
    path = _cache_path()
    if not path.is_file():
        return None
    try:
        cache = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    return cache if isinstance(cache, dict) else None


def _write_cache(cache: dict) -> None:
    path = _cache_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(cache), encoding="utf-8")
    except OSError:
        # Cache failure is non-fatal — we just won't cache this round.
        logger.debug("update-check cache write failed", exc_info=True)


def _is_recent(cache: dict, key: str, window: timedelta) -> bool:
    """``True`` when the timestamp under *key* is less than *window* old."""
    try:
        return datetime.now(timezone.utc) - datetime.fromisoformat(cache[key]) < window
    except (KeyError, ValueError, TypeError):
        return False


def fetch_latest_version() -> Optional[str]:
    """Hit PyPI directly. ``None`` on any failure (network, parse, missing)."""
    url = _pypi_url()
    try:
        req = Request(
            url,
            headers={"User-Agent": f"argus-security/{__version__}"},
        )
        # B310: url is the hardcoded PyPI endpoint, or an env-var override
        # the user explicitly set. No file:// reachable.
        with urlopen(req, timeout=HTTP_TIMEOUT) as resp:  # nosec B310
            data = json.loads(resp.read().decode("utf-8"))
        version = data.get("info", {}).get("version")
        return version if isinstance(version, str) else None
    except (URLError, json.JSONDecodeError, OSError, ValueError):
        # Air-gap-friendly: every network/parse failure is silent.
        logger.debug("update-check fetch failed for %s", url, exc_info=True)
        return None


def cached_latest_version() -> Optional[str]:
    """Read from cache if fresh; otherwise fetch + write.

    When the fetch fails, or one was tried within ``RETRY_AFTER``, this
    returns the last version we knew about. ``None`` when there is none.

    Also invalidates the cache when the locally installed version is
    already newer than the cached ``latest_version`` — the cache was
    written by an earlier install and survived a ``pip install
    --upgrade``. Without this, post-upgrade users see a bogus
    "1.1.0 → 1.0.1" downgrade notice forever (issue #174-1.1.a).
    """
    cache = _read_cache() or {}
    known = cache.get("latest_version")
    # Cache is stale via upgrade when installed > known. Fall through to
    # a fresh fetch in that case.
    if (
        known
        and _is_recent(cache, "checked_at", CACHE_TTL)
        and not is_newer(known, __version__)
    ):
        return known
    if _is_recent(cache, "attempted_at", RETRY_AFTER):
        return known

    # Record the attempt first: if the command exits while the request
    # hangs, this thread dies and never gets to record the failure.
    now = datetime.now(timezone.utc).isoformat()
    _write_cache({**cache, "attempted_at": now})
    latest = fetch_latest_version()
    if not latest:
        return known
    _write_cache({"checked_at": now, "attempted_at": now, "latest_version": latest})
    return latest


def is_newer(current: str, latest: str) -> bool:
    """``True`` when *latest* > *current*.

    Fails closed on parse failure or missing ``packaging``. A notice
    that erroneously says "1.0.1 → 1.0.1" is annoying but harmless;
    a notice that says "1.1.0 → 1.0.1" actively misleads — the prior
    ``latest != current`` fallback triggered for downgrades too
    (issue #174-1.1.c). When we can't compute a real ordering we
    suppress the notice rather than risk a wrong-direction arrow.
    """
    try:
        from packaging.version import parse, InvalidVersion
        try:
            return parse(latest) > parse(current)
        except InvalidVersion:
            return False
    except ImportError:
        # ``packaging`` is declared as a hard dependency in
        # pyproject.toml ([project].dependencies); this fallback only
        # fires on exotic minimal environments where someone bypassed
        # dependency resolution. Fail closed (issue #174-1.1.b).
        return False


def format_notice(current: str, latest: str) -> str:
    """Match ``pip``'s notice shape so it reads familiar.

    Two lines, ``[notice]`` prefix, the version transition, and the
    upgrade command. End with a trailing newline so it doesn't bleed
    into a shell prompt.
    """
    return (
        f"\n[notice] A new release of argus-security is available: "
        f"{current} → {latest}\n"
        f"[notice] To update, run: pip install --upgrade argus-security\n"
    )


def get_notice_if_outdated() -> Optional[str]:
    """End-to-end convenience: cached check + comparison + format.

    ``None`` when up-to-date, when the check failed, or when the
    user is on a dev/RC build.
    """
    if _is_dev_install():
        return None
    latest = cached_latest_version()
    if not latest:
        return None
    if not is_newer(__version__, latest):
        return None
    return format_notice(__version__, latest)


# ────────────────────────────────────────────────────────────────────
# Async/background helpers — run alongside the command, consume at end
# ────────────────────────────────────────────────────────────────────


class BackgroundCheck:
    """Daemon-thread wrapper for ``get_notice_if_outdated``.

    Usage::

        check = start_background_check(args)
        # ... run the command ...
        if check is not None:
            notice = check.notice()
            if notice:
                print(notice, file=sys.stderr)
    """

    def __init__(self):
        self._notice: Optional[str] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> "BackgroundCheck":
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return self

    def _run(self) -> None:
        try:
            self._notice = get_notice_if_outdated()
        except Exception:  # never leak bg-thread exceptions to the user
            logger.debug("update check failed", exc_info=True)
            self._notice = None

    def notice(self, timeout: float = NOTICE_WAIT) -> Optional[str]:
        """Return the notice, waiting up to *timeout* for the bg thread.

        With a fresh cache the thread is already done and this returns at
        once. It only waits when a request is still in flight, which is at
        most once a day online and once an hour offline.
        """
        if self._thread:
            self._thread.join(timeout=timeout)
        return self._notice


def start_background_check(args=None) -> Optional[BackgroundCheck]:
    """Kick off the update check in a daemon thread.

    Returns ``None`` when suppressed (env var, flag, dev install, or
    ``--quiet``). Callers should null-check the return value before
    consuming.
    """
    if not should_check(args):
        return None
    return BackgroundCheck().start()

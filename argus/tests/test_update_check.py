"""Tests for argus.update_check.

Locks in the air-gap-friendly contract: the update check NEVER fails
loudly, NEVER hangs the scan, and ALWAYS honors the suppression hooks.
A new release notification is a UX nicety; the security tool's actual
job (scanning) must keep working under every degraded condition.
"""

import argparse
import json
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from urllib.error import URLError

import pytest

from argus import cli, update_check


# ──────────────────────────────────────────────────────────────────
# Suppression hooks                                                #
# ──────────────────────────────────────────────────────────────────


def _ns(**flags) -> argparse.Namespace:
    base = {"no_update_check": False, "quiet": False}
    base.update(flags)
    return argparse.Namespace(**base)


class TestShouldCheck:

    def test_default_is_enabled(self, monkeypatch):
        monkeypatch.delenv("ARGUS_NO_UPDATE_CHECK", raising=False)
        monkeypatch.setattr(update_check, "_is_dev_install", lambda: False)
        assert update_check.should_check(_ns()) is True

    def test_env_var_disables(self, monkeypatch):
        monkeypatch.setenv("ARGUS_NO_UPDATE_CHECK", "1")
        monkeypatch.setattr(update_check, "_is_dev_install", lambda: False)
        assert update_check.should_check(_ns()) is False

    def test_no_update_check_flag_disables(self, monkeypatch):
        monkeypatch.delenv("ARGUS_NO_UPDATE_CHECK", raising=False)
        monkeypatch.setattr(update_check, "_is_dev_install", lambda: False)
        assert update_check.should_check(_ns(no_update_check=True)) is False

    def test_quiet_flag_disables(self, monkeypatch):
        monkeypatch.delenv("ARGUS_NO_UPDATE_CHECK", raising=False)
        monkeypatch.setattr(update_check, "_is_dev_install", lambda: False)
        assert update_check.should_check(_ns(quiet=True)) is False

    def test_dev_install_disables(self, monkeypatch):
        monkeypatch.delenv("ARGUS_NO_UPDATE_CHECK", raising=False)
        monkeypatch.setattr(update_check, "_is_dev_install", lambda: True)
        assert update_check.should_check(_ns()) is False

    def test_no_args_passed_is_still_handled(self, monkeypatch):
        monkeypatch.delenv("ARGUS_NO_UPDATE_CHECK", raising=False)
        monkeypatch.setattr(update_check, "_is_dev_install", lambda: False)
        # Some callers don't have an argparse Namespace — must not crash.
        assert update_check.should_check(None) is True


class TestIsDevInstall:

    @pytest.mark.parametrize("version", [
        "0.7.2.dev0",
        "0.7.2.dev0+g123abc",
        "0.7.2+dirty",
        "0.7.2rc1",
    ])
    def test_dev_markers_skip(self, monkeypatch, version):
        monkeypatch.setattr(update_check, "__version__", version)
        assert update_check._is_dev_install() is True

    @pytest.mark.parametrize("version", ["0.7.2", "1.0.0", "0.7.2.post1"])
    def test_release_versions_dont_skip(self, monkeypatch, version):
        monkeypatch.setattr(update_check, "__version__", version)
        assert update_check._is_dev_install() is False


# ──────────────────────────────────────────────────────────────────
# URL resolution                                                   #
# ──────────────────────────────────────────────────────────────────


class TestPyPIUrl:

    def test_default(self, monkeypatch):
        monkeypatch.delenv("ARGUS_UPDATE_CHECK_URL", raising=False)
        assert update_check._pypi_url() == update_check.DEFAULT_PYPI_URL

    def test_env_var_override(self, monkeypatch):
        monkeypatch.setenv(
            "ARGUS_UPDATE_CHECK_URL",
            "https://test.pypi.org/pypi/argus-security/json",
        )
        assert "test.pypi.org" in update_check._pypi_url()


# ──────────────────────────────────────────────────────────────────
# Fetch and cache                                                  #
# ──────────────────────────────────────────────────────────────────


class TestFetchLatestVersion:

    def test_returns_version_on_success(self):
        # Mock the json response from PyPI.
        class _Resp:
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def read(self):
                return json.dumps({"info": {"version": "0.8.1"}}).encode()
        with patch("argus.update_check.urlopen", return_value=_Resp()):
            assert update_check.fetch_latest_version() == "0.8.1"

    def test_network_error_returns_none(self):
        with patch("argus.update_check.urlopen", side_effect=URLError("offline")):
            assert update_check.fetch_latest_version() is None

    def test_oserror_returns_none(self):
        with patch("argus.update_check.urlopen", side_effect=OSError("conn refused")):
            assert update_check.fetch_latest_version() is None

    def test_malformed_json_returns_none(self):
        class _Resp:
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def read(self): return b"not json"
        with patch("argus.update_check.urlopen", return_value=_Resp()):
            assert update_check.fetch_latest_version() is None

    def test_missing_version_field_returns_none(self):
        class _Resp:
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def read(self): return json.dumps({"info": {}}).encode()
        with patch("argus.update_check.urlopen", return_value=_Resp()):
            assert update_check.fetch_latest_version() is None


class TestCachedLatestVersion:

    def test_uses_fresh_cache(self, tmp_path, monkeypatch):
        cache_path = tmp_path / "argus" / "update-check.json"
        cache_path.parent.mkdir()
        cache_path.write_text(json.dumps({
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "latest_version": "0.9.0",
        }))
        monkeypatch.setattr(update_check, "_cache_path", lambda: cache_path)
        # Pin installed version <= cached_latest so the new staleness
        # guard (issue #174-1.1.a) doesn't trip and force a refetch.
        monkeypatch.setattr(update_check, "__version__", "0.8.0")

        with patch("argus.update_check.fetch_latest_version") as mock_fetch:
            result = update_check.cached_latest_version()
            mock_fetch.assert_not_called()
        assert result == "0.9.0"

    def test_refetches_when_cache_stale(self, tmp_path, monkeypatch):
        cache_path = tmp_path / "argus" / "update-check.json"
        cache_path.parent.mkdir()
        cache_path.write_text(json.dumps({
            "checked_at": (datetime.now(timezone.utc) - timedelta(days=2)).isoformat(),
            "latest_version": "0.6.0",
        }))
        monkeypatch.setattr(update_check, "_cache_path", lambda: cache_path)

        with patch(
            "argus.update_check.fetch_latest_version",
            return_value="0.9.0",
        ):
            result = update_check.cached_latest_version()
        assert result == "0.9.0"

        # New value was written to cache.
        new_cache = json.loads(cache_path.read_text())
        assert new_cache["latest_version"] == "0.9.0"

    def test_no_cache_falls_through_to_fetch(self, tmp_path, monkeypatch):
        cache_path = tmp_path / "argus" / "update-check.json"
        monkeypatch.setattr(update_check, "_cache_path", lambda: cache_path)
        with patch(
            "argus.update_check.fetch_latest_version",
            return_value="0.9.0",
        ):
            result = update_check.cached_latest_version()
        assert result == "0.9.0"
        assert cache_path.is_file()

    def test_corrupt_cache_doesnt_crash(self, tmp_path, monkeypatch):
        cache_path = tmp_path / "argus" / "update-check.json"
        cache_path.parent.mkdir()
        cache_path.write_text("{not json")
        monkeypatch.setattr(update_check, "_cache_path", lambda: cache_path)
        with patch(
            "argus.update_check.fetch_latest_version",
            return_value="0.9.0",
        ):
            result = update_check.cached_latest_version()
        assert result == "0.9.0"

    def test_cache_invalidated_when_installed_newer_than_cached(
        self, tmp_path, monkeypatch,
    ):
        """Regression for issue #174-1.1.a.

        After ``pip install --upgrade argus-security==1.1.0`` the cache
        from the prior 1.0.1 install still says ``latest_version:
        1.0.1``. Without this check the helper would happily return
        "1.0.1" as latest, and the caller would emit a "1.1.0 → 1.0.1"
        downgrade notice forever. The fix: when installed > cached
        latest, treat the cache as stale and refetch.
        """
        cache_path = tmp_path / "argus" / "update-check.json"
        cache_path.parent.mkdir()
        cache_path.write_text(json.dumps({
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "latest_version": "1.0.1",
        }))
        monkeypatch.setattr(update_check, "_cache_path", lambda: cache_path)
        monkeypatch.setattr(update_check, "__version__", "1.1.0")

        with patch(
            "argus.update_check.fetch_latest_version",
            return_value="1.1.0",
        ) as mock_fetch:
            result = update_check.cached_latest_version()
            mock_fetch.assert_called_once()
        # Refetched the real latest; cache was rewritten with it.
        assert result == "1.1.0"
        new_cache = json.loads(cache_path.read_text())
        assert new_cache["latest_version"] == "1.1.0"

    def test_cache_returned_when_cached_newer_than_installed(
        self, tmp_path, monkeypatch,
    ):
        """Inverse of the invalidation case: when the cache says a
        newer version IS available (normal upgrade-pending state),
        return it without refetching."""
        cache_path = tmp_path / "argus" / "update-check.json"
        cache_path.parent.mkdir()
        cache_path.write_text(json.dumps({
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "latest_version": "1.2.0",
        }))
        monkeypatch.setattr(update_check, "_cache_path", lambda: cache_path)
        monkeypatch.setattr(update_check, "__version__", "1.1.0")

        with patch("argus.update_check.fetch_latest_version") as mock_fetch:
            result = update_check.cached_latest_version()
            mock_fetch.assert_not_called()
        assert result == "1.2.0"


# ──────────────────────────────────────────────────────────────────
# Version comparison + notice formatting                           #
# ──────────────────────────────────────────────────────────────────


class TestIsNewer:

    def test_strictly_newer_returns_true(self):
        assert update_check.is_newer("0.7.2", "0.8.0") is True

    def test_same_version_returns_false(self):
        assert update_check.is_newer("0.7.2", "0.7.2") is False

    def test_older_returns_false(self):
        assert update_check.is_newer("0.8.0", "0.7.2") is False

    def test_unparseable_latest_returns_false(self):
        """Regression for issue #174-1.1.c.

        The previous fallback used ``latest != current`` which would
        return True for *any* mismatch — including a downgrade or a
        garbage version string. With the fail-closed fallback the
        helper suppresses the notice when it can't compute a real
        ordering.
        """
        assert update_check.is_newer("1.0.0", "not-a-version") is False

    def test_packaging_missing_returns_false(self, monkeypatch):
        """Regression for issue #174-1.1.b.

        Originally claimed that ``packaging`` was a "transitive dep
        of pip+setuptools" and the missing-import branch was
        "theoretical." A fresh ``python -m venv`` does NOT bundle
        packaging, and the prior fallback (``latest != current``)
        misfired in exactly that environment, producing the
        "1.1.0 → 1.0.1" downgrade notice users reported. The new
        behavior is fail-closed: no notice when we can't compute.
        """
        import builtins
        real_import = builtins.__import__

        def fake_import(name, *args, **kwargs):
            if name == "packaging.version" or name.startswith("packaging."):
                raise ImportError("simulated missing packaging")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", fake_import)
        # With the old behavior this would return True (latest != current);
        # the fixed behavior fails closed and returns False.
        assert update_check.is_newer("1.1.0", "1.0.1") is False
        assert update_check.is_newer("0.7.2", "0.8.0") is False


class TestFormatNotice:

    def test_includes_both_versions(self):
        msg = update_check.format_notice("0.7.2", "0.8.1")
        assert "0.7.2" in msg
        assert "0.8.1" in msg

    def test_includes_pip_upgrade_command(self):
        msg = update_check.format_notice("0.7.2", "0.8.1")
        assert "pip install --upgrade argus-security" in msg

    def test_pip_style_notice_prefix(self):
        msg = update_check.format_notice("0.7.2", "0.8.1")
        assert "[notice]" in msg


# ──────────────────────────────────────────────────────────────────
# get_notice_if_outdated — the convenience entry point             #
# ──────────────────────────────────────────────────────────────────


class TestGetNoticeIfOutdated:

    def test_returns_notice_when_outdated(self, monkeypatch):
        monkeypatch.setattr(update_check, "__version__", "0.7.2")
        monkeypatch.setattr(update_check, "_is_dev_install", lambda: False)
        monkeypatch.setattr(
            update_check, "cached_latest_version", lambda: "0.9.0",
        )
        notice = update_check.get_notice_if_outdated()
        assert notice is not None
        assert "0.7.2" in notice and "0.9.0" in notice

    def test_returns_none_when_up_to_date(self, monkeypatch):
        monkeypatch.setattr(update_check, "__version__", "0.9.0")
        monkeypatch.setattr(update_check, "_is_dev_install", lambda: False)
        monkeypatch.setattr(
            update_check, "cached_latest_version", lambda: "0.9.0",
        )
        assert update_check.get_notice_if_outdated() is None

    def test_returns_none_on_dev_install(self, monkeypatch):
        monkeypatch.setattr(update_check, "_is_dev_install", lambda: True)
        # Should not even consult cache when dev install.
        with patch("argus.update_check.cached_latest_version") as mock:
            assert update_check.get_notice_if_outdated() is None
            mock.assert_not_called()

    def test_returns_none_when_fetch_fails(self, monkeypatch):
        monkeypatch.setattr(update_check, "_is_dev_install", lambda: False)
        monkeypatch.setattr(
            update_check, "cached_latest_version", lambda: None,
        )
        assert update_check.get_notice_if_outdated() is None


# ──────────────────────────────────────────────────────────────────
# Background check — daemon thread                                 #
# ──────────────────────────────────────────────────────────────────


class TestBackgroundCheck:

    def test_swallows_exceptions(self):
        # An unexpected exception inside the thread must not propagate
        # — air-gap friendly contract.
        check = update_check.BackgroundCheck()
        with patch(
            "argus.update_check.get_notice_if_outdated",
            side_effect=RuntimeError("unexpected"),
        ):
            check.start()
            assert check.notice(timeout=1.0) is None

    def test_returns_notice_when_set(self):
        check = update_check.BackgroundCheck()
        with patch(
            "argus.update_check.get_notice_if_outdated",
            return_value="my notice",
        ):
            check.start()
            assert check.notice(timeout=1.0) == "my notice"


class TestStartBackgroundCheck:

    def test_returns_none_when_suppressed(self, monkeypatch):
        monkeypatch.setenv("ARGUS_NO_UPDATE_CHECK", "1")
        assert update_check.start_background_check(_ns()) is None

    def test_returns_check_when_enabled(self, monkeypatch):
        monkeypatch.delenv("ARGUS_NO_UPDATE_CHECK", raising=False)
        monkeypatch.setattr(update_check, "_is_dev_install", lambda: False)
        with patch(
            "argus.update_check.get_notice_if_outdated", return_value=None,
        ):
            check = update_check.start_background_check(_ns())
            assert check is not None
            assert check.notice(timeout=1.0) is None


# ──────────────────────────────────────────────────────────────────
# Retry window: failed lookups are cached too                      #
# ──────────────────────────────────────────────────────────────────


@pytest.fixture
def cache_path(tmp_path, monkeypatch):
    path = tmp_path / "argus" / "update-check.json"
    monkeypatch.setattr(update_check, "_cache_path", lambda: path)
    monkeypatch.setattr(update_check, "__version__", "1.0.0")
    return path


def _ago(**delta) -> str:
    return (datetime.now(timezone.utc) - timedelta(**delta)).isoformat()


class TestRetryWindow:

    def test_failed_fetch_is_not_retried_right_away(self, cache_path):
        with patch("argus.update_check.fetch_latest_version", return_value=None) as fetch:
            assert update_check.cached_latest_version() is None
            assert update_check.cached_latest_version() is None
        assert fetch.call_count == 1

    def test_failed_fetch_is_retried_after_the_window(self, cache_path):
        cache_path.parent.mkdir()
        cache_path.write_text(json.dumps({"attempted_at": _ago(hours=2)}))
        with patch("argus.update_check.fetch_latest_version", return_value="1.1.0"):
            assert update_check.cached_latest_version() == "1.1.0"

    def test_failed_refresh_keeps_the_known_version(self, cache_path):
        cache_path.parent.mkdir()
        cache_path.write_text(json.dumps({
            "checked_at": _ago(days=2), "latest_version": "1.1.0",
        }))
        with patch("argus.update_check.fetch_latest_version", return_value=None):
            assert update_check.cached_latest_version() == "1.1.0"
        assert json.loads(cache_path.read_text())["latest_version"] == "1.1.0"

    def test_attempt_is_recorded_before_the_request(self, cache_path):
        """The process can exit mid-request, so recording it after is too late."""
        def fetch():
            assert "attempted_at" in json.loads(cache_path.read_text())
            return None

        with patch("argus.update_check.fetch_latest_version", side_effect=fetch) as mock:
            update_check.cached_latest_version()
        mock.assert_called_once()

    def test_cache_that_is_not_an_object_is_ignored(self, cache_path):
        cache_path.parent.mkdir()
        cache_path.write_text("[]")
        with patch("argus.update_check.fetch_latest_version", return_value="1.1.0"):
            assert update_check.cached_latest_version() == "1.1.0"


# ──────────────────────────────────────────────────────────────────
# Every command shows the notice (#778)                            #
# ──────────────────────────────────────────────────────────────────


NOTICE = "A new release of argus-security is available: 1.0.0 → 1.1.0"
COMMANDS = [
    "init", "scan", "classify", "collect", "report", "validate",
    "mcp", "completion", "cache", "sbom", "view",
]


def _run_main(argv) -> int:
    with pytest.raises(SystemExit) as exc:
        cli.main(argv)
    return exc.value.code


class TestNoticeOnEveryCommand:

    @pytest.fixture(autouse=True)
    def _enabled(self, cache_path, monkeypatch):
        monkeypatch.delenv("ARGUS_NO_UPDATE_CHECK", raising=False)
        monkeypatch.setattr(update_check, "fetch_latest_version", lambda: "1.1.0")

    def test_the_command_list_is_complete(self):
        assert set(COMMANDS) <= set(cli._subcommand_choices(cli.build_parser()))
        built_in = {name[4:] for name in vars(cli) if name.startswith("cmd_")}
        assert built_in == set(COMMANDS)

    @pytest.mark.parametrize("command", COMMANDS)
    def test_notice_is_last_on_stderr(self, command, monkeypatch, capsys):
        def handler(_args):
            print("result")
            print("command detail", file=sys.stderr)
            return 1

        monkeypatch.setattr(cli, f"cmd_{command}", handler)
        required = {
            "cache": ["info"], "collect": ["results"], "completion": ["bash"],
            "report": ["json"], "sbom": ["inspect", "x.json"],
        }
        argv = [command, *required.get(command, [])]

        assert _run_main(argv) == 1
        out, err = capsys.readouterr()
        assert out == "result\n"
        assert err.count(NOTICE) == 1
        assert err.index("command detail") < err.index(NOTICE)

    def test_real_quick_command_keeps_stdout_clean(self, monkeypatch, capsys):
        assert _run_main(["completion", "bash"]) == 0
        with_notice = capsys.readouterr()
        monkeypatch.setenv("ARGUS_NO_UPDATE_CHECK", "1")
        assert _run_main(["completion", "bash"]) == 0
        without = capsys.readouterr()

        assert NOTICE in with_notice.err
        assert NOTICE not in without.err
        assert with_notice.out == without.out

    def test_bare_argus(self, monkeypatch, capsys):
        monkeypatch.setattr(cli, "_run_bare_argus", lambda _parser: 0)
        assert _run_main([]) == 0
        assert NOTICE in capsys.readouterr().err

    def test_command_that_exits_itself(self, monkeypatch, capsys):
        monkeypatch.setattr(cli, "cmd_validate", lambda _args: sys.exit(3))
        assert _run_main(["validate"]) == 3
        assert capsys.readouterr().err.count(NOTICE) == 1

    @pytest.mark.parametrize("argv", [
        ["scan", "--quiet"], ["validate", "--no-update-check"],
    ])
    def test_opt_out_flags(self, argv, monkeypatch, capsys):
        monkeypatch.setattr(cli, f"cmd_{argv[0]}", lambda _args: 0)
        assert _run_main(argv) == 0
        assert capsys.readouterr().err == ""

    def test_opt_out_env_var(self, monkeypatch, capsys):
        monkeypatch.setenv("ARGUS_NO_UPDATE_CHECK", "1")
        monkeypatch.setattr(cli, "cmd_validate", lambda _args: 0)
        assert _run_main(["validate"]) == 0
        assert capsys.readouterr().err == ""

    def test_opt_out_dev_install(self, monkeypatch, capsys):
        monkeypatch.setattr(update_check, "__version__", "1.0.0.dev0+gabc")
        monkeypatch.setattr(cli, "cmd_validate", lambda _args: 0)
        assert _run_main(["validate"]) == 0
        assert capsys.readouterr().err == ""

    def test_offline_is_silent(self, monkeypatch, capsys):
        monkeypatch.setattr(update_check, "fetch_latest_version", lambda: None)
        monkeypatch.setattr(cli, "cmd_validate", lambda _args: 0)
        assert _run_main(["validate"]) == 0
        assert capsys.readouterr().err == ""

    def test_hung_request_is_abandoned_and_not_repeated(self, monkeypatch, capsys):
        release = threading.Event()
        calls = []

        def hang():
            calls.append(1)
            release.wait(10)

        monkeypatch.setattr(update_check, "fetch_latest_version", hang)
        monkeypatch.setattr(update_check.BackgroundCheck.notice, "__defaults__", (0.05,))
        monkeypatch.setattr(cli, "cmd_validate", lambda _args: 0)
        try:
            assert _run_main(["validate"]) == 0
            assert _run_main(["validate"]) == 0
        finally:
            release.set()
        assert len(calls) == 1
        assert capsys.readouterr().err == ""

    def test_closed_stdout_does_not_change_the_exit_code(self, monkeypatch):
        class _Closed:
            def write(self, *_args):
                raise BrokenPipeError

            flush = write

        monkeypatch.setattr(cli, "cmd_validate", lambda _args: 2)
        monkeypatch.setattr(sys, "stdout", _Closed())
        monkeypatch.setattr(sys, "stderr", _Closed())
        assert _run_main(["validate"]) == 2

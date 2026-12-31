"""Tests for ``scripts/ci/check_container_images.py``.

Regression lock for a conflation that red-lined ``main``: the check treated
"the registry did not answer" identically to "this pin is wrong". Anonymous
Docker Hub pulls rate-limit routinely on shared runners, so a green-to-red
flip could carry no information about the pins at all.

The split has to hold in both directions. A rate limit must not fail PR CI,
and a genuinely bad pin must still fail even when registry errors are
tolerated — otherwise the flag becomes a way to ship a broken pin.
"""

from __future__ import annotations

import subprocess

import pytest

from scripts.ci import check_container_images as cci


def _proc(returncode: int, stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(
        args=["docker", "manifest", "inspect", "x"],
        returncode=returncode,
        stdout="",
        stderr=stderr,
    )


class TestIsTransient:
    @pytest.mark.parametrize("stderr", [
        "toomanyrequests: You have reached your unauthenticated pull rate limit.",
        'Get "https://registry-1.docker.io/v2/": context deadline exceeded',
        "net/http: request canceled while waiting for connection",
        "dial tcp: lookup registry-1.docker.io: no such host",
        "received unexpected HTTP status: 503 Service Unavailable",
        "TLS handshake timeout",
        "docker manifest inspect timed out after 30s",
    ])
    def test_registry_noise_is_transient(self, stderr):
        assert cci.is_transient(stderr) is True

    @pytest.mark.parametrize("stderr", [
        "manifest unknown: manifest unknown",
        "errors:\ndenied: requested access to the resource is denied",
        "unauthorized: authentication required",
        "invalid reference format",
        "no such manifest: aquasec/trivy:9.9.9",
    ])
    def test_real_pin_problems_are_not_transient(self, stderr):
        assert cci.is_transient(stderr) is False


def _raise_timeout(*_args, **kwargs):
    raise subprocess.TimeoutExpired(cmd="docker manifest inspect", timeout=kwargs.get("timeout"))


class TestInspectTimeout:
    """A registry that never answers must not crash the check (#625)."""

    def test_timeout_returns_a_transient_failure(self, monkeypatch):
        monkeypatch.setattr(cci.subprocess, "run", _raise_timeout)

        result = cci.inspect("img")

        assert result.returncode != 0
        assert cci.is_transient(result.stderr) is True

    def test_timeout_is_retried(self, monkeypatch):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            if len(calls) == 1:
                _raise_timeout(**kwargs)
            return _proc(0)

        monkeypatch.setattr(cci.subprocess, "run", fake_run)
        monkeypatch.setattr(cci.time, "sleep", lambda _s: None)

        assert cci.inspect_with_retry("img").returncode == 0
        assert len(calls) == 2


class TestRetry:
    def test_retries_once_on_transient_then_succeeds(self, monkeypatch):
        calls = []

        def fake_inspect(image):
            calls.append(image)
            if len(calls) == 1:
                return _proc(1, "toomanyrequests: rate limit")
            return _proc(0)

        monkeypatch.setattr(cci, "inspect", fake_inspect)
        monkeypatch.setattr(cci.time, "sleep", lambda _s: None)

        result = cci.inspect_with_retry("img")

        assert result.returncode == 0
        assert len(calls) == 2

    def test_does_not_retry_a_real_failure(self, monkeypatch):
        calls = []

        def fake_inspect(image):
            calls.append(image)
            return _proc(1, "manifest unknown")

        monkeypatch.setattr(cci, "inspect", fake_inspect)
        monkeypatch.setattr(cci.time, "sleep", lambda _s: None)

        cci.inspect_with_retry("img")

        assert len(calls) == 1, "a bad pin should not be retried"


class TestExitCodes:
    @pytest.fixture(autouse=True)
    def _stub_environment(self, monkeypatch):
        monkeypatch.setattr(cci.shutil, "which", lambda _cmd: "/usr/bin/docker")
        monkeypatch.setattr(cci.time, "sleep", lambda _s: None)
        import argus.containers as containers

        monkeypatch.setattr(containers, "OFFICIAL_IMAGES", {"trivy": "aquasec/trivy:1.0.0"})
        monkeypatch.setattr(containers, "CUSTOM_IMAGES", {})

    def test_all_resolve_passes(self, monkeypatch):
        monkeypatch.setattr(cci, "inspect", lambda image: _proc(0))
        assert cci.main([]) == 0

    def test_bad_pin_fails_even_when_tolerating(self, monkeypatch):
        monkeypatch.setattr(cci, "inspect", lambda image: _proc(1, "manifest unknown"))
        assert cci.main(["--tolerate-registry-errors"]) == 1

    def test_rate_limit_fails_by_default(self, monkeypatch):
        """The release gate must not publish unverified manifests."""
        monkeypatch.setattr(
            cci, "inspect", lambda image: _proc(1, "toomanyrequests: rate limit")
        )
        assert cci.main([]) == 1

    def test_rate_limit_tolerated_when_asked(self, monkeypatch):
        monkeypatch.setattr(
            cci, "inspect", lambda image: _proc(1, "toomanyrequests: rate limit")
        )
        assert cci.main(["--tolerate-registry-errors"]) == 0

    def test_timeout_fails_by_default(self, monkeypatch):
        monkeypatch.setattr(cci.subprocess, "run", _raise_timeout)
        assert cci.main([]) == 1

    def test_timeout_tolerated_when_asked(self, monkeypatch):
        monkeypatch.setattr(cci.subprocess, "run", _raise_timeout)
        assert cci.main(["--tolerate-registry-errors"]) == 0

    def test_missing_docker_is_skipped_not_failed(self, monkeypatch):
        monkeypatch.setattr(cci.shutil, "which", lambda _cmd: None)
        assert cci.main([]) == 2


class TestMovedTag:
    """A re-pushed vendor tag warns; anything worse still fails (#774)."""

    MOVED = "manifest verification failed for digest sha256:aaa"
    PIN = "ghcr.io/zaproxy/zaproxy:2.17.1@sha256:aaa"
    BY_DIGEST = "ghcr.io/zaproxy/zaproxy@sha256:aaa"

    @pytest.fixture(autouse=True)
    def _stub_environment(self, monkeypatch):
        monkeypatch.setattr(cci.shutil, "which", lambda _cmd: "/usr/bin/docker")
        monkeypatch.setattr(cci.time, "sleep", lambda _s: None)
        monkeypatch.delenv("GITHUB_ACTIONS", raising=False)

    def _run(self, monkeypatch, by_digest, custom=False, argv=()):
        import argus.containers as containers

        images = {"zap": self.PIN}
        monkeypatch.setattr(containers, "OFFICIAL_IMAGES", {} if custom else images)
        monkeypatch.setattr(containers, "CUSTOM_IMAGES", images if custom else {})
        answers = {self.PIN: _proc(1, self.MOVED), self.BY_DIGEST: by_digest}
        monkeypatch.setattr(cci, "inspect", answers.__getitem__)
        return cci.main(list(argv))

    def test_third_party_warns_and_passes(self, monkeypatch, capsys):
        assert self._run(monkeypatch, _proc(0)) == 0
        assert "no longer matches its tag" in capsys.readouterr().out

    def test_warning_is_an_annotation_on_github(self, monkeypatch, capsys):
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        assert self._run(monkeypatch, _proc(0)) == 0
        assert "::warning title=Container tag moved::zap" in capsys.readouterr().out

    def test_own_image_still_fails(self, monkeypatch):
        """The release gate uses this to catch a tag that was not promoted."""
        assert self._run(monkeypatch, _proc(0), custom=True) == 1

    def test_missing_digest_still_fails(self, monkeypatch):
        gone = _proc(1, "manifest unknown")
        assert self._run(monkeypatch, gone, argv=["--tolerate-registry-errors"]) == 1

    def test_unreachable_digest_lookup_is_not_a_pass(self, monkeypatch):
        assert self._run(monkeypatch, _proc(1, "toomanyrequests: rate limit")) == 1

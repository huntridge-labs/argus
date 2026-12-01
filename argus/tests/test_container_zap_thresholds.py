"""``argus scan container`` and ``argus scan zap`` honour argus.yml thresholds (#637).

Both used to decide their exit code from ``--severity-threshold`` alone, so a
global or per-scanner ``severity_threshold`` in argus.yml was ignored and an
image full of CRITICAL findings exited 0. They now follow ADR-628: the
scanner's own threshold, else ``reporting.severity_threshold``, and the
command-line flag replaces both.
"""

from __future__ import annotations

import argparse
from unittest.mock import MagicMock

import pytest

from argus.cli import (
    EXIT_ERROR,
    EXIT_FINDINGS,
    EXIT_SUCCESS,
    _cmd_dast_scan,
    _config_severity_threshold,
    _load_container_config,
    _run_severity_threshold,
)
from argus.core.models import Finding, Severity
from argus.dast import DastScanResult, DastScanSummary


def _args(**overrides) -> argparse.Namespace:
    defaults = {
        "config": None, "severity_threshold": None, "images": None, "discover": None,
        "scanners": None, "platform": None, "vex": None, "output_dir": None, "formats": ["json"],
        "target": "http://app.local", "port": None, "env_vars": None, "scan_type": "baseline",
        "startup_timeout": 60, "no_timestamp": True, "verbose": False, "no_spinner": True,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


class TestConfigThreshold:
    @pytest.mark.parametrize("file_config,expected", [
        ({}, None),
        ({"reporting": {"severity_threshold": "high"}}, Severity.HIGH),
        ({"reporting": {"severity_threshold": "high"},
          "scanners": {"container": {"severity_threshold": "low"}}}, Severity.LOW),
        ({"reporting": {"severity_threshold": "high"},
          "scanners": {"container": {"severity_threshold": "none"}}}, None),
        ({"reporting": {"severity_threshold": "high"},
          "scanners": {"container": {"severity_threshold": None}}}, None),
        ({"reporting": {"severity_threshold": "high"},
          "scanners": {"bandit": {"severity_threshold": "low"}}}, Severity.HIGH),
    ])
    def test_scanner_then_global(self, file_config, expected):
        assert _config_severity_threshold(file_config, "container") is expected

    def test_value_that_is_not_a_severity_is_an_error(self):
        with pytest.raises(ValueError, match="not a severity"):
            _config_severity_threshold({"reporting": {"severity_threshold": "loud"}}, "zap")

    @pytest.mark.parametrize("flag,expected", [
        (None, Severity.HIGH), ("critical", Severity.CRITICAL), ("none", None),
    ])
    def test_flag_beats_config(self, flag, expected):
        assert _run_severity_threshold(_args(severity_threshold=flag), Severity.HIGH) is expected


class TestContainerConfig:
    def test_records_argus_yml_threshold(self, tmp_path):
        cfg = tmp_path / "argus.yml"
        cfg.write_text(
            "reporting:\n  severity_threshold: high\n"
            "scanners:\n  container:\n    severity_threshold: low\n"
            "containers:\n  images:\n    - image: alpine:3.19\n",
            encoding="utf-8",
        )
        config = _load_container_config(_args(config=str(cfg)))
        assert config["_config_severity_threshold"] is Severity.LOW


class TestZapExitCode:
    @pytest.fixture
    def run(self, monkeypatch, tmp_path):
        """Run ``argus scan zap`` against a stub engine reporting one MEDIUM finding."""
        finding = Finding(id="ZAP-1", title="t", severity=Severity.MEDIUM, scanner="zap")
        summary = DastScanSummary(results=[DastScanResult(name="target", image_ref="", findings=[finding])])

        class _Engine:
            def __init__(self, _config):
                pass

            def run(self):
                return summary

        monkeypatch.setattr("argus.dast.DastEngine", _Engine)
        monkeypatch.chdir(tmp_path)

        def _run(argus_yml: str | None = None, **args):
            if argus_yml is not None:
                (tmp_path / "argus.yml").write_text(argus_yml, encoding="utf-8")
            return _cmd_dast_scan(_args(output_dir=str(tmp_path / "out"), **args))
        return _run

    def test_no_threshold_passes(self, run):
        assert run() == EXIT_SUCCESS

    def test_global_threshold_from_argus_yml_fails(self, run):
        assert run("reporting:\n  severity_threshold: medium\n") == EXIT_FINDINGS

    def test_zap_threshold_from_argus_yml_wins(self, run):
        yml = "reporting:\n  severity_threshold: low\nscanners:\n  zap:\n    severity_threshold: critical\n"
        assert run(yml) == EXIT_SUCCESS

    def test_flag_replaces_argus_yml(self, run):
        assert run("reporting:\n  severity_threshold: low\n", severity_threshold="none") == EXIT_SUCCESS

    def test_broken_argus_yml_errors_before_scanning(self, run):
        assert run("reporting: [unclosed\n") == EXIT_ERROR

    @pytest.mark.parametrize(("flag", "expected"), [("none", EXIT_SUCCESS), ("medium", EXIT_FINDINGS)])
    def test_flag_skips_a_broken_argus_yml(self, run, flag, expected):
        """The flag wins anyway, so argus.yml isn't read (review on #642)."""
        assert run("reporting: [unclosed\n", severity_threshold=flag) == expected


class TestContainerExitCode:
    @pytest.fixture
    def run(self, monkeypatch, tmp_path):
        """Run ``argus scan container`` against a stub engine reporting one HIGH finding."""
        import argus.container as container_pkg
        from argus.cli import _cmd_container_scan
        from argus.container.scanner import ContainerScanResult, ContainerScanSummary

        finding = Finding(id="CVE-1", title="t", severity=Severity.HIGH, scanner="trivy")

        class _Engine:
            def __init__(self, config, progress_callback=None):
                pass

            def run(self):
                return ContainerScanSummary(results=[
                    ContainerScanResult(name="app", image_ref="app:1", combined_findings=[finding]),
                ])

        monkeypatch.setattr(container_pkg, "ContainerEngine", _Engine)
        monkeypatch.setattr("argus.update_check.start_background_check", lambda *a, **k: None)
        # The audit trail is not under test, and its log handlers can outlive
        # an earlier test's captured streams; stub it as the source-scan tests do.
        monkeypatch.setattr("argus.audit.create_manifest", lambda **kw: MagicMock(execution_backend=None))
        monkeypatch.setattr("argus.audit.finalize_manifest", lambda *a, **kw: None)
        monkeypatch.chdir(tmp_path)

        def _run(argus_yml: str, **flags):
            (tmp_path / "argus.yml").write_text(
                argus_yml + "containers:\n  images:\n    - image: app:1\n", encoding="utf-8",
            )
            args = _args(
                output_dir=str(tmp_path / "out"), keep_raw=None, quiet=True, debug=False, **flags,
            )
            return _cmd_container_scan(args, _load_container_config(args))
        return _run

    def test_no_threshold_passes(self, run):
        assert run("") == EXIT_SUCCESS

    def test_global_threshold_from_argus_yml_fails(self, run):
        """The #637 case: CRITICAL/HIGH images used to exit 0 without -s."""
        assert run("reporting:\n  severity_threshold: high\n") == EXIT_FINDINGS

    def test_container_threshold_from_argus_yml_wins(self, run):
        yml = "reporting:\n  severity_threshold: low\nscanners:\n  container:\n    severity_threshold: none\n"
        assert run(yml) == EXIT_SUCCESS

    def test_flag_replaces_argus_yml(self, run):
        assert run("reporting:\n  severity_threshold: low\n", severity_threshold="critical") == EXIT_SUCCESS

    def test_flag_skips_a_bad_threshold_value(self, run):
        """The flag wins, so a bad argus.yml threshold can't stop the scan (review on #642)."""
        assert run("reporting:\n  severity_threshold: bogus\n", severity_threshold="none") == EXIT_SUCCESS


class TestReviewFixes:
    @pytest.mark.parametrize("value", ["warning", "info", "moderate"])
    def test_aliases_argus_validate_rejects_are_errors(self, value):
        """Severity.from_string accepts these; a source scan and argus validate don't."""
        with pytest.raises(ValueError, match="not a severity"):
            _config_severity_threshold({"reporting": {"severity_threshold": value}}, "zap")

    def test_config_path_that_is_a_directory_is_a_clean_error(self, tmp_path, capsys):
        args = _args(config=str(tmp_path), output_dir=str(tmp_path / "out"))
        assert _cmd_dast_scan(args) == EXIT_ERROR
        assert "Could not read config file" in capsys.readouterr().err

    def test_broken_argus_yml_makes_no_output_dir(self, monkeypatch, tmp_path):
        monkeypatch.chdir(tmp_path)
        (tmp_path / "argus.yml").write_text("reporting: [unclosed\n", encoding="utf-8")
        assert _cmd_dast_scan(_args(output_dir=str(tmp_path / "out"))) == EXIT_ERROR
        assert not (tmp_path / "out").exists()


def test_scanner_zap_action_always_passes_the_threshold():
    """Without -s the CLI falls back to argus.yml's threshold, so the action's
    ``fail_on_severity: none`` (its default) must still be passed (#637)."""
    from pathlib import Path

    import yaml

    action = Path(__file__).resolve().parents[2] / ".github/actions/scanner-zap/action.yml"
    steps = yaml.safe_load(action.read_text(encoding="utf-8"))["runs"]["steps"]
    script = next(s["run"] for s in steps if "argus scan zap" in s.get("run", ""))
    assert 'CMD="$CMD --severity-threshold ${FAIL_ON_SEVERITY:-none}"' in script
    assert '!= "none"' not in script

"""Per-scanner ``severity_threshold`` decides the exit code (#628, ADR-628).

``scanners.<name>.severity_threshold`` was parsed and documented as
overriding ``reporting.severity_threshold``, but nothing applied it: the
pass/fail check only ever used the global threshold.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from argus.cli import EXIT_FINDINGS, EXIT_SUCCESS, cmd_scan
from argus.core.config import ArgusConfig
from argus.core.models import Finding, ScanResult, ScanSummary, Severity
from argus.reporters.markdown import MarkdownReporter
from argus.reporters.terminal import TerminalReporter
from argus.tests.test_cli import _make_scan_args


def _result(scanner: str, severity: Severity) -> ScanResult:
    return ScanResult(
        scanner=scanner,
        findings=[Finding(id="X-1", title="t", severity=severity, scanner=scanner)],
    )


def _summary(global_t, per_scanner, *results) -> ScanSummary:
    return ScanSummary(results=list(results), severity_threshold=global_t, scanner_thresholds=per_scanner)


class TestThresholdPassed:
    def test_stricter_scanner_threshold_fails_a_passing_global(self):
        s = _summary(Severity.CRITICAL, {"bandit": Severity.LOW}, _result("bandit", Severity.MEDIUM))
        assert not s.threshold_passed
        assert s.failing_scanners == ["bandit"]

    def test_looser_scanner_threshold_passes_a_failing_global(self):
        s = _summary(Severity.LOW, {"bandit": Severity.CRITICAL}, _result("bandit", Severity.HIGH))
        assert s.threshold_passed

    def test_none_means_the_scanner_never_fails(self):
        s = _summary(Severity.LOW, {"bandit": None}, _result("bandit", Severity.CRITICAL))
        assert s.threshold_passed

    def test_other_scanners_keep_the_global_threshold(self):
        s = _summary(
            Severity.HIGH, {"bandit": None},
            _result("bandit", Severity.CRITICAL), _result("gitleaks", Severity.HIGH),
        )
        assert s.failing_scanners == ["gitleaks"]

    def test_no_overrides_behaves_as_before(self):
        assert not _summary(Severity.HIGH, {}, _result("bandit", Severity.HIGH)).threshold_passed
        assert _summary(None, {}, _result("bandit", Severity.CRITICAL)).threshold_passed

    def test_round_trips_through_dict(self):
        s = _summary(Severity.HIGH, {"bandit": Severity.LOW, "osv": None}, _result("bandit", Severity.MEDIUM))
        data = s.to_dict()
        assert data["scanner_severity_thresholds"] == {"bandit": "low", "osv": "none"}
        assert ScanSummary.from_dict(data).scanner_thresholds == {"bandit": Severity.LOW, "osv": None}

    def test_dict_omits_the_key_without_overrides(self):
        assert "scanner_severity_thresholds" not in _summary(Severity.HIGH, {}).to_dict()


class TestConfig:
    def test_parses_set_none_and_unset(self):
        cfg = ArgusConfig.from_dict({"scanners": {
            "bandit": {"severity_threshold": "low"},
            "osv": {"severity_threshold": "none"},
            "gitleaks": {"enabled": True},
        }})
        assert cfg.scanner_thresholds() == {"bandit": Severity.LOW, "osv": None}

    def test_clear_drops_every_override(self):
        cfg = ArgusConfig.from_dict({"scanners": {"bandit": {"severity_threshold": "low"}}})
        cfg.clear_scanner_thresholds()
        assert cfg.scanner_thresholds() == {}


class TestReporters:
    def test_terminal_names_the_failing_scanner_and_its_threshold(self, capsys):
        s = _summary(Severity.CRITICAL, {"bandit": Severity.LOW}, _result("bandit", Severity.MEDIUM))
        TerminalReporter().report(s)
        out = capsys.readouterr().out
        assert "Status: FAIL (findings above threshold: bandit at low)" in out

    def test_markdown_lists_the_overrides(self, tmp_path):
        s = _summary(Severity.HIGH, {"bandit": Severity.LOW, "osv": None})
        text = MarkdownReporter().report(s, tmp_path).read_text(encoding="utf-8")
        assert "**Per-scanner thresholds**: bandit: low, osv: none" in text


class TestCommandLine:
    """``--severity-threshold`` replaces argus.yml's thresholds, per-scanner ones included."""

    @pytest.fixture
    def run_scan(self, monkeypatch, tmp_path):
        def run(**args):
            config = ArgusConfig.from_dict({
                "reporting": {"output_dir": str(tmp_path), "formats": ["terminal"], "severity_threshold": "critical"},
                "scanners": {"bandit": {"severity_threshold": "low"}},
            })
            monkeypatch.setattr("argus.core.config.ArgusConfig.load", lambda _path: config)
            monkeypatch.setattr(
                "argus.core.engine.ArgusEngine.__init__",
                lambda self, _cfg: setattr(self, "config", config) or setattr(self, "_scanners", {}),
            )
            # Build the summary the way the engine does, from the config as
            # the CLI left it.
            monkeypatch.setattr(
                "argus.core.engine.ArgusEngine.run",
                lambda self, **kw: ScanSummary(
                    results=[_result("bandit", Severity.MEDIUM)],
                    severity_threshold=config.reporting.severity_threshold,
                    scanner_thresholds=config.scanner_thresholds(),
                ),
            )
            monkeypatch.setattr("argus.core.engine.ArgusEngine.register_scanner", lambda self, s: None)
            monkeypatch.setattr("argus.scanners.get_available_scanners", lambda: [])
            monkeypatch.setattr("argus.reporters.get_reporter", lambda fmt: MagicMock())
            monkeypatch.setattr("argus.audit.get_logger", lambda *a, **kw: MagicMock())
            monkeypatch.setattr("argus.audit.create_manifest", lambda **kw: MagicMock(execution_backend=None))
            monkeypatch.setattr("argus.audit.finalize_manifest", lambda *a, **kw: None)
            return cmd_scan(_make_scan_args(output_dir=str(tmp_path), **args))
        return run

    def test_scanner_threshold_applies_from_config(self, run_scan):
        assert run_scan() == EXIT_FINDINGS

    def test_flag_replaces_the_scanner_threshold(self, run_scan):
        assert run_scan(severity_threshold="critical") == EXIT_SUCCESS


class TestReviewFixes:
    def test_null_threshold_means_none(self):
        """``severity_threshold:`` with no value validates as none, so it exempts the scanner."""
        cfg = ArgusConfig.from_dict({"scanners": {"gitleaks": {"severity_threshold": None}}})
        assert cfg.scanner_thresholds() == {"gitleaks": None}

    def test_clear_also_drops_the_value_passed_to_the_scanner(self):
        cfg = ArgusConfig.from_dict({"scanners": {"bandit": {"severity_threshold": "low"}}})
        cfg.clear_scanner_thresholds()
        assert cfg.scanners["bandit"].severity_threshold is None

    @pytest.mark.parametrize("value", ["off", 3, None])
    def test_from_dict_skips_values_that_are_not_a_severity(self, value):
        data = {"results": [], "scanner_severity_thresholds": {"bandit": value}}
        assert ScanSummary.from_dict(data).scanner_thresholds == {}

    @pytest.mark.parametrize("value", [[], "low", 3])
    def test_from_dict_ignores_a_field_that_is_not_a_mapping(self, value):
        data = {"results": [], "scanner_severity_thresholds": value}
        assert ScanSummary.from_dict(data).scanner_thresholds == {}

    def test_scope_views_keep_the_thresholds(self):
        from argus.reporters.scope_views import _scope_summary

        s = _summary(Severity.CRITICAL, {"bandit": Severity.LOW}, _result("bandit", Severity.MEDIUM))
        scoped = _scope_summary(s, "security")
        assert scoped.scanner_thresholds == {"bandit": Severity.LOW}
        assert scoped.severity_threshold is Severity.CRITICAL

    @staticmethod
    def _mcp_scan(**kwargs) -> ArgusConfig:
        import asyncio
        from unittest.mock import patch

        from argus.mcp import argus_scan

        config = ArgusConfig.from_dict({
            "reporting": {"severity_threshold": "high"},
            "scanners": {"bandit": {"severity_threshold": "low"}},
        })
        engine = MagicMock()
        engine.run.return_value = ScanSummary()
        with patch("argus.core.ArgusConfig.load", return_value=config), \
                patch("argus.core.ArgusEngine", return_value=engine), \
                patch("argus.scanners.get_available_scanners", return_value=[]):
            asyncio.run(argus_scan(**kwargs))
        return config

    def test_mcp_explicit_threshold_replaces_scanner_thresholds(self):
        config = self._mcp_scan(severity_threshold="critical")
        assert config.scanner_thresholds() == {}
        assert config.reporting.severity_threshold is Severity.CRITICAL

    def test_mcp_explicit_none_never_fails(self):
        config = self._mcp_scan(severity_threshold="none")
        assert config.scanner_thresholds() == {}
        assert config.reporting.severity_threshold is None

    def test_mcp_without_a_threshold_uses_argus_yml(self):
        config = self._mcp_scan()
        assert config.scanner_thresholds() == {"bandit": Severity.LOW}
        assert config.reporting.severity_threshold is Severity.HIGH


def test_config_resource_shows_a_per_scanner_none(tmp_path, monkeypatch):
    """argus://config's auto-detected fallback lists ``none`` as an override (review on #636)."""
    import asyncio
    import json
    from unittest.mock import patch

    from argus.mcp import read_config

    monkeypatch.chdir(tmp_path)  # no argus.yml, so the auto-detected branch runs
    config = ArgusConfig.from_dict({"scanners": {
        "osv": {"severity_threshold": "none"},
        "bandit": {"severity_threshold": "low"},
        "gitleaks": {"enabled": True},
    }})
    with patch("argus.core.ArgusConfig.load", return_value=config):
        data = json.loads(asyncio.run(read_config()))

    assert data["scanners"]["osv"]["severity_threshold"] == "none"
    assert data["scanners"]["bandit"]["severity_threshold"] == "low"
    assert "severity_threshold" not in data["scanners"]["gitleaks"]

"""Per-scanner ``path:`` in argus.yml applies unless ``--path`` is given (#458)."""

from __future__ import annotations

import pytest

from argus.cli import build_parser, main
from argus.core.config import ArgusConfig
from argus.core.engine import ArgusEngine, _rebase_location
from argus.core.models import Finding, ScanResult, Severity


class _RecordingScanner:
    container_image = ""

    def __init__(self, name, location, execution="local"):
        self.name = name
        self._execution = execution
        self._location = location
        self.scanned_path = None

    def scan(self, path, config=None):
        self.scanned_path = path
        return ScanResult(scanner=self.name, findings=[
            Finding(id="R1", severity=Severity.HIGH, title="t", location=self._location),
        ], metadata={"execution": self._execution})

    def is_available(self):
        return True

    def install_command(self):
        return None


def _run(tmp_path, monkeypatch, path=None, location="main.tf:1"):
    (tmp_path / "infra").mkdir()
    monkeypatch.chdir(tmp_path)
    engine = ArgusEngine(ArgusConfig.from_dict(
        {"scanners": {"trivy-iac": {"enabled": True, "path": "infra"}}},
    ))
    scanner = _RecordingScanner("trivy-iac", location)
    engine.register_scanner(scanner)
    summary = engine.run(path=path, parallel=False)
    return scanner, summary.results[0].findings[0].location


class TestScanPathPrecedence:
    def test_cli_path_defaults_to_none(self):
        assert build_parser().parse_args(["scan"]).path is None

    def test_scanner_path_applies_without_cli_path(self, tmp_path, monkeypatch):
        scanner, _ = _run(tmp_path, monkeypatch)
        assert scanner.scanned_path == "infra"

    def test_cli_path_overrides_scanner_path(self, tmp_path, monkeypatch):
        scanner, location = _run(tmp_path, monkeypatch, path=".")
        assert scanner.scanned_path == "."
        assert location == "main.tf:1"


class TestLocationRebase:
    def test_relative_location_gets_scanner_path(self, tmp_path, monkeypatch):
        _, location = _run(tmp_path, monkeypatch)
        assert location == "infra/main.tf:1"

    def test_container_workspace_location_gets_scanner_path(self, tmp_path, monkeypatch):
        _, location = _run(tmp_path, monkeypatch, location="/workspace/main.tf:4")
        assert location == "infra/main.tf:4"

    def test_rebase_leaves_rooted_locations_alone(self):
        for loc in ("infra/main.tf:1", "/abs/main.tf:1", "C:\\\\x\\\\main.tf:1",
                    "infra\\main.tf:1", "https://app/login", None, ""):
            assert _rebase_location(loc, "infra") == loc


class TestLocationsAreRealFiles:
    """What a report names can be opened from where argus ran."""

    @pytest.mark.parametrize("path, reported, expected", [
        # The container mount never shows.
        (".", "/workspace/infra/main.tf:4", "infra/main.tf:4"),
        ("infra", "/workspace/main.tf:4", "infra/main.tf:4"),
        ("./infra", "/workspace/main.tf:4", "infra/main.tf:4"),
        ("infra/main.tf", "/workspace:4", "infra/main.tf:4"),
        ("infra/main.tf", "/workspace/.:4", "infra/main.tf:4"),
        ("top.tf", "/workspace:4", "top.tf:4"),
        # KICS counts up from its own working folder.
        (".", "../../workspace/infra/main.tf:4", "infra/main.tf:4"),
        # Tools that report from the folder they scanned.
        ("infra", "main.tf:4:2", "infra/main.tf:4:2"),
        ("infra/main.tf", "main.tf:4", "infra/main.tf:4"),
        # Already right.
        (".", "infra/main.tf:4", "infra/main.tf:4"),
        ("infra", "infra/main.tf:4", "infra/main.tf:4"),
        # A folder inside a folder of the same name.
        ("infra", "infra/inner.tf:1", "infra/infra/inner.tf:1"),
        ("infra", "/workspace/infra/main.tf:1", "infra/infra/main.tf:1"),
        # Not files.
        ("infra", "requests@2.1.0", "requests@2.1.0"),
        ("infra", "https://app/login", "https://app/login"),
    ])
    def test_location(self, path, reported, expected, tmp_path, monkeypatch):
        (tmp_path / "infra" / "infra").mkdir(parents=True)
        (tmp_path / "infra" / "main.tf").write_text("")
        (tmp_path / "infra" / "infra" / "inner.tf").write_text("")
        (tmp_path / "top.tf").write_text("")
        monkeypatch.chdir(tmp_path)
        assert self._scan(path, reported) == expected

    @pytest.mark.parametrize("reported", ["/workspace/main.tf:4", "main.tf:4"])
    def test_absolute_path_inside_the_project(self, reported, tmp_path, monkeypatch):
        """``--path "$PWD"``: reports must not carry this machine's folders."""
        (tmp_path / "main.tf").write_text("")
        monkeypatch.chdir(tmp_path)
        assert self._scan(str(tmp_path), reported) == "main.tf:4"

    def test_local_tool_in_a_folder_called_workspace(self, tmp_path, monkeypatch):
        (tmp_path / "workspace").mkdir()
        (tmp_path / "here").mkdir()
        (tmp_path / "workspace" / "main.tf").write_text("")
        monkeypatch.chdir(tmp_path / "here")
        assert self._scan(
            "../workspace", "../workspace/main.tf:4", execution="local",
        ) == "../workspace/main.tf:4"

    def test_folder_outside_the_current_one(self, tmp_path, monkeypatch):
        (tmp_path / "other").mkdir()
        (tmp_path / "other" / "main.tf").write_text("")
        (tmp_path / "here").mkdir()
        monkeypatch.chdir(tmp_path / "here")
        assert self._scan("../other", "/workspace/main.tf:4") == "../other/main.tf:4"

    def test_a_folder_named_workspace_can_be_excluded_safely(self, tmp_path, monkeypatch):
        """Excluding ``workspace`` used to drop every container finding."""
        monkeypatch.chdir(tmp_path)
        assert self._scan(".", "/workspace/main.tf:4", exclude="workspace") == "main.tf:4"

    @staticmethod
    def _scan(path, reported, execution="container", **kwargs):
        engine = ArgusEngine(ArgusConfig.from_dict({}))
        engine.register_scanner(_RecordingScanner("trivy-iac", reported, execution))
        summary = engine.run(["trivy-iac"], path=path, parallel=False, **kwargs)
        return summary.results[0].findings[0].location


def test_old_and_new_reports_compare_as_the_same_finding():
    from argus.core.findings_view import diff_scans

    old, new = (
        Finding(id="B101", severity=Severity.LOW, title="t", scanner="bandit", location=loc)
        for loc in ("/workspace/app.py:3", "app.py:3")
    )
    moved = diff_scans([old], [new])
    assert not moved["new"] and not moved["fixed"]


class TestDryRunShowsScannerPaths:
    def test_lists_scanner_path(self, tmp_path, monkeypatch, capsys):
        (tmp_path / "infra").mkdir()
        (tmp_path / "argus.yml").write_text(
            'scanners:\n  trivy-iac:\n    enabled: true\n    path: "infra"\n',
        )
        monkeypatch.chdir(tmp_path)
        with pytest.raises(SystemExit):
            main(["scan", "trivy-iac", "--config", "argus.yml", "--dry-run"])
        assert "trivy-iac: infra (from argus.yml)" in capsys.readouterr().out


class TestManifestScanTargets:
    def _config(self):
        return ArgusConfig.from_dict({"scanners": {
            "trivy-iac": {"enabled": True, "path": "infra"},
            "bandit": {"enabled": True, "path": "src"},
            "checkov": {"enabled": False, "path": "ops"},
        }})

    def test_per_scanner_paths_without_cli_path(self):
        from argus.cli import _scan_targets

        args = build_parser().parse_args(["scan"])
        assert _scan_targets(args, self._config()) == ["infra", "src"]

    def test_cli_path_wins(self):
        from argus.cli import _scan_targets

        args = build_parser().parse_args(["scan", "--path", "app"])
        assert _scan_targets(args, self._config()) == ["app"]

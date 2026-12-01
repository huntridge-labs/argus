"""Tests for scripts/ci/check_pnpm_config.py and the pnpm settings it guards (#532)."""

from pathlib import Path

import yaml

from scripts.ci import check_pnpm_config as mod

REPO_ROOT = Path(__file__).resolve().parents[2]


class TestFindProblems:
    def test_expected_values_pass(self):
        assert mod.find_problems(get=lambda key: mod.EXPECTED[key]) == []

    def test_unset_cooldown_is_reported(self):
        """The #532 failure: pnpm 11 printed ``undefined``."""
        values = {**mod.EXPECTED, "minimumReleaseAge": "undefined"}
        problems = mod.find_problems(get=values.__getitem__)
        assert len(problems) == 1
        assert "minimumReleaseAge" in problems[0]


class TestMain:
    def test_missing_pnpm_fails(self, monkeypatch):
        monkeypatch.setattr(mod.shutil, "which", lambda _cmd: None)
        assert mod.main() == 1

    def test_wrong_value_fails(self, monkeypatch):
        monkeypatch.setattr(mod.shutil, "which", lambda _cmd: "/usr/bin/pnpm")
        monkeypatch.setattr(mod, "pnpm_config_get", lambda key: "undefined")
        assert mod.main() == 1

    def test_expected_values_pass(self, monkeypatch):
        monkeypatch.setattr(mod.shutil, "which", lambda _cmd: "/usr/bin/pnpm")
        monkeypatch.setattr(mod, "pnpm_config_get", mod.EXPECTED.__getitem__)
        assert mod.main() == 0


class TestRepoFiles:
    """The files themselves, so a regression fails here too, not only in Release Preview."""

    def test_workspace_sets_each_expected_setting(self):
        workspace = yaml.safe_load((REPO_ROOT / "pnpm-workspace.yaml").read_text(encoding="utf-8"))
        assert workspace["minimumReleaseAge"] == 1440
        assert workspace["engineStrict"] is True

    def test_npmrc_no_longer_holds_the_cooldown(self):
        """pnpm 11 ignores it there, and npm warns about the unknown key."""
        npmrc = (REPO_ROOT / ".npmrc").read_text(encoding="utf-8")
        settings = [line for line in npmrc.splitlines() if line.strip() and not line.lstrip().startswith("#")]
        assert not any(line.startswith("minimum-release-age") for line in settings)

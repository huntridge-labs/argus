"""Tests for scripts/ci/check_pnpm_config.py and the pnpm settings it guards (#532)."""

import subprocess
from pathlib import Path

import pytest
import yaml

from scripts.ci import check_pnpm_config as mod

REPO_ROOT = Path(__file__).resolve().parents[2]
GOOD = {"minimumReleaseAge": "1440", "engineStrict": "true"}


class TestFindProblems:
    def test_expected_values_pass(self):
        assert mod.find_problems(get=GOOD.__getitem__) == []

    def test_unset_cooldown_is_reported(self):
        """The #532 failure: pnpm 11 printed ``undefined``."""
        values = {**GOOD, "minimumReleaseAge": "undefined"}
        problems = mod.find_problems(get=values.__getitem__)
        assert len(problems) == 1
        assert "minimumReleaseAge" in problems[0]

    @pytest.mark.parametrize("age,ok", [("1440", True), ("10080", True), ("60", False), ("0", False)])
    def test_a_longer_cooldown_is_fine_a_shorter_one_is_not(self, age, ok):
        values = {**GOOD, "minimumReleaseAge": age}
        assert (mod.find_problems(get=values.__getitem__) == []) is ok

    def test_pnpm_failing_is_a_problem_not_a_traceback(self):
        def failing(_key):
            raise subprocess.CalledProcessError(1, ["pnpm"], stderr="ERR_PNPM_BAD_YAML broken\n")
        problems = mod.find_problems(get=failing)
        assert len(problems) == len(mod.EXPECTED)
        assert "ERR_PNPM_BAD_YAML broken" in problems[0]


class TestPnpmConfigGet:
    def test_reads_the_last_line(self, monkeypatch):
        """A notice printed before the value doesn't count as the value."""
        out = "WARN some deprecation notice\n1440\n\n"
        monkeypatch.setattr(
            mod.subprocess, "run",
            lambda *a, **kw: subprocess.CompletedProcess(a, 0, stdout=out, stderr=""),
        )
        assert mod.pnpm_config_get("minimumReleaseAge") == "1440"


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
        monkeypatch.setattr(mod, "pnpm_config_get", GOOD.__getitem__)
        assert mod.main() == 0


class TestRepoFiles:
    """The files themselves, so a regression fails here too, not only in Release Preview."""

    def test_workspace_sets_each_expected_setting(self):
        workspace = yaml.safe_load((REPO_ROOT / "pnpm-workspace.yaml").read_text(encoding="utf-8"))
        assert workspace["minimumReleaseAge"] >= mod.MIN_RELEASE_AGE_MINUTES
        assert workspace["engineStrict"] is True

    def test_npmrc_no_longer_holds_the_cooldown(self):
        """pnpm 11 ignores it there, and npm warns about the unknown key."""
        npmrc = (REPO_ROOT / ".npmrc").read_text(encoding="utf-8")
        # Any spelling: minimum-release-age, minimumReleaseAge, minimum_release_age.
        keys = [
            line.split("=", 1)[0].strip().lower().replace("-", "").replace("_", "")
            for line in npmrc.splitlines()
            if line.strip() and not line.lstrip().startswith(("#", ";"))
        ]
        assert "minimumreleaseage" not in keys

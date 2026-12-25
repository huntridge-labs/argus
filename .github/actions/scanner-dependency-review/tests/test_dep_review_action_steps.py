"""Run the shell steps in ``action.yml`` as the runner would."""

import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.integration

ACTION_DIR = Path(__file__).parent.parent
STEPS = {
    step["name"]: step
    for step in yaml.safe_load(
        (ACTION_DIR / "action.yml").read_text(encoding="utf-8"),
    )["runs"]["steps"]
}


def change(name, severity, summary="advisory"):
    return {
        "change_type": "added",
        "name": name,
        "version": "1.0.0",
        "ecosystem": "npm",
        "manifest": "package-lock.json",
        "license": "MIT",
        "vulnerabilities": [{
            "severity": severity,
            "advisory_ghsa_id": "GHSA-test",
            "advisory_summary": summary,
        }],
    }


def run_step(name, cwd, env):
    """Run one step's script with the shell flags GitHub uses for ``bash``."""
    script = STEPS[name]["run"].replace("${{ github.action_path }}", str(ACTION_DIR))
    output = cwd / "github_output"
    output.write_text("", encoding="utf-8")
    proc = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        cwd=cwd,
        env={"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(output), **env},
        capture_output=True,
        text=True,
    )
    outputs = dict(
        line.split("=", 1)
        for line in output.read_text(encoding="utf-8").splitlines()
    )
    return proc, outputs


def parse(cwd, vulnerable="", licenses="", outcome="success",
          vulnerability_check="true", license_check="true"):
    return run_step("Parse results", cwd, {
        "STEPS_CHECK_EVENT_OUTPUTS_IS_PR": "true",
        "STEPS_DEPENDENCY_REVIEW_OUTPUTS_VULNERABLE_CHANGES": vulnerable,
        "STEPS_DEPENDENCY_REVIEW_OUTPUTS_INVALID_LICENSE_CHANGES": licenses,
        "STEPS_DEPENDENCY_REVIEW_OUTCOME": outcome,
        "VULNERABILITY_CHECK": vulnerability_check,
        "LICENSE_CHECK": license_check,
    })


class TestParseStep:
    def test_counts_what_the_review_reports(self, tmp_path):
        vulnerable = json.dumps([
            change("a", "critical", "it's \"quoted\" $(touch MARK) `touch MARK`"),
            change("b", "high"),
            change("c", "moderate"),
            change("d", "low"),
        ])
        licenses = json.dumps({
            "forbidden": [{"name": "gpl", "license": "GPL-3.0"}],
            "unresolved": [{"name": "odd", "license": "Custom"}],
            "unlicensed": [{"name": "none"}],
        })

        proc, outputs = parse(tmp_path, vulnerable, licenses, outcome="failure")

        assert proc.returncode == 0, proc.stderr
        assert outputs["critical_count"] == "1"
        assert outputs["high_count"] == "1"
        assert outputs["medium_count"] == "1"
        assert outputs["low_count"] == "1"
        assert outputs["total_count"] == "4"
        assert outputs["license_violations"] == "2"
        assert outputs["scan_status"] == "vulnerable"
        assert not (tmp_path / "MARK").exists()

    def test_nothing_reported_is_clean(self, tmp_path):
        proc, outputs = parse(tmp_path)

        assert proc.returncode == 0, proc.stderr
        assert outputs["total_count"] == "0"
        assert outputs["scan_status"] == "clean"

    @pytest.mark.parametrize(("vulnerable", "licenses"), [
        ("[{\"name\":", ""),
        ("{}", ""),
        ("", "{\"forbidden\":"),
        ("", "\"text\""),
    ])
    def test_unreadable_report_fails(self, tmp_path, vulnerable, licenses):
        proc, outputs = parse(tmp_path, vulnerable, licenses)

        assert proc.returncode != 0
        assert "scan_status" not in outputs

    @pytest.mark.parametrize(("vulnerable", "licenses"), [
        ("", "{\"forbidden\":[],\"unresolved\":[]}"),
        ("[]", ""),
    ])
    def test_failed_review_without_a_report_fails(self, tmp_path, vulnerable, licenses):
        proc, outputs = parse(tmp_path, vulnerable, licenses, outcome="failure")

        assert proc.returncode != 0
        assert "scan_status" not in outputs

    def test_check_that_is_off_needs_no_report(self, tmp_path):
        proc, _ = parse(tmp_path, "[]", "", outcome="failure", license_check="false")

        assert proc.returncode == 0, proc.stderr


class TestSeverityLimit:
    def check(self, cwd, limit, **counts):
        env = {
            f"{level.upper()}_COUNT": str(counts.get(level, 0))
            for level in ("critical", "high", "medium", "low")
        }
        proc, _ = run_step(
            "Check severity threshold", cwd, {**env, "FAIL_ON_SEVERITY": limit},
        )
        return proc.returncode

    @pytest.mark.parametrize(("limit", "level", "expected"), [
        ("critical", "critical", 1),
        ("critical", "high", 0),
        ("high", "high", 1),
        ("High", "critical", 1),
        ("medium", "medium", 1),
        ("medium", "low", 0),
        ("low", "low", 1),
    ])
    def test_limit(self, tmp_path, limit, level, expected):
        assert self.check(tmp_path, limit, **{level: 1}) == expected

    def test_unknown_limit_fails(self, tmp_path):
        assert self.check(tmp_path, "hgih") != 0

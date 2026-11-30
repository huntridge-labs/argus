"""Tests for ``scripts/ci/resolve_images.py`` and the release job's use of it (ADR-598).

The release can't run from a PR, so these pin down what it promises: it
builds nothing, it refuses to start without a successful merge build of its
own commit, and every later step reads the digests this step resolved.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml

from scripts.ci import release_images as ri
from scripts.ci import resolve_images as rs

ROOT = Path(__file__).resolve().parents[2]
RELEASE_YML = ROOT / ".github/workflows/release.yml"
REGISTRY = "ghcr.io/huntridge-labs/argus"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
OTHER = "f" * 40
AMD, ARM = "sha256:" + "a" * 64, "sha256:" + "b" * 64


def good_index() -> bytes:
    return json.dumps({"schemaVersion": 2, "manifests": [
        {"digest": AMD, "platform": {"os": "linux", "architecture": "amd64"}},
        {"digest": ARM, "platform": {"os": "linux", "architecture": "arm64"}},
    ]}).encode()


def run_payload(*runs: dict) -> dict:
    return {"workflow_runs": list(runs)}


def build_run(sha=COMMIT, status="completed", conclusion="success") -> dict:
    return {"head_sha": sha, "status": status, "conclusion": conclusion}


class FakeClock:
    """Stands in for time.monotonic and time.sleep: sleeping moves the clock."""

    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def answers(monkeypatch, *payloads):
    """Make each gh call return the next payload; the last one repeats."""
    queue = list(payloads)
    asked = []

    def fake_run(cmd):
        asked.append(cmd)
        payload = queue.pop(0) if len(queue) > 1 else queue[0]
        return json.dumps(payload).encode()

    monkeypatch.setattr(rs, "run", fake_run)
    return asked


class TestBuildState:
    @pytest.mark.parametrize("runs, state", [
        ([build_run()], "success"),
        ([build_run(conclusion="failure"), build_run()], "success"),
        ([build_run(status="queued", conclusion=None)], "running"),
        ([build_run(status="in_progress", conclusion=None)], "running"),
        ([build_run(conclusion="failure"), build_run(status="in_progress", conclusion=None)], "running"),
        ([build_run(conclusion="failure")], "failed"),
        ([build_run(conclusion="cancelled")], "failed"),
        ([], "missing"),
        ([build_run(sha=OTHER)], "missing"),
    ], ids=["ok", "one-good-among-failures", "queued", "in-progress", "rerun-after-failure",
            "failed", "cancelled", "none", "other-commit-only"])
    def test_states(self, runs, state):
        assert rs.build_state(run_payload(*runs), COMMIT) == state

    @pytest.mark.parametrize("payload", [None, [], {}, {"workflow_runs": "x"}])
    def test_a_malformed_answer_is_an_error(self, payload):
        with pytest.raises(ri.ReleaseImageError, match="workflow_runs"):
            rs.build_state(payload, COMMIT)


class TestRequireBuild:
    def test_asks_for_this_commits_runs(self, monkeypatch):
        asked = answers(monkeypatch, run_payload(build_run()))
        rs.require_build("huntridge-labs/argus", COMMIT)
        assert asked == [["gh", "api", "repos/huntridge-labs/argus/actions/workflows/build-images.yml/runs"
                                       f"?head_sha={COMMIT}&per_page=100"]]

    def test_waits_for_a_running_build_then_passes(self, monkeypatch):
        clock = FakeClock()
        running = run_payload(build_run(status="in_progress", conclusion=None))
        asked = answers(monkeypatch, running, running, run_payload(build_run()))
        rs.require_build("o/r", COMMIT, sleep=clock.sleep, clock=clock)
        assert len(asked) == 3
        assert clock.sleeps == [rs.POLL_SECONDS, rs.POLL_SECONDS]

    def test_gives_up_on_a_build_that_runs_too_long(self, monkeypatch):
        clock = FakeClock()
        answers(monkeypatch, run_payload(build_run(status="queued", conclusion=None)))
        with pytest.raises(ri.ReleaseImageError, match="still running"):
            rs.require_build("o/r", COMMIT, wait_seconds=120, sleep=clock.sleep, clock=clock)
        assert clock.now == 120

    def test_a_failed_build_fails_at_once(self, monkeypatch):
        clock = FakeClock()
        answers(monkeypatch, run_payload(build_run(conclusion="failure")))
        with pytest.raises(ri.ReleaseImageError, match="no successful build-images.yml run.*Re-run it"):
            rs.require_build("o/r", COMMIT, sleep=clock.sleep, clock=clock)
        assert clock.sleeps == []

    def test_no_run_gets_a_short_grace_then_says_what_to_do(self, monkeypatch):
        clock = FakeClock()
        answers(monkeypatch, run_payload())
        with pytest.raises(ri.ReleaseImageError, match="no successful build-images.yml run.*none started"):
            rs.require_build("o/r", COMMIT, sleep=clock.sleep, clock=clock)
        assert clock.now == rs.NOT_STARTED_GRACE_SECONDS

    def test_a_run_that_appears_during_the_grace_is_waited_for(self, monkeypatch):
        clock = FakeClock()
        answers(monkeypatch, run_payload(), run_payload(build_run(status="queued", conclusion=None)),
                run_payload(build_run()))
        rs.require_build("o/r", COMMIT, sleep=clock.sleep, clock=clock)
        assert clock.now == 2 * rs.POLL_SECONDS

    def test_non_json_answer_is_an_error(self, monkeypatch):
        monkeypatch.setattr(rs, "run", lambda cmd: b"<html>")
        with pytest.raises(ri.ReleaseImageError, match="not JSON"):
            rs.require_build("o/r", COMMIT)


class TestResolveDigests:
    def test_reads_every_images_sha_tag(self, monkeypatch):
        refs = []
        monkeypatch.setattr(rs, "fetch_raw", lambda ref: refs.append(ref) or good_index())
        digests = rs.resolve_digests(REGISTRY, COMMIT)
        assert refs == [f"{REGISTRY}/{name}:sha-0123456789ab" for name in ri.IMAGE_NAMES]
        assert digests == {name: ri.digest_of(good_index()) for name in ri.IMAGE_NAMES}

    def test_a_missing_tag_is_an_error_naming_it(self, monkeypatch):
        def fetch(ref):
            raise ri.ReleaseImageError("manifest unknown")
        monkeypatch.setattr(rs, "fetch_raw", fetch)
        with pytest.raises(ri.ReleaseImageError, match=r"scanner-bandit:sha-0123456789ab not found"):
            rs.resolve_digests(REGISTRY, COMMIT)

    def test_a_single_platform_image_is_refused(self, monkeypatch):
        single = json.dumps({"manifests": [
            {"digest": AMD, "platform": {"os": "linux", "architecture": "amd64"}}]}).encode()
        monkeypatch.setattr(rs, "fetch_raw", lambda ref: single)
        with pytest.raises(ri.ReleaseImageError, match="index platforms"):
            rs.resolve_digests(REGISTRY, COMMIT)


class TestExport:
    def test_writes_every_env_var_downstream_steps_read(self):
        digest = "sha256:" + "c" * 64
        pairs = rs.export_pairs({name: digest for name in ri.IMAGE_NAMES}, "sha-0123456789ab")
        assert pairs["BUILD_TAG"] == "sha-0123456789ab"
        assert pairs["IMAGE_NAMES"].split() == list(ri.IMAGE_NAMES)
        assert pairs["ARGUS_DIGEST_SCANNER_SUPPLY_CHAIN"] == digest
        assert pairs["SCANNER_MUMPS_DIGEST"] == digest
        assert pairs["CLI_DIGEST"] == pairs["ARGUS_DIGEST_CLI"] == digest
        assert len(pairs) == 2 + 2 * len(ri.IMAGE_NAMES)

    def test_an_injected_env_line_is_refused(self):
        digests = {name: "sha256:" + "c" * 64 for name in ri.IMAGE_NAMES}
        digests["cli"] += "\nBASH_ENV=/tmp/x"
        with pytest.raises(ri.ReleaseImageError, match="not sha256"):
            rs.export_pairs(digests, "sha-0123456789ab")


class TestMain:
    def patch(self, monkeypatch, head=COMMIT, runs=None):
        def fake_run(cmd):
            if cmd[0] == "git":
                return (head + "\n").encode()
            return json.dumps(run_payload(*(build_run() if runs is None else runs))).encode()

        monkeypatch.setattr(rs, "run", fake_run)
        monkeypatch.setattr(rs, "fetch_raw", lambda ref: good_index())

    def argv(self, commit=COMMIT):
        return ["--registry", REGISTRY, "--commit", commit, "--repo", "o/r"]

    def test_writes_github_env(self, tmp_path, monkeypatch):
        env_file = tmp_path / "env"
        monkeypatch.setenv("GITHUB_ENV", str(env_file))
        self.patch(monkeypatch, runs=[build_run()])
        assert rs.main(self.argv()) == 0
        lines = env_file.read_text().splitlines()
        assert "BUILD_TAG=sha-0123456789ab" in lines
        assert f"CLI_DIGEST={ri.digest_of(good_index())}" in lines

    def test_a_different_checkout_is_refused(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("GITHUB_ENV", str(tmp_path / "env"))
        self.patch(monkeypatch, head=OTHER, runs=[build_run()])
        assert rs.main(self.argv()) == 1
        assert "checked out" in capsys.readouterr().err
        assert not (tmp_path / "env").exists()

    def test_no_successful_build_writes_nothing(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("GITHUB_ENV", str(tmp_path / "env"))
        self.patch(monkeypatch, runs=[build_run(conclusion="failure")])
        assert rs.main(self.argv()) == 1
        assert "no successful build-images.yml run" in capsys.readouterr().err
        assert not (tmp_path / "env").exists()

    def test_wait_minutes_reaches_the_build_gate(self, tmp_path, monkeypatch):
        monkeypatch.setenv("GITHUB_ENV", str(tmp_path / "env"))
        self.patch(monkeypatch)
        seen = []
        monkeypatch.setattr(rs, "require_build", lambda repo, commit, wait: seen.append(wait))
        assert rs.main([*self.argv(), "--wait-minutes", "5"]) == 0
        assert seen == [300]

    def test_a_short_commit_is_refused(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("GITHUB_ENV", str(tmp_path / "env"))
        assert rs.main(self.argv("abc123")) == 1
        assert "full sha" in capsys.readouterr().err


# ── release.yml wiring ────────────────────────────────────────────────

def workflow() -> dict:
    return yaml.safe_load(RELEASE_YML.read_text())


def steps() -> list[dict]:
    return workflow()["jobs"]["release"]["steps"]


class TestReleaseWorkflow:
    def test_the_release_job_builds_nothing(self):
        text = RELEASE_YML.read_text()
        assert not any("buildx build" in s.get("run", "") for s in steps())
        assert "docker/build-push-action" not in text
        assert "buildOnly" not in text
        assert set(workflow()["jobs"]) == {"dry-run", "release"}

    def test_images_are_resolved_after_tests_and_before_any_sbom(self):
        names = [s.get("name", "") for s in steps()]
        resolve = names.index("Resolve merge-built images (sha tag)")
        assert names.index("Run tests") < resolve < names.index("Generate image SBOMs")
        step = steps()[resolve]
        assert step["env"]["GH_TOKEN"] == "${{ secrets.GITHUB_TOKEN }}"
        assert step["env"]["COMMIT_SHA"] == "${{ github.sha }}"
        assert "scripts.ci.resolve_images" in step["run"]
        assert "if" not in step and not step.get("continue-on-error")

    def test_the_job_can_read_workflow_runs_and_still_attest(self):
        perms = workflow()["jobs"]["release"]["permissions"]
        assert perms["actions"] == "read"
        assert perms["packages"] == "write" and perms["id-token"] == "write"
        assert perms["attestations"] == "write"

    def test_promote_re_tags_by_digest_not_by_tag(self):
        promote = next(s for s in steps() if s.get("name", "").startswith("Promote containers"))
        assert 'SRC="${IMAGE_REGISTRY}/${IMAGE}@${!DIGEST_VAR}"' in promote["run"]
        assert "BUILD_TAG" not in promote["run"]
        assert "imagetools create" in promote["run"]

    def test_push_preview_still_runs_for_every_main_push(self):
        dry = workflow()["jobs"]["dry-run"]
        assert dry["if"].startswith("(github.event_name == 'push' && "
                                    "!startsWith(github.event.head_commit.message, 'chore(release):'))")
        assert workflow()["jobs"]["release"]["if"] == (
            "github.event_name == 'workflow_dispatch' && github.event.inputs.dryRun != 'true'")

    def test_every_action_is_sha_pinned(self):
        for ref in re.findall(r"uses: (\S+)", RELEASE_YML.read_text()):
            assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", ref), ref

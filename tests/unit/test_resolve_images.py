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


class TestBuildGate:
    def test_a_successful_run_of_this_commit_passes(self):
        assert rs.has_successful_run(run_payload(build_run()), COMMIT)

    @pytest.mark.parametrize("runs", [
        [],
        [build_run(conclusion="failure")],
        [build_run(conclusion="cancelled")],
        [build_run(status="in_progress", conclusion=None)],
        [build_run(sha=OTHER)],
    ])
    def test_anything_else_does_not(self, runs):
        assert not rs.has_successful_run(run_payload(*runs), COMMIT)

    def test_one_good_run_among_failures_is_enough(self):
        assert rs.has_successful_run(run_payload(build_run(conclusion="failure"), build_run()), COMMIT)

    @pytest.mark.parametrize("payload", [None, [], {}, {"workflow_runs": "x"}])
    def test_a_malformed_answer_is_an_error(self, payload):
        with pytest.raises(ri.ReleaseImageError, match="workflow_runs"):
            rs.has_successful_run(payload, COMMIT)

    def test_require_build_asks_for_this_commits_runs(self, monkeypatch):
        asked = []
        monkeypatch.setattr(rs, "run", lambda cmd: asked.append(cmd) or json.dumps(run_payload(build_run())).encode())
        rs.require_build("huntridge-labs/argus", COMMIT)
        assert asked == [["gh", "api", "repos/huntridge-labs/argus/actions/workflows/build-images.yml/runs"
                                       f"?head_sha={COMMIT}&per_page=100"]]

    def test_no_run_says_what_to_do(self, monkeypatch):
        monkeypatch.setattr(rs, "run", lambda cmd: json.dumps(run_payload()).encode())
        with pytest.raises(ri.ReleaseImageError, match="no successful build-images.yml run"):
            rs.require_build("o/r", COMMIT)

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

"""Tests for ``scripts/ci/image_changes.py``: which images a main commit rebuilds (ADR-598)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from scripts.ci import image_changes as ic
from scripts.ci.release_images import IMAGE_NAMES, IMAGES

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = "ghcr.io/huntridge-labs/argus"
BEFORE = "fedcba9876543210fedcba9876543210fedcba98"
SHA = "0123456789abcdef0123456789abcdef01234567"


class TestCopiedPaths:
    def test_context_copies_are_listed_and_stage_copies_are_not(self):
        text = (
            "FROM alpine AS builder\n"
            "COPY --from=builder /usr/local/bin/trivy /usr/local/bin/trivy\n"
            "COPY argus/ /opt/argus/argus/\n"
            "copy --chown=1000:1000 argus.example.yml pyproject.toml /opt/argus/\n"
            "ADD data.tar.gz /srv/\n"
            "COPY \\\n  scripts/ci/x.py \\\n  /opt/\n"
        )
        assert ic.copied_paths(text) == ["argus", "argus.example.yml", "pyproject.toml",
                                         "data.tar.gz", "scripts/ci/x.py"]

    def test_cli_copies_the_sdk_and_example_config(self):
        paths = ic.copied_paths((ROOT / "docker/Dockerfile.cli").read_text())
        assert paths == ["argus", "argus.example.yml"]

    @pytest.mark.parametrize("image,dockerfile", IMAGES)
    def test_every_image_copy_source_exists(self, image, dockerfile):
        for source in ic.copied_paths((ROOT / dockerfile).read_text()):
            assert (ROOT / source).exists(), f"{image} copies missing {source}"

    @pytest.mark.parametrize("image,expected", [
        ("scanner-bandit", False), ("scanner-opengrep", False),
        ("scanner-supply-chain", False), ("cli", True), ("scanner-mumps", True),
    ])
    def test_only_images_that_copy_the_sdk_follow_it(self, image, expected):
        dockerfile = dict(IMAGES)[image]
        assert ("argus" in ic.image_inputs(dockerfile, ROOT)) is expected


class TestTouches:
    def test_exact_file_and_files_under_a_directory_match(self):
        inputs = ("docker/Dockerfile.cli", "argus")
        assert ic.touches(["argus/cli.py", "docs/x.md", "docker/Dockerfile.cli"], inputs) == [
            "argus/cli.py", "docker/Dockerfile.cli"]

    def test_a_sibling_with_the_same_prefix_does_not_match(self):
        assert ic.touches(["argus-config.schema.json", "argus.yml"], ("argus", "argus.example.yml")) == []


class TestPlan:
    def plan(self, changed, tag_exists=lambda image: True):
        return ic.plan(changed, BEFORE, tag_exists, ROOT)

    def test_sdk_change_rebuilds_the_images_that_copy_it(self):
        assert set(self.plan(["argus/core/engine.py"])) == {"cli", "scanner-mumps"}

    def test_a_dockerfile_change_rebuilds_only_that_image(self):
        assert set(self.plan(["docker/Dockerfile.bandit"])) == {"scanner-bandit"}

    def test_unrelated_change_rebuilds_nothing(self):
        assert self.plan(["docs/index.md", "tests/unit/test_x.py", "README.md"]) == {}

    @pytest.mark.parametrize("path", [".github/workflows/build-images.yml", "scripts/ci/release_images.py"])
    def test_shared_inputs_rebuild_everything(self, path):
        assert set(self.plan([path])) == set(IMAGE_NAMES)

    def test_no_usable_previous_commit_rebuilds_everything(self):
        reasons = self.plan(None)
        assert set(reasons) == set(IMAGE_NAMES)
        assert all("no usable previous commit" in why for why in reasons.values())

    def test_a_missing_previous_tag_rebuilds_that_image_even_if_unchanged(self):
        reasons = self.plan(["docs/index.md"], lambda image: image != "scanner-bandit")
        assert set(reasons) == {"scanner-bandit"}
        assert "sha-fedcba987654" in reasons["scanner-bandit"]


class TestChangedFiles:
    def git(self, repo, *args):
        return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                              capture_output=True, text=True, check=True).stdout.strip()

    @pytest.fixture
    def repo(self, tmp_path, monkeypatch):
        self.git(tmp_path, "init", "-q", "-b", "main")
        (tmp_path / "a.txt").write_text("1")
        self.git(tmp_path, "add", ".")
        self.git(tmp_path, "commit", "-qm", "one")
        (tmp_path / "a.txt").write_text("2")
        (tmp_path / "b.txt").write_text("1")
        self.git(tmp_path, "add", ".")
        self.git(tmp_path, "commit", "-qm", "two")
        monkeypatch.chdir(tmp_path)
        return tmp_path

    def test_lists_files_between_two_commits(self, repo):
        assert ic.changed_files(self.git(repo, "rev-parse", "HEAD~1"), self.git(repo, "rev-parse", "HEAD")) == [
            "a.txt", "b.txt"]

    @pytest.mark.parametrize("before", ["", "0" * 40, "abc", "e" * 40])
    def test_unusable_previous_commit_is_none(self, repo, before):
        assert ic.changed_files(before, self.git(repo, "rev-parse", "HEAD")) is None


class TestMain:
    def run_main(self, tmp_path, monkeypatch, before, changed, tag_exists=True):
        out, summary = tmp_path / "out", tmp_path / "summary"
        monkeypatch.setenv("GITHUB_OUTPUT", str(out))
        monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
        monkeypatch.setattr(ic, "changed_files", lambda b, s: changed)
        checked = []
        monkeypatch.setattr(ic, "tag_on_registry", lambda reg, image, tag: checked.append((image, tag)) or tag_exists)
        monkeypatch.chdir(ROOT)
        code = ic.main(["--registry", REGISTRY, "--sha", SHA, "--before", before])
        return code, dict(line.split("=", 1) for line in out.read_text().splitlines()), summary, checked

    def test_outputs_the_rebuild_list_in_release_order_and_the_previous_commit(self, tmp_path, monkeypatch):
        code, outputs, summary, checked = self.run_main(tmp_path, monkeypatch, BEFORE, ["argus/cli.py"])
        assert code == 0
        assert json.loads(outputs["rebuild"]) == ["cli", "scanner-mumps"]
        assert outputs["previous"] == BEFORE
        assert {tag for _, tag in checked} == {"sha-fedcba987654"}
        assert "unchanged, reuse the previous image" in summary.read_text()

    def test_no_previous_commit_rebuilds_all_and_reports_none(self, tmp_path, monkeypatch):
        code, outputs, _, checked = self.run_main(tmp_path, monkeypatch, "", None)
        assert code == 0 and not checked
        assert json.loads(outputs["rebuild"]) == list(IMAGE_NAMES)
        assert outputs["previous"] == ""

    def test_nothing_changed_gives_an_empty_list(self, tmp_path, monkeypatch):
        _, outputs, _, _ = self.run_main(tmp_path, monkeypatch, BEFORE, ["README.md"])
        assert outputs["rebuild"] == "[]" and outputs["previous"] == BEFORE

    def test_bad_commit_fails(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out"))
        assert ic.main(["--registry", REGISTRY, "--sha", "nope"]) == 1
        assert "full sha" in capsys.readouterr().err

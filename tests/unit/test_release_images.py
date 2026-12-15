"""Tests for ``scripts/ci/release_images.py`` and the Build Images workflow (ADR-598).

The workflow can't run from a PR, so these pin down what it promises: every
platform is built natively, an index holds exactly the manifests the build
jobs pushed (or the previous commit's, for a re-tag), and the build jobs
can't sign, attest or publish.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest
import yaml

from scripts.ci import image_sboms
from scripts.ci import release_images as ri

ROOT = Path(__file__).resolve().parents[2]
BUILD_YML = ROOT / ".github/workflows/build-images.yml"
REGISTRY = "ghcr.io/huntridge-labs/argus"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
PREVIOUS = "fedcba9876543210fedcba9876543210fedcba98"
AMD_IMG = "sha256:" + "a" * 64
ARM_IMG = "sha256:" + "b" * 64
ALL = json.dumps(list(ri.IMAGE_NAMES))


def digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def attestation(subject: str, fill: str) -> dict:
    return {
        "digest": "sha256:" + fill * 64,
        "annotations": {
            "vnd.docker.reference.digest": subject,
            "vnd.docker.reference.type": "attestation-manifest",
        },
        "platform": {"architecture": "unknown", "os": "unknown"},
    }


def image(arch: str, value: str) -> dict:
    return {"digest": value, "platform": {"architecture": arch, "os": "linux"}}


def raw(manifests: list[dict]) -> bytes:
    return json.dumps({"schemaVersion": 2, "manifests": manifests}).encode()


def digests_for(names, fill: str) -> dict[str, str]:
    return {name: "sha256:" + fill * 64 for name in names}


class TestImageList:
    def test_every_dockerfile_exists(self):
        for name, dockerfile in ri.IMAGES:
            assert (ROOT / dockerfile).is_file(), name

    def test_platforms_match_the_sbom_step(self):
        assert ri.PLATFORMS == image_sboms.PLATFORMS

    def test_every_image_is_pruned_by_ghcr_cleanup(self):
        prune = (ROOT / ".github/workflows/ghcr-prune.yml").read_text()
        for name in ri.IMAGE_NAMES:
            assert f"argus/{name}" in prune

    def test_sha_tag_is_twelve_chars_of_the_commit(self):
        assert ri.sha_tag(COMMIT) == "sha-0123456789ab"

    @pytest.mark.parametrize("commit", ["", "abc", "g" * 40, COMMIT + "0"])
    def test_sha_tag_needs_a_full_commit(self, commit):
        with pytest.raises(ri.ReleaseImageError, match="full sha"):
            ri.sha_tag(commit)

    def test_image_list_is_validated_and_put_in_release_order(self):
        assert ri.load_image_list('["cli", "scanner-bandit"]') == ("scanner-bandit", "cli")
        assert ri.load_image_list("[]") == ()

    @pytest.mark.parametrize("text", ['["nope"]', '["cli", "cli"]', '{"cli": 1}', "cli", ""])
    def test_bad_image_list_is_refused(self, text):
        with pytest.raises(ri.ReleaseImageError, match="images:"):
            ri.load_image_list(text)


class TestBuild:
    @pytest.mark.parametrize("target,machine", [
        ("linux/amd64", "x86_64"), ("linux/arm64", "aarch64"), ("linux/arm64", "arm64"),
    ])
    def test_native_runner_is_accepted(self, target, machine):
        ri.require_native(target, machine)

    @pytest.mark.parametrize("target,machine", [
        ("linux/arm64", "x86_64"), ("linux/amd64", "aarch64"), ("linux/amd64", "riscv64"),
    ])
    def test_emulated_build_is_refused(self, target, machine):
        with pytest.raises(ri.ReleaseImageError, match="emulated"):
            ri.require_native(target, machine)

    def test_command_pushes_one_platform_by_digest_without_cache(self, tmp_path):
        cmd = ri.build_command("cli", "docker/Dockerfile.cli", "linux/arm64", REGISTRY,
                               COMMIT, "huntridge-labs/argus", tmp_path / "m.json")
        assert cmd[cmd.index("--platform") + 1] == "linux/arm64"
        output = cmd[cmd.index("--output") + 1]
        assert output == (f"type=image,name={REGISTRY}/cli,push-by-digest=true,"
                          "name-canonical=true,push=true")
        assert "--tag" not in cmd
        assert not any("cache" in part for part in cmd)
        assert f"org.opencontainers.image.revision={COMMIT}" in cmd
        assert "org.opencontainers.image.source=https://github.com/huntridge-labs/argus" in cmd

    def run_build(self, tmp_path, monkeypatch, images, machine="x86_64", platform="linux/amd64"):
        calls = []

        def fake_run(cmd, **_):
            calls.append(cmd)
            Path(cmd[cmd.index("--metadata-file") + 1]).write_text(
                json.dumps({"containerimage.digest": AMD_IMG}))
            return type("Done", (), {"returncode": 0})()

        out = tmp_path / "out"
        monkeypatch.setenv("GITHUB_OUTPUT", str(out))
        monkeypatch.setattr(ri.host, "machine", lambda: machine)
        monkeypatch.setattr(ri.subprocess, "run", fake_run)
        code = ri.main(["build", "--platform", platform, "--images", images, "--registry", REGISTRY,
                        "--commit", COMMIT, "--repo", "huntridge-labs/argus"])
        return code, calls, out

    def test_build_writes_digests_for_every_listed_image(self, tmp_path, monkeypatch):
        code, calls, out = self.run_build(tmp_path, monkeypatch, ALL)
        assert code == 0 and len(calls) == len(ri.IMAGES)
        key, value = out.read_text().strip().split("=", 1)
        assert key == "digests" and json.loads(value) == digests_for(ri.IMAGE_NAMES, "a")

    def test_build_only_builds_the_listed_images(self, tmp_path, monkeypatch):
        code, calls, out = self.run_build(tmp_path, monkeypatch, '["cli"]')
        assert code == 0 and len(calls) == 1
        assert calls[0][calls[0].index("--file") + 1] == "docker/Dockerfile.cli"
        assert json.loads(out.read_text().split("=", 1)[1]) == {"cli": AMD_IMG}

    def test_build_on_the_wrong_runner_fails_before_building(self, tmp_path, monkeypatch):
        code, calls, out = self.run_build(tmp_path, monkeypatch, ALL, machine="x86_64",
                                          platform="linux/arm64")
        assert code == 1 and not calls and not out.exists()

    def test_build_without_a_digest_fails(self, tmp_path, monkeypatch, capsys):
        def fake_run(cmd, **_):
            Path(cmd[cmd.index("--metadata-file") + 1]).write_text("{}")
            return type("Done", (), {"returncode": 0})()

        monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out"))
        monkeypatch.setattr(ri.host, "machine", lambda: "aarch64")
        monkeypatch.setattr(ri.subprocess, "run", fake_run)
        assert ri.main(["build", "--platform", "linux/arm64", "--images", '["cli"]',
                        "--registry", REGISTRY, "--commit", COMMIT, "--repo", "r"]) == 1
        assert "not sha256" in capsys.readouterr().err
        assert not (tmp_path / "out").exists()


class TestPlatformManifest:
    def test_provenance_index_resolves_to_its_image(self):
        body = raw([image("arm64", ARM_IMG), attestation(ARM_IMG, "c")])
        assert ri.platform_manifest(body, digest(body), "linux/arm64") == ARM_IMG

    def test_plain_manifest_is_its_own_image(self):
        body = json.dumps({"schemaVersion": 2, "config": {}, "layers": []}).encode()
        assert ri.platform_manifest(body, digest(body), "linux/amd64") == digest(body)

    def test_bytes_must_match_the_pushed_digest(self):
        body = raw([image("arm64", ARM_IMG)])
        with pytest.raises(ri.ReleaseImageError, match="hash to"):
            ri.platform_manifest(body, AMD_IMG, "linux/arm64")

    @pytest.mark.parametrize("manifests", [
        [image("amd64", AMD_IMG)],
        [image("arm64", ARM_IMG), image("amd64", AMD_IMG)],
        [attestation(ARM_IMG, "c")],
    ])
    def test_source_must_hold_one_image_of_its_platform(self, manifests):
        body = raw(manifests)
        with pytest.raises(ri.ReleaseImageError, match="expected one linux/arm64"):
            ri.platform_manifest(body, digest(body), "linux/arm64")


class TestVerifyIndex:
    EXPECTED = {"linux/amd64": AMD_IMG, "linux/arm64": ARM_IMG}
    GOOD = [image("amd64", AMD_IMG), attestation(AMD_IMG, "c"),
            image("arm64", ARM_IMG), attestation(ARM_IMG, "d")]

    BAD = [
        [image("amd64", AMD_IMG)],
        [image("amd64", AMD_IMG), image("arm64", ARM_IMG), image("386", "sha256:" + "e" * 64)],
        [image("amd64", AMD_IMG), image("arm64", AMD_IMG)],
        [image("amd64", AMD_IMG), image("arm64", ARM_IMG), image("arm64", ARM_IMG)],
        [{"digest": AMD_IMG, "platform": {"os": "unknown", "architecture": "unknown"}},
         image("arm64", ARM_IMG)],
    ]

    def test_both_platforms_with_their_attestations_pass(self):
        ri.verify_index(raw(self.GOOD), self.EXPECTED)

    def test_a_retagged_index_needs_no_expected_digests(self):
        ri.verify_index(raw(self.GOOD))

    @pytest.mark.parametrize("manifests", BAD)
    def test_anything_but_exactly_both_pushed_manifests_fails(self, manifests):
        with pytest.raises(ri.ReleaseImageError, match="index platforms"):
            ri.verify_index(raw(manifests), self.EXPECTED)

    @pytest.mark.parametrize("manifests", [
        [image("amd64", AMD_IMG)],
        [image("amd64", AMD_IMG), image("arm64", ARM_IMG), image("386", "sha256:" + "e" * 64)],
        [image("amd64", AMD_IMG), image("arm64", ARM_IMG), image("arm64", ARM_IMG)],
    ])
    def test_a_retagged_index_still_needs_exactly_both_platforms(self, manifests):
        with pytest.raises(ri.ReleaseImageError, match="index platforms"):
            ri.verify_index(raw(manifests))

    def test_attestation_for_a_foreign_image_fails(self):
        body = raw([image("amd64", AMD_IMG), image("arm64", ARM_IMG),
                    attestation("sha256:" + "f" * 64, "c")])
        with pytest.raises(ri.ReleaseImageError, match="not a platform image"):
            ri.verify_index(body, self.EXPECTED)


class FakeRegistry:
    """Per-platform pushes with provenance, plus the indexes imagetools makes."""

    def __init__(self, monkeypatch, index_manifests=None):
        amd_src = raw([image("amd64", AMD_IMG), attestation(AMD_IMG, "c")])
        arm_src = raw([image("arm64", ARM_IMG), attestation(ARM_IMG, "d")])
        self.index = raw(index_manifests or TestVerifyIndex.GOOD)
        self.blobs = {digest(amd_src): amd_src, digest(arm_src): arm_src}
        self.amd, self.arm, self.index_digest = digest(amd_src), digest(arm_src), digest(self.index)
        self.created = []
        monkeypatch.setattr(ri, "fetch_raw", self.fetch)
        monkeypatch.setattr(ri, "run", self.create)

    def fetch(self, ref):
        _, _, at = ref.partition("@")
        return self.blobs[at] if at else self.index

    def create(self, cmd):
        self.created.append(cmd)
        return b""


class TestAssemble:
    def test_creates_the_tagged_index_from_both_platforms(self, monkeypatch):
        reg = FakeRegistry(monkeypatch)
        tag = ri.sha_tag(COMMIT)
        got = ri.assemble_image("cli", {"linux/amd64": reg.amd, "linux/arm64": reg.arm}, REGISTRY, tag)
        assert got == reg.index_digest
        assert reg.created == [["docker", "buildx", "imagetools", "create",
                                "--tag", f"{REGISTRY}/cli:sha-0123456789ab",
                                f"{REGISTRY}/cli@{reg.amd}", f"{REGISTRY}/cli@{reg.arm}"]]

    def test_index_missing_a_platform_fails(self, monkeypatch):
        reg = FakeRegistry(monkeypatch, [image("amd64", AMD_IMG)])
        with pytest.raises(ri.ReleaseImageError, match="index platforms"):
            ri.assemble_image("cli", {"linux/amd64": reg.amd, "linux/arm64": reg.arm}, REGISTRY, "t")

    def test_retag_points_the_new_tag_at_the_previous_one(self, monkeypatch):
        reg = FakeRegistry(monkeypatch)
        got = ri.retag_image("cli", REGISTRY, "sha-0123456789ab", "sha-fedcba987654")
        assert got == reg.index_digest
        assert reg.created == [["docker", "buildx", "imagetools", "create",
                                "--tag", f"{REGISTRY}/cli:sha-0123456789ab",
                                f"{REGISTRY}/cli:sha-fedcba987654"]]

    def test_retag_of_a_single_platform_image_fails(self, monkeypatch):
        FakeRegistry(monkeypatch, [image("amd64", AMD_IMG)])
        with pytest.raises(ri.ReleaseImageError, match="index platforms"):
            ri.retag_image("cli", REGISTRY, "sha-0123456789ab", "sha-fedcba987654")

    def assemble(self, tmp_path, monkeypatch, rebuilt, amd, arm, previous=PREVIOUS):
        reg = FakeRegistry(monkeypatch)
        out, summary = tmp_path / "out", tmp_path / "summary"
        monkeypatch.setenv("GITHUB_OUTPUT", str(out))
        monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
        code = ri.main(["assemble", "--registry", REGISTRY, "--commit", COMMIT,
                        "--previous-commit", previous, "--images", json.dumps(rebuilt),
                        "--amd64", json.dumps(amd(reg)), "--arm64", json.dumps(arm(reg))])
        return code, reg, out, summary

    def test_rebuilt_and_reused_images_all_get_the_tag(self, tmp_path, monkeypatch):
        code, reg, out, summary = self.assemble(
            tmp_path, monkeypatch, ["cli"],
            lambda r: {"cli": r.amd}, lambda r: {"cli": r.arm})
        assert code == 0
        outputs = dict(line.split("=", 1) for line in out.read_text().splitlines())
        assert json.loads(outputs["digests"]) == {n: reg.index_digest for n in ri.IMAGE_NAMES}
        assert outputs["sha_tag"] == "sha-0123456789ab"
        tags = {c[c.index("--tag") + 1] for c in reg.created}
        assert tags == {f"{REGISTRY}/{n}:sha-0123456789ab" for n in ri.IMAGE_NAMES}
        text = summary.read_text()
        assert f"| `{REGISTRY}/cli` | `{reg.index_digest}` | built |" in text
        assert text.count("| reused |") == len(ri.IMAGE_NAMES) - 1
        reused = [c for c in reg.created if f"{REGISTRY}/cli:" not in c[c.index("--tag") + 1]]
        assert all(c[-1].endswith(":sha-fedcba987654") and len(c) == 7 for c in reused)

    def test_nothing_rebuilt_retags_everything(self, tmp_path, monkeypatch):
        code, reg, _, _ = self.assemble(tmp_path, monkeypatch, [], lambda r: {}, lambda r: {})
        assert code == 0 and len(reg.created) == len(ri.IMAGE_NAMES)

    def test_everything_rebuilt_needs_no_previous_commit(self, tmp_path, monkeypatch):
        code, reg, _, _ = self.assemble(
            tmp_path, monkeypatch, list(ri.IMAGE_NAMES),
            lambda r: {n: r.amd for n in ri.IMAGE_NAMES}, lambda r: {n: r.arm for n in ri.IMAGE_NAMES},
            previous="")
        assert code == 0 and len(reg.created) == len(ri.IMAGE_NAMES)

    def test_reused_images_need_a_previous_commit(self, tmp_path, monkeypatch, capsys):
        code, reg, _, _ = self.assemble(tmp_path, monkeypatch, [], lambda r: {}, lambda r: {}, previous="")
        assert code == 1 and not reg.created
        assert "full sha" in capsys.readouterr().err

    @pytest.mark.parametrize("amd_json", [
        "", "not json", json.dumps({"scanner-bandit": AMD_IMG}),
        json.dumps({"cli": "sha256:short"}),
        json.dumps({"cli": AMD_IMG, "extra": AMD_IMG}),
    ])
    def test_bad_build_output_fails_before_touching_the_registry(self, amd_json, monkeypatch, capsys):
        monkeypatch.setattr(ri, "run", lambda cmd: pytest.fail("registry touched"))
        assert ri.main(["assemble", "--registry", REGISTRY, "--commit", COMMIT,
                        "--previous-commit", PREVIOUS, "--images", '["cli"]',
                        "--amd64", amd_json, "--arm64", json.dumps({"cli": ARM_IMG})]) == 1
        assert "linux/amd64 digests" in capsys.readouterr().err


# ── build-images.yml wiring ───────────────────────────────────────────

def workflow() -> dict:
    return yaml.safe_load(BUILD_YML.read_text())


def jobs() -> dict:
    return workflow()["jobs"]


class TestBuildWorkflow:
    def test_runs_on_main_pushes_and_by_hand_and_never_cancels(self):
        wf = workflow()
        on = wf[True]  # PyYAML reads the bare `on:` key as True
        assert on["push"] == {"branches": ["main"]}
        assert "workflow_dispatch" in on
        assert wf["concurrency"]["cancel-in-progress"] is False
        assert wf["permissions"] == {"contents": "read"}

    def test_the_release_commit_is_skipped_and_everything_hangs_off_it(self):
        assert jobs()["changes"]["if"] == "${{ !startsWith(github.event.head_commit.message, 'chore(release):') }}"
        for name in ("build-amd64", "build-arm64"):
            assert jobs()[name]["needs"] == "changes"
        assert "needs.changes.result == 'success'" in jobs()["index"]["if"]

    @pytest.mark.parametrize("job,runner,arch", [
        ("build-amd64", r"ubuntu-latest", "linux/amd64"),
        # Any Ubuntu arm runner, so Renovate's runner bumps don't need a test edit.
        ("build-arm64", r"ubuntu-[\d.]+-arm", "linux/arm64"),
    ])
    def test_each_platform_builds_on_its_own_runner(self, job, runner, arch):
        spec = jobs()[job]
        assert re.fullmatch(runner, spec["runs-on"])
        assert spec["permissions"] == {"contents": "read", "packages": "write"}
        assert spec["outputs"] == {"digests": "${{ steps.build.outputs.digests }}"}
        assert spec["if"] == "${{ needs.changes.outputs.rebuild != '[]' }}"
        build = next(s for s in spec["steps"] if s.get("id") == "build")
        assert f"--platform {arch}" in build["run"]
        assert build["env"]["IMAGES"] == "${{ needs.changes.outputs.rebuild }}"
        checkout = spec["steps"][0]
        assert checkout["with"]["ref"] == "${{ github.sha }}"
        assert checkout["with"]["persist-credentials"] is False

    def test_index_still_runs_when_no_image_was_rebuilt(self):
        spec = jobs()["index"]
        assert sorted(spec["needs"]) == ["build-amd64", "build-arm64", "changes"]
        assert "!cancelled()" in spec["if"]
        assert "contains(needs.*.result, 'failure')" in spec["if"]
        assert spec["permissions"] == {"contents": "read", "packages": "write"}
        step = spec["steps"][-1]
        assert step["env"]["AMD64_DIGESTS"] == "${{ needs.build-amd64.outputs.digests }}"
        assert step["env"]["ARM64_DIGESTS"] == "${{ needs.build-arm64.outputs.digests }}"
        assert step["env"]["PREVIOUS_SHA"] == "${{ needs.changes.outputs.previous }}"

    def test_nothing_here_can_attest_sign_or_publish(self):
        for name, spec in jobs().items():
            perms = spec.get("permissions", {})
            assert "id-token" not in perms and "attestations" not in perms, name
            assert perms.get("contents") == "read", name
        steps = [step for spec in jobs().values() for step in spec["steps"]]
        used = " ".join(f"{step.get('uses', '')} {step.get('run', '')}" for step in steps)
        assert "cosign" not in used and "attest" not in used

    def test_no_build_cache_and_every_action_sha_pinned(self):
        text = BUILD_YML.read_text()
        assert "cache-from" not in text and "cache-to" not in text and "type=gha" not in text
        for ref in re.findall(r"uses: (\S+)", text):
            assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", ref), ref

    def test_the_workflow_file_is_an_input_to_every_image(self):
        from scripts.ci import image_changes
        assert ".github/workflows/build-images.yml" in image_changes.SHARED_INPUTS

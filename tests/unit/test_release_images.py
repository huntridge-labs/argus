"""Tests for ``scripts/ci/release_images.py`` and the release build jobs (ADR-592).

The release jobs can't run from a PR, so these pin down what decides which
images get released: every platform is built natively, the index holds
exactly the manifests the build jobs pushed, and the release job only
accepts digests built from the commit it checked out.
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
RELEASE_YML = ROOT / ".github/workflows/release.yml"
REGISTRY = "ghcr.io/huntridge-labs/argus"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
AMD_IMG = "sha256:" + "a" * 64
ARM_IMG = "sha256:" + "b" * 64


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


def all_digests(fill: str) -> dict[str, str]:
    return {name: "sha256:" + fill * 64 for name in ri.IMAGE_NAMES}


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

    def test_build_writes_digests_output(self, tmp_path, monkeypatch):
        calls = []

        def fake_run(cmd, **_):
            calls.append(cmd)
            Path(cmd[cmd.index("--metadata-file") + 1]).write_text(
                json.dumps({"containerimage.digest": AMD_IMG}))
            return type("Done", (), {"returncode": 0})()

        out = tmp_path / "out"
        monkeypatch.setenv("GITHUB_OUTPUT", str(out))
        monkeypatch.setattr(ri.host, "machine", lambda: "x86_64")
        monkeypatch.setattr(ri.subprocess, "run", fake_run)
        assert ri.main(["build", "--platform", "linux/amd64", "--registry", REGISTRY,
                        "--commit", COMMIT, "--repo", "huntridge-labs/argus"]) == 0
        assert len(calls) == len(ri.IMAGES)
        key, value = out.read_text().strip().split("=", 1)
        assert key == "digests" and json.loads(value) == {n: AMD_IMG for n in ri.IMAGE_NAMES}

    def test_build_without_a_digest_fails(self, tmp_path, monkeypatch, capsys):
        def fake_run(cmd, **_):
            Path(cmd[cmd.index("--metadata-file") + 1]).write_text("{}")
            return type("Done", (), {"returncode": 0})()

        monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out"))
        monkeypatch.setattr(ri.host, "machine", lambda: "aarch64")
        monkeypatch.setattr(ri.subprocess, "run", fake_run)
        assert ri.main(["build", "--platform", "linux/arm64", "--registry", REGISTRY,
                        "--commit", COMMIT, "--repo", "r"]) == 1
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

    def test_both_platforms_with_their_attestations_pass(self):
        ri.verify_index(raw([image("amd64", AMD_IMG), attestation(AMD_IMG, "c"),
                             image("arm64", ARM_IMG), attestation(ARM_IMG, "d")]), self.EXPECTED)

    @pytest.mark.parametrize("manifests", [
        [image("amd64", AMD_IMG)],
        [image("amd64", AMD_IMG), image("arm64", ARM_IMG), image("386", "sha256:" + "e" * 64)],
        [image("amd64", AMD_IMG), image("arm64", AMD_IMG)],
        [image("amd64", AMD_IMG), image("arm64", ARM_IMG), image("arm64", ARM_IMG)],
        [{"digest": AMD_IMG, "platform": {"os": "unknown", "architecture": "unknown"}},
         image("arm64", ARM_IMG)],
    ])
    def test_anything_but_exactly_both_pushed_manifests_fails(self, manifests):
        with pytest.raises(ri.ReleaseImageError, match="index platforms"):
            ri.verify_index(raw(manifests), self.EXPECTED)

    def test_attestation_for_a_foreign_image_fails(self):
        body = raw([image("amd64", AMD_IMG), image("arm64", ARM_IMG),
                    attestation("sha256:" + "f" * 64, "c")])
        with pytest.raises(ri.ReleaseImageError, match="not a platform image"):
            ri.verify_index(body, self.EXPECTED)


class TestAssemble:
    def fake_registry(self, monkeypatch, index_manifests=None):
        """Per-platform pushes with provenance, and the index imagetools would make."""
        amd_src = raw([image("amd64", AMD_IMG), attestation(AMD_IMG, "c")])
        arm_src = raw([image("arm64", ARM_IMG), attestation(ARM_IMG, "d")])
        index = raw(index_manifests or [image("amd64", AMD_IMG), attestation(AMD_IMG, "c"),
                                        image("arm64", ARM_IMG), attestation(ARM_IMG, "d")])
        blobs = {digest(amd_src): amd_src, digest(arm_src): arm_src}
        created = []

        def fake_fetch(ref):
            name, _, at = ref.partition("@")
            return blobs[at] if at else index

        def fake_run(cmd):
            created.append(cmd)
            return b""

        monkeypatch.setattr(ri, "fetch_raw", fake_fetch)
        monkeypatch.setattr(ri, "run", fake_run)
        return digest(amd_src), digest(arm_src), digest(index), created

    def test_creates_the_tagged_index_from_both_platforms(self, monkeypatch):
        amd, arm, index, created = self.fake_registry(monkeypatch)
        tag = ri.build_tag(COMMIT, "42")
        got = ri.assemble_image("cli", {"linux/amd64": amd, "linux/arm64": arm}, REGISTRY, tag)
        assert got == index
        assert created == [["docker", "buildx", "imagetools", "create",
                            "--tag", f"{REGISTRY}/cli:build-0123456789ab-42",
                            f"{REGISTRY}/cli@{amd}", f"{REGISTRY}/cli@{arm}"]]

    def test_index_missing_a_platform_fails(self, monkeypatch):
        amd, arm, _, _ = self.fake_registry(monkeypatch, [image("amd64", AMD_IMG)])
        with pytest.raises(ri.ReleaseImageError, match="index platforms"):
            ri.assemble_image("cli", {"linux/amd64": amd, "linux/arm64": arm}, REGISTRY, "t")

    def test_outputs_index_digests_tag_and_commit(self, tmp_path, monkeypatch):
        amd, arm, index, _ = self.fake_registry(monkeypatch)
        out, summary = tmp_path / "out", tmp_path / "summary"
        monkeypatch.setenv("GITHUB_OUTPUT", str(out))
        monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
        amd_json = json.dumps({n: amd for n in ri.IMAGE_NAMES})
        arm_json = json.dumps({n: arm for n in ri.IMAGE_NAMES})
        assert ri.main(["assemble", "--registry", REGISTRY, "--commit", COMMIT,
                        "--run-id", "42", "--amd64", amd_json, "--arm64", arm_json]) == 0
        outputs = dict(line.split("=", 1) for line in out.read_text().splitlines())
        assert json.loads(outputs["digests"]) == {n: index for n in ri.IMAGE_NAMES}
        assert outputs["build_tag"] == "build-0123456789ab-42"
        assert outputs["commit"] == COMMIT
        assert "build-0123456789ab-42" in summary.read_text()

    @pytest.mark.parametrize("amd_json", [
        "", "not json", json.dumps({"cli": AMD_IMG}),
        json.dumps({**all_digests("a"), "cli": "sha256:short"}),
        json.dumps({**all_digests("a"), "extra": AMD_IMG}),
    ])
    def test_bad_build_output_fails_before_touching_the_registry(self, amd_json, monkeypatch, capsys):
        monkeypatch.setattr(ri, "run", lambda cmd: pytest.fail("registry touched"))
        assert ri.main(["assemble", "--registry", REGISTRY, "--commit", COMMIT, "--run-id", "1",
                        "--amd64", amd_json, "--arm64", json.dumps(all_digests("b"))]) == 1
        assert "linux/amd64 digests" in capsys.readouterr().err


class TestExport:
    TAG = "build-0123456789ab-42"

    def test_writes_every_env_var_downstream_steps_read(self):
        pairs = ri.export_pairs(json.dumps(all_digests("a")), self.TAG, COMMIT, COMMIT)
        assert pairs["BUILD_TAG"] == self.TAG
        assert pairs["IMAGE_NAMES"].split() == list(ri.IMAGE_NAMES)
        assert pairs["ARGUS_DIGEST_SCANNER_SUPPLY_CHAIN"] == "sha256:" + "a" * 64
        assert pairs["SCANNER_MUMPS_DIGEST"] == "sha256:" + "a" * 64
        assert len(pairs) == 2 + 2 * len(ri.IMAGE_NAMES)

    def test_digests_from_another_commit_are_refused(self):
        with pytest.raises(ri.ReleaseImageError, match="built from"):
            ri.export_pairs(json.dumps(all_digests("a")), self.TAG, COMMIT, "f" * 40)

    @pytest.mark.parametrize("tag", ["latest", "1.15.0", "build-ffffffffffff-42", "build-0123456789ab-42\nX=1"])
    def test_tag_must_be_this_commits_build_tag(self, tag):
        with pytest.raises(ri.ReleaseImageError, match="build tag"):
            ri.export_pairs(json.dumps(all_digests("a")), tag, COMMIT, COMMIT)

    def test_injected_env_line_is_refused(self):
        digests = {**all_digests("a"), "cli": "sha256:" + "a" * 64 + "\nBASH_ENV=/tmp/x"}
        with pytest.raises(ri.ReleaseImageError, match="not sha256"):
            ri.export_pairs(json.dumps(digests), self.TAG, COMMIT, COMMIT)

    def test_main_writes_github_env(self, tmp_path, monkeypatch):
        env_file = tmp_path / "env"
        monkeypatch.setenv("GITHUB_ENV", str(env_file))
        monkeypatch.setattr(ri, "run", lambda cmd: (COMMIT + "\n").encode())
        assert ri.main(["export", "--digests", json.dumps(all_digests("a")),
                        "--build-tag", self.TAG, "--commit", COMMIT]) == 0
        assert f"BUILD_TAG={self.TAG}" in env_file.read_text().splitlines()


# ── release.yml wiring ────────────────────────────────────────────────

def workflow() -> dict:
    return yaml.safe_load(RELEASE_YML.read_text())


def jobs() -> dict:
    return workflow()["jobs"]


class TestReleaseWorkflow:
    @pytest.mark.parametrize("job,runner,arch", [
        ("build-amd64", "ubuntu-latest", "linux/amd64"),
        ("build-arm64", "ubuntu-24.04-arm", "linux/arm64"),
    ])
    def test_each_platform_builds_on_its_own_runner(self, job, runner, arch):
        spec = jobs()[job]
        assert spec["runs-on"] == runner
        assert spec["permissions"] == {"contents": "read", "packages": "write"}
        assert spec["outputs"] == {"digests": "${{ steps.build.outputs.digests }}"}
        build = next(s for s in spec["steps"] if s.get("id") == "build")
        assert f"--platform {arch}" in build["run"]
        checkout = spec["steps"][0]
        assert checkout["with"]["ref"] == "${{ github.sha }}"
        assert checkout["with"]["persist-credentials"] is False

    def test_index_joins_both_builds_with_least_privilege(self):
        spec = jobs()["index"]
        assert sorted(spec["needs"]) == ["build-amd64", "build-arm64"]
        assert spec["permissions"] == {"contents": "read", "packages": "write"}
        assert set(spec["outputs"]) == {"digests", "build_tag", "commit"}
        step = next(s for s in spec["steps"] if s.get("id") == "assemble")
        assert step["env"]["AMD64_DIGESTS"] == "${{ needs.build-amd64.outputs.digests }}"
        assert step["env"]["ARM64_DIGESTS"] == "${{ needs.build-arm64.outputs.digests }}"

    def test_only_the_release_job_can_attest_sign_or_publish(self):
        for name, spec in jobs().items():
            perms = spec.get("permissions", {})
            if name != "release":
                assert "id-token" not in perms and "attestations" not in perms, name
                assert perms.get("contents") == "read", name

    def test_release_reads_the_index_outputs_before_any_sbom(self):
        spec = jobs()["release"]
        assert spec["needs"] == "index"
        names = [s.get("name", "") for s in spec["steps"]]
        load = names.index("Load image digests (build-id tag)")
        assert names.index("Run tests") < load < names.index("Generate image SBOMs")
        env = spec["steps"][load]["env"]
        assert env == {
            "DIGESTS": "${{ needs.index.outputs.digests }}",
            "BUILD_TAG": "${{ needs.index.outputs.build_tag }}",
            "BUILT_COMMIT": "${{ needs.index.outputs.commit }}",
        }
        assert not any("buildx build" in s.get("run", "") for s in spec["steps"])

    def test_build_only_never_reaches_release_or_preview(self):
        on = workflow()[True]  # PyYAML reads the bare `on:` key as True
        assert on["workflow_dispatch"]["inputs"]["buildOnly"]["default"] is False
        build_if = jobs()["build-amd64"]["if"]
        assert build_if == jobs()["build-arm64"]["if"]
        assert "github.event.inputs.buildOnly == 'true'" in build_if
        assert "github.event.inputs.buildOnly != 'true'" in jobs()["release"]["if"]
        assert "github.event.inputs.buildOnly != 'true'" in jobs()["dry-run"]["if"]

    def test_push_preview_is_unchanged(self):
        dry_if = jobs()["dry-run"]["if"]
        assert dry_if.startswith("(github.event_name == 'push' && "
                                 "!startsWith(github.event.head_commit.message, 'chore(release):'))")
        for name in ("build-amd64", "build-arm64", "release"):
            assert jobs()[name]["if"].startswith("github.event_name == 'workflow_dispatch'")

    def test_no_build_cache_and_every_action_sha_pinned(self):
        text = RELEASE_YML.read_text()
        assert "cache-from" not in text and "cache-to" not in text and "type=gha" not in text
        for ref in re.findall(r"uses: (\S+)", text):
            assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", ref), ref

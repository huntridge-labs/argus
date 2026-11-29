"""Tests for ``scripts/ci/cli_version_layer.py`` and its release step (ADR-598).

The layer is built and pushed in the release job, so these pin down what it
promises: only ``__version__`` changes, the result is the base image plus one
layer on both platforms, and every later step reads the stamped digest.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml

from scripts.ci import cli_version_layer as cl
from scripts.ci import release_images as ri

ROOT = Path(__file__).resolve().parents[2]
RELEASE_YML = ROOT / ".github/workflows/release.yml"
REGISTRY = "ghcr.io/huntridge-labs/argus"
BASE = "sha256:" + "1" * 64
NEW = "sha256:" + "2" * 64
INIT = '"""Argus."""\n\n__version__ = "1.15.1"\n__all__ = ["__version__"]\n'


class TestStamp:
    def test_only_the_version_line_changes(self):
        assert cl.stamp_init(INIT, "1.16.0") == INIT.replace("1.15.1", "1.16.0")

    @pytest.mark.parametrize("version", ["1.16.0", "2.0.0-rc.1", "1.16.0-beta.2.x"])
    def test_release_and_prerelease_versions_are_accepted(self, version):
        assert f'__version__ = "{version}"' in cl.stamp_init(INIT, version)

    @pytest.mark.parametrize("version", [
        "", "1.16", "v1.16.0", "1.16.0\n", '1.16.0"; import os', "1.16.0-", "1.16.0 -rc", "$(id)",
    ])
    def test_anything_else_is_refused(self, version):
        with pytest.raises(ri.ReleaseImageError, match="not X.Y.Z"):
            cl.stamp_init(INIT, version)

    @pytest.mark.parametrize("text", ["", "VERSION = 1\n", INIT + '__version__ = "x"\n'])
    def test_exactly_one_version_line_is_required(self, text):
        with pytest.raises(ri.ReleaseImageError, match="found"):
            cl.stamp_init(text, "1.16.0")

    def test_real_init_file_stamps(self):
        stamped = cl.stamp_init((ROOT / "argus/__init__.py").read_text(), "9.9.9")
        assert '__version__ = "9.9.9"' in stamped

    def test_context_holds_only_the_stamped_file(self, tmp_path):
        source = tmp_path / "init.py"
        source.write_text(INIT)
        cl.write_context(source, "1.16.0", tmp_path / "ctx")
        files = sorted(p.relative_to(tmp_path / "ctx").as_posix() for p in (tmp_path / "ctx").rglob("*") if p.is_file())
        assert files == ["argus/__init__.py"]
        assert '"1.16.0"' in (tmp_path / "ctx/argus/__init__.py").read_text()


class TestDockerfile:
    def test_it_is_the_base_image_plus_one_copy_and_no_run(self):
        lines = [ln.strip() for ln in (ROOT / cl.DOCKERFILE).read_text().splitlines()
                 if ln.strip() and not ln.strip().startswith("#")]
        assert lines == ["ARG BASE_IMAGE", "FROM ${BASE_IMAGE}",
                         "COPY argus/__init__.py /opt/argus/argus/__init__.py"]

    def test_the_copy_target_is_where_the_cli_image_keeps_argus(self):
        cli = (ROOT / "docker/Dockerfile.cli").read_text()
        assert "COPY argus/ /opt/argus/argus/" in cli


class TestBuildCommand:
    def test_builds_both_platforms_on_the_base_digest_and_pushes_by_digest(self, tmp_path):
        cmd = cl.build_command(REGISTRY, BASE, "1.16.0", tmp_path / "ctx", tmp_path / "m.json")
        assert cmd[cmd.index("--platform") + 1] == "linux/amd64,linux/arm64"
        assert f"BASE_IMAGE={REGISTRY}/cli@{BASE}" in cmd
        assert cmd[cmd.index("--output") + 1] == (
            f"type=image,name={REGISTRY}/cli,push-by-digest=true,name-canonical=true,push=true")
        assert "org.opencontainers.image.version=1.16.0" in cmd
        assert cmd[cmd.index("--file") + 1] == "docker/Dockerfile.cli-version"
        assert "--tag" not in cmd and not any("cache" in part for part in cmd)


def manifest(layers: list[str]) -> bytes:
    return json.dumps({"layers": [{"digest": d} for d in layers]}).encode()


def index(amd: str, arm: str) -> bytes:
    return json.dumps({"manifests": [
        {"digest": amd, "platform": {"os": "linux", "architecture": "amd64"}},
        {"digest": arm, "platform": {"os": "linux", "architecture": "arm64"}},
        {"digest": "sha256:" + "9" * 64, "platform": {"os": "unknown", "architecture": "unknown"},
         "annotations": {"vnd.docker.reference.type": "attestation-manifest",
                         "vnd.docker.reference.digest": arm}},
    ]}).encode()


def sha(fill: str) -> str:
    return "sha256:" + fill * 64


class FakeRegistry:
    def __init__(self, monkeypatch, stamped_layers_amd, stamped_layers_arm):
        self.blobs = {
            f"{REGISTRY}/cli@{BASE}": index(sha("a"), sha("b")),
            f"{REGISTRY}/cli@{NEW}": index(sha("c"), sha("d")),
            f"{REGISTRY}/cli@{sha('a')}": manifest(["l1", "l2"]),
            f"{REGISTRY}/cli@{sha('b')}": manifest(["m1", "m2"]),
            f"{REGISTRY}/cli@{sha('c')}": manifest(stamped_layers_amd),
            f"{REGISTRY}/cli@{sha('d')}": manifest(stamped_layers_arm),
        }
        monkeypatch.setattr(cl, "fetch_raw", lambda ref: self.blobs[ref])


class TestOneLayer:
    def test_base_plus_one_on_both_platforms_passes(self, monkeypatch):
        FakeRegistry(monkeypatch, ["l1", "l2", "x"], ["m1", "m2", "y"])
        cl.check_one_layer(REGISTRY, BASE, NEW)

    @pytest.mark.parametrize("amd,arm", [
        (["l1", "l2"], ["m1", "m2", "y"]),
        (["l1", "l2", "x", "z"], ["m1", "m2", "y"]),
        (["l1", "other", "x"], ["m1", "m2", "y"]),
        (["l1", "l2", "x"], ["m1", "m2", "y", "z"]),
        (["x", "l1", "l2"], ["m1", "m2", "y"]),
    ])
    def test_anything_else_fails(self, monkeypatch, amd, arm):
        FakeRegistry(monkeypatch, amd, arm)
        with pytest.raises(ri.ReleaseImageError, match="plus one layer"):
            cl.check_one_layer(REGISTRY, BASE, NEW)

    def test_a_missing_platform_fails(self, monkeypatch):
        reg = FakeRegistry(monkeypatch, ["l1", "l2", "x"], ["m1", "m2", "y"])
        only_amd = json.dumps({"manifests": [
            {"digest": sha("c"), "platform": {"os": "linux", "architecture": "amd64"}}]}).encode()
        reg.blobs[f"{REGISTRY}/cli@{NEW}"] = only_amd
        with pytest.raises(ri.ReleaseImageError, match="linux/arm64 missing"):
            cl.check_one_layer(REGISTRY, BASE, NEW)


class TestReportedVersion:
    def test_matching_version_passes(self, monkeypatch):
        monkeypatch.setattr(cl, "run", lambda cmd: b"warning\nargus 1.16.0\n")
        cl.check_reported_version("ref", "1.16.0")

    @pytest.mark.parametrize("out", [b"argus 1.15.1\n", b"", b"argus 1.16.0 extra\n"])
    def test_anything_else_fails(self, monkeypatch, out):
        monkeypatch.setattr(cl, "run", lambda cmd: out)
        with pytest.raises(ri.ReleaseImageError, match="expected 'argus 1.16.0'"):
            cl.check_reported_version("ref", "1.16.0")

    def test_runs_the_stamped_digest_with_version(self, monkeypatch):
        seen = []
        monkeypatch.setattr(cl, "run", lambda cmd: seen.append(cmd) or b"argus 1.16.0")
        cl.check_reported_version(f"{REGISTRY}/cli@{NEW}", "1.16.0")
        assert seen == [["docker", "run", "--rm", f"{REGISTRY}/cli@{NEW}", "--version"]]


class TestMain:
    def setup(self, tmp_path, monkeypatch, *, pushed=NEW, build_code=0, one_layer=True):
        init = tmp_path / "init.py"
        init.write_text(INIT)
        env, summary = tmp_path / "env", tmp_path / "summary"
        monkeypatch.setenv("GITHUB_ENV", str(env))
        monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
        built = []

        def fake_build(cmd, **_):
            built.append(cmd)
            context = Path(cmd[-1])
            built.append((context / "argus/__init__.py").read_text())
            Path(cmd[cmd.index("--metadata-file") + 1]).write_text(json.dumps({"containerimage.digest": pushed}))
            return type("Done", (), {"returncode": build_code})()

        raw = index(sha("c"), sha("d"))
        monkeypatch.setattr(cl.subprocess, "run", fake_build)
        monkeypatch.setattr(cl, "fetch_raw", lambda ref: raw)
        monkeypatch.setattr(cl, "digest_of", lambda r: NEW)
        monkeypatch.setattr(cl, "check_one_layer", lambda *a: None if one_layer else (_ for _ in ()).throw(
            ri.ReleaseImageError("linux/arm64: stamped image is not the base image plus one layer")))
        monkeypatch.setattr(cl, "run", lambda cmd: b"argus 1.16.0")
        argv = ["--registry", REGISTRY, "--base-digest", BASE, "--version", "1.16.0", "--init-file", str(init)]
        return argv, env, summary, built

    def test_exports_the_stamped_digest_for_every_later_step(self, tmp_path, monkeypatch):
        argv, env, summary, built = self.setup(tmp_path, monkeypatch)
        assert cl.main(argv) == 0
        assert env.read_text().splitlines() == [f"ARGUS_DIGEST_CLI={NEW}", f"CLI_DIGEST={NEW}"]
        assert BASE in summary.read_text() and NEW in summary.read_text()
        assert '__version__ = "1.16.0"' in built[1]

    def test_a_failed_build_exports_nothing(self, tmp_path, monkeypatch, capsys):
        argv, env, _, _ = self.setup(tmp_path, monkeypatch, build_code=1)
        assert cl.main(argv) == 1
        assert "build failed" in capsys.readouterr().err and not env.exists()

    def test_a_bad_layer_count_exports_nothing(self, tmp_path, monkeypatch, capsys):
        argv, env, _, _ = self.setup(tmp_path, monkeypatch, one_layer=False)
        assert cl.main(argv) == 1
        assert "plus one layer" in capsys.readouterr().err and not env.exists()

    def test_a_bad_digest_from_the_build_is_refused(self, tmp_path, monkeypatch, capsys):
        argv, env, _, _ = self.setup(tmp_path, monkeypatch, pushed="sha256:short")
        assert cl.main(argv) == 1
        assert "not sha256" in capsys.readouterr().err and not env.exists()

    def test_a_bad_base_digest_never_builds(self, tmp_path, monkeypatch, capsys):
        argv, env, _, built = self.setup(tmp_path, monkeypatch)
        argv[argv.index("--base-digest") + 1] = "latest"
        assert cl.main(argv) == 1
        assert not built and not env.exists()

    def test_a_bad_version_never_builds(self, tmp_path, monkeypatch):
        argv, env, _, built = self.setup(tmp_path, monkeypatch)
        argv[argv.index("--version") + 1] = "1.16.0; rm -rf /"
        assert cl.main(argv) == 1
        assert not built and not env.exists()


# ── release.yml wiring ────────────────────────────────────────────────

def steps() -> list[dict]:
    return yaml.safe_load(RELEASE_YML.read_text())["jobs"]["release"]["steps"]


def names() -> list[str]:
    return [s.get("name", "") for s in steps()]


class TestReleaseWorkflow:
    def test_the_stamp_follows_both_lookups_and_precedes_any_sbom(self):
        order = names()
        resolve = order.index("Resolve merge-built images (sha tag)")
        lookup = order.index("Work out the release version")
        stamp = order.index("Stamp the CLI image with the release version")
        assert resolve < stamp and lookup < stamp < order.index("Generate image SBOMs")
        assert stamp < next(i for i, n in enumerate(order) if n.startswith("Release ("))

    def test_lookup_runs_release_it_read_only_with_the_real_arguments(self):
        run = steps()[names().index("Work out the release version")]["run"]
        assert "--ci --release-version --hooks.before:init= --no-github.release" in run
        assert 'ARGS+=("${RELEASE_TYPE}")' in run and '--preRelease=${PRE_RELEASE_ID}' in run
        assert "pnpm exec release-it" in run
        assert r"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$" in run
        assert 'echo "NEXT_VERSION=${NEXT_VERSION}" >> "$GITHUB_ENV"' in run

    def test_stamp_runs_only_when_a_release_is_coming_and_feeds_the_cli_digest(self):
        step = steps()[names().index("Stamp the CLI image with the release version")]
        assert step["if"] == "env.NEXT_VERSION != ''"
        assert "scripts.ci.cli_version_layer" in step["run"]
        assert '--base-digest "${CLI_DIGEST}"' in step["run"] and '--version "${NEXT_VERSION}"' in step["run"]
        assert not step.get("continue-on-error")

    def test_the_cut_version_is_compared_after_release_it(self):
        run = steps()[names().index("Capture released version")]["run"]
        assert '[ "$VERSION_AFTER" != "$NEXT_VERSION" ]' in run and "::warning::" in run

    def test_signing_and_promote_use_digests_the_stamp_step_overwrote(self):
        text = RELEASE_YML.read_text()
        assert re.search(r'DIGEST_VAR="\$\{KEY\}_DIGEST"', text)
        promote = steps()[next(i for i, n in enumerate(names()) if n.startswith("Promote containers"))]
        assert '@${!DIGEST_VAR}' in promote["run"]

    def test_the_cli_dockerfile_has_no_build_time_version_stamp(self):
        cli = (ROOT / "docker/Dockerfile.cli").read_text()
        assert "ARGUS_VERSION" not in cli and "__version__" not in cli

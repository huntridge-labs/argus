"""Tests for argus.container_runtime — shared container helpers."""

import json
from unittest.mock import MagicMock, patch

import pytest

import argus.container_runtime as cr


@pytest.fixture(autouse=True)
def _reset_runtime_cache(monkeypatch):
    """Keep ``_cached_runtime`` from leaking between tests, both ways.

    The ``_only_*`` helpers below reset the global on entry but never
    restore it, so whichever ran last left ``podman``/``nerdctl``/
    ``mystery`` behind for any later test that calls ``runtime_cmd()``
    without its own reset — and that test's ``shutil.which`` stub is
    then silently ignored. It passes or fails depending on collection
    order, which is the worst kind of flake: green in CI, red on
    someone's ``-k`` run, or the reverse.

    ``monkeypatch`` restores on teardown, so this closes the write side
    as well as the read side.
    """
    monkeypatch.setattr(cr, "_cached_runtime", None)


def _only_docker(monkeypatch):
    """Make ``docker`` the sole runtime on PATH.

    Used by every pull/manifest test: the code under test resolves its
    runtime via ``shutil.which``, so the stub has to answer for docker and
    deny podman/nerdctl.

    Resets the process-level runtime cache first. Without that, a test
    that ran earlier under a different runtime leaves ``_cached_runtime``
    set and ``runtime_cmd()`` keeps returning the stale name — the stub
    here is then silently ignored, and whether a test passes depends on
    file ordering.
    """
    cr._cached_runtime = None
    monkeypatch.delenv("ARGUS_CONTAINER_RUNTIME", raising=False)
    monkeypatch.setattr(
        "shutil.which",
        lambda name: "/usr/bin/docker" if name == "docker" else None,
    )



def _only_podman(monkeypatch):
    """Make ``podman`` the sole runtime on PATH."""
    cr._cached_runtime = None
    monkeypatch.delenv("ARGUS_CONTAINER_RUNTIME", raising=False)
    monkeypatch.setattr(
        "shutil.which",
        lambda name: "/usr/bin/podman" if name == "podman" else None,
    )


def _only_nerdctl(monkeypatch):
    """Make ``nerdctl`` the sole runtime on PATH."""
    cr._cached_runtime = None
    monkeypatch.delenv("ARGUS_CONTAINER_RUNTIME", raising=False)
    monkeypatch.setattr(
        "shutil.which",
        lambda name: "/usr/bin/nerdctl" if name == "nerdctl" else None,
    )


class TestDetectRuntime:
    """Test container runtime detection."""

    def setup_method(self):
        # Reset the module-level cache between tests
        cr._cached_runtime = None

    def test_detects_docker(self, monkeypatch):
        monkeypatch.delenv("ARGUS_CONTAINER_RUNTIME", raising=False)
        _only_docker(monkeypatch)
        assert cr.detect_runtime() == "docker"

    def test_detects_podman(self, monkeypatch):
        monkeypatch.delenv("ARGUS_CONTAINER_RUNTIME", raising=False)
        monkeypatch.setattr(
            "shutil.which",
            lambda x: "/usr/bin/podman" if x == "podman" else None,
        )
        assert cr.detect_runtime() == "podman"

    def test_env_override(self, monkeypatch):
        monkeypatch.setenv("ARGUS_CONTAINER_RUNTIME", "nerdctl")
        monkeypatch.setattr("shutil.which", lambda x: f"/usr/bin/{x}")
        assert cr.detect_runtime() == "nerdctl"

    def test_none_when_nothing_available(self, monkeypatch):
        monkeypatch.delenv("ARGUS_CONTAINER_RUNTIME", raising=False)
        monkeypatch.setattr("shutil.which", lambda x: None)
        assert cr.detect_runtime() is None

    def test_is_available(self, monkeypatch):
        monkeypatch.delenv("ARGUS_CONTAINER_RUNTIME", raising=False)
        _only_docker(monkeypatch)
        assert cr.is_available() is True

    def test_runtime_cmd_defaults_to_docker(self, monkeypatch):
        monkeypatch.delenv("ARGUS_CONTAINER_RUNTIME", raising=False)
        monkeypatch.setattr("shutil.which", lambda x: None)
        assert cr.runtime_cmd() == "docker"


class TestPullImage:
    """Test image pull logic."""

    def setup_method(self):
        cr._cached_runtime = None

    @patch("argus.container_runtime.subprocess.run")
    def test_pull_always(self, mock_run, monkeypatch):
        _only_docker(monkeypatch)
        mock_run.return_value = MagicMock(returncode=0)
        assert cr.pull_image("test:latest", policy="always") is True
        # Should call pull (not just inspect)
        calls = [c[0][0] for c in mock_run.call_args_list]
        assert any("pull" in c for c in calls)

    @patch("argus.container_runtime.subprocess.run")
    def test_pull_if_not_present_found(self, mock_run, monkeypatch):
        _only_docker(monkeypatch)
        # image inspect succeeds → skip pull
        mock_run.return_value = MagicMock(returncode=0)
        assert cr.pull_image("test:latest", policy="if-not-present") is True

    @patch("argus.container_runtime.subprocess.run")
    def test_pull_never_missing(self, mock_run, monkeypatch):
        _only_docker(monkeypatch)
        mock_run.return_value = MagicMock(returncode=1)
        assert cr.pull_image("test:latest", policy="never") is False

    @patch("argus.container_runtime.subprocess.run")
    def test_pull_retries_with_the_images_own_platform(self, mock_run, monkeypatch):
        """A failed native pull retries against a platform the image publishes.

        Scanners read image layers rather than execute them, so an
        arm64-only image is perfectly scannable from an amd64 runner —
        the pull just has to name the architecture, because the daemon
        otherwise resolves the manifest against its own. The retry
        platform comes from the registry manifest, not a hardcoded
        linux/amd64 (which could never rescue an arm64-only image).
        """
        _only_docker(monkeypatch)
        monkeypatch.setattr(cr, "_native_platform", lambda: "linux/amd64")
        manifest = json.dumps([
            {"Descriptor": {"platform": {"os": "linux", "architecture": "arm64"}}},
        ])
        mock_run.side_effect = [
            MagicMock(returncode=1),                       # image inspect
            MagicMock(returncode=1, stderr="no match"),    # native pull
            MagicMock(returncode=0, stdout=manifest, stderr=""),  # manifest inspect
            MagicMock(returncode=0, stderr=""),            # pull --platform
        ]
        assert cr.pull_image("test:latest", policy="if-not-present") is True

        retry = mock_run.call_args_list[-1][0][0]
        assert "--platform" in retry
        assert retry[retry.index("--platform") + 1] == "linux/arm64"

    @patch("argus.container_runtime.subprocess.run")
    def test_pull_prefers_native_platform_when_image_publishes_it(
        self, mock_run, monkeypatch,
    ):
        """A multi-arch image retries on this host's own architecture.

        The native pull may have failed for an unrelated, transient
        reason; re-pulling the foreign variant of an image that does
        ship ours would be a silent downgrade.
        """
        _only_docker(monkeypatch)
        monkeypatch.setattr(cr, "_native_platform", lambda: "linux/amd64")
        manifest = json.dumps([
            {"Descriptor": {"platform": {"os": "linux", "architecture": "arm64"}}},
            {"Descriptor": {"platform": {"os": "linux", "architecture": "amd64"}}},
        ])
        mock_run.side_effect = [
            MagicMock(returncode=1),
            MagicMock(returncode=1, stderr="transient"),
            MagicMock(returncode=0, stdout=manifest, stderr=""),
            MagicMock(returncode=0, stderr=""),
        ]
        assert cr.pull_image("test:latest", policy="if-not-present") is True
        retry = mock_run.call_args_list[-1][0][0]
        assert retry[retry.index("--platform") + 1] == "linux/amd64"

    @patch("argus.container_runtime.subprocess.run")
    def test_pull_does_not_retry_without_platform_information(
        self, mock_run, monkeypatch,
    ):
        """A bad tag / auth failure costs one pull attempt, not two.

        The old unconditional ``--platform linux/amd64`` retry burned a
        second full pull on every permanently-failing reference.
        """
        _only_docker(monkeypatch)
        mock_run.side_effect = [
            MagicMock(returncode=1),                      # image inspect
            MagicMock(returncode=1, stderr="not found"),  # native pull
            # Docker gets exactly one manifest call: the runtime is known,
            # so there is no second form to guess at.
            MagicMock(returncode=1, stdout="", stderr="no such manifest"),
        ]
        assert cr.pull_image("test:latest", policy="if-not-present") is False
        pull_calls = [
            c[0][0] for c in mock_run.call_args_list if "pull" in c[0][0]
        ]
        assert len(pull_calls) == 1

    @patch("argus.container_runtime.subprocess.run")
    def test_explicit_platform_is_used_verbatim(self, mock_run, monkeypatch):
        """An explicit platform is honored with no fallback attempt."""
        _only_docker(monkeypatch)
        mock_run.side_effect = [
            MagicMock(returncode=1),            # image inspect
            MagicMock(returncode=0, stderr=""),  # pull --platform
        ]
        assert cr.pull_image(
            "test:latest", policy="if-not-present", platform="linux/s390x",
        ) is True
        pull = mock_run.call_args_list[-1][0][0]
        assert pull[pull.index("--platform") + 1] == "linux/s390x"

    @patch("argus.container_runtime.subprocess.run")
    def test_explicit_platform_failure_is_not_retried(self, mock_run, monkeypatch):
        """An explicit platform is the caller's stated intent.

        Falling back to a different architecture would scan something the
        caller did not ask for, so the failure is reported as-is and the
        registry manifest is never consulted.
        """
        _only_docker(monkeypatch)
        mock_run.side_effect = [
            MagicMock(returncode=1),                                # image inspect
            MagicMock(returncode=1, stderr="no matching manifest"),  # pull --platform
        ]
        assert cr.pull_image(
            "test:latest", policy="if-not-present", platform="linux/s390x",
        ) is False
        assert mock_run.call_count == 2  # no manifest inspect, no second pull


class TestDetectImagePlatforms:
    """``detect_image_platforms`` reads the registry manifest."""

    def setup_method(self):
        cr._cached_runtime = None

    def teardown_method(self):
        cr._cached_runtime = None

    @patch("argus.container_runtime.subprocess.run")
    def test_single_arch_image(self, mock_run, monkeypatch):
        _only_docker(monkeypatch)
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=json.dumps(
                {"Descriptor": {"platform": {
                    "os": "linux", "architecture": "arm", "variant": "v7",
                }}}
            ),
            stderr="",
        )
        assert cr.detect_image_platforms("armv7/app:1") == ["linux/arm/v7"]

    @patch("argus.container_runtime.subprocess.run")
    def test_attestation_entries_are_skipped(self, mock_run, monkeypatch):
        """buildx provenance entries are unknown/unknown and unpullable."""
        _only_docker(monkeypatch)
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=json.dumps([
                {"Descriptor": {"platform": {"os": "linux", "architecture": "amd64"}}},
                {"Descriptor": {"platform": {
                    "os": "unknown", "architecture": "unknown",
                }}},
            ]),
            stderr="",
        )
        assert cr.detect_image_platforms("app:1") == ["linux/amd64"]

    @patch("argus.container_runtime.subprocess.run")
    def test_unreadable_manifest_returns_empty(self, mock_run, monkeypatch):
        """No information is not the same as no platforms."""
        _only_docker(monkeypatch)
        mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="denied")
        assert cr.detect_image_platforms("private/app:1") == []

    @patch("argus.container_runtime.subprocess.run")
    def test_non_mapping_entries_are_skipped(self, mock_run, monkeypatch):
        """A malformed manifest must not crash the pull path.

        detect_image_platforms runs on the failure path of a pull, so an
        exception here would replace a useful "pull failed" diagnostic with
        a traceback.
        """
        _only_docker(monkeypatch)
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=json.dumps([
                "not-a-mapping",
                {"Descriptor": {"platform": {"os": "linux", "architecture": "arm64"}}},
            ]),
            stderr="",
        )
        assert cr.detect_image_platforms("app:1") == ["linux/arm64"]

    @patch("argus.container_runtime.subprocess.run")
    def test_entries_missing_os_or_arch_are_skipped(self, mock_run, monkeypatch):
        """Half a platform is not a pullable target."""
        _only_docker(monkeypatch)
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=json.dumps([
                {"Descriptor": {"platform": {"os": "linux"}}},
                {"Descriptor": {"platform": {"architecture": "arm64"}}},
                {"Descriptor": {}},
                {"Descriptor": {"platform": {"os": "linux", "architecture": "s390x"}}},
            ]),
            stderr="",
        )
        assert cr.detect_image_platforms("app:1") == ["linux/s390x"]

    @patch("argus.container_runtime.subprocess.run")
    def test_unparsable_manifest_returns_empty(self, mock_run, monkeypatch):
        _only_docker(monkeypatch)
        mock_run.return_value = MagicMock(returncode=0, stdout="not json", stderr="")
        assert cr.detect_image_platforms("app:1") == []

    @patch("argus.container_runtime.subprocess.run")
    def test_pinned_ref_is_read_by_digest_alone(self, mock_run, monkeypatch):
        """A moved tag must not hide the platforms of a still-valid pin.

        ``docker manifest inspect repo:tag@digest`` fetches by tag and
        then verifies the digest, so it fails once upstream re-pushes
        the tag (ghcr.io/zaproxy/zaproxy:2.17.0, three times in 2026).
        """
        _only_docker(monkeypatch)
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=json.dumps(
                {"Descriptor": {"platform": {"os": "linux", "architecture": "amd64"}}}
            ),
            stderr="",
        )
        cr.detect_image_platforms("ghcr.io/zaproxy/zaproxy:2.17.0@sha256:abc")
        assert mock_run.call_args.args[0][-1] == "ghcr.io/zaproxy/zaproxy@sha256:abc"


class TestManifestRef:
    """``manifest_ref`` drops the tag from a digest-pinned image ref."""

    @pytest.mark.parametrize(("image", "expected"), [
        ("ghcr.io/zaproxy/zaproxy:2.17.0@sha256:abc", "ghcr.io/zaproxy/zaproxy@sha256:abc"),
        ("localhost:5000/app:1@sha256:abc", "localhost:5000/app@sha256:abc"),
        ("app@sha256:abc", "app@sha256:abc"),
        ("app:1", "app:1"),
        ("localhost:5000/app", "localhost:5000/app"),
    ])
    def test_manifest_ref(self, image, expected):
        assert cr.manifest_ref(image) == expected


class TestRunContainer:
    """``run_container`` builds the argv for a one-shot container run.

    The function was untouched by this branch but had no coverage at all,
    so annotating its subprocess call pulled uncovered lines into the diff.
    Argv order matters: every flag has to precede the image, and the
    command args have to follow it, or the runtime parses them as flags to
    itself rather than to the container.
    """

    def setup_method(self):
        cr._cached_runtime = None

    def teardown_method(self):
        cr._cached_runtime = None

    @patch("argus.container_runtime.subprocess.run")
    def test_minimal_invocation(self, mock_run, monkeypatch):
        _only_docker(monkeypatch)
        mock_run.return_value = MagicMock(returncode=0)
        cr.run_container("alpine:3.18", ["echo", "hi"])
        assert mock_run.call_args[0][0] == [
            "docker", "run", "--rm", "alpine:3.18", "echo", "hi",
        ]

    @patch("argus.container_runtime.subprocess.run")
    def test_network_volumes_and_entrypoint_precede_the_image(
        self, mock_run, monkeypatch,
    ):
        _only_docker(monkeypatch)
        mock_run.return_value = MagicMock(returncode=0)
        cr.run_container(
            "scanner:1",
            ["--json"],
            volumes={"/host/out": "/output", "/host/in": "/input"},
            network="argus-net",
            entrypoint="/bin/scan",
        )
        cmd = mock_run.call_args[0][0]

        assert cmd[:3] == ["docker", "run", "--rm"]
        assert "--network" in cmd
        assert cmd[cmd.index("--network") + 1] == "argus-net"
        assert cmd[cmd.index("--entrypoint") + 1] == "/bin/scan"
        assert "-v" in cmd
        assert "/host/out:/output" in cmd
        assert "/host/in:/input" in cmd

        # Every flag before the image; the container's own args after it.
        image_at = cmd.index("scanner:1")
        for flag in ("--network", "--entrypoint", "-v"):
            assert cmd.index(flag) < image_at
        assert cmd[image_at + 1:] == ["--json"]

    @patch("argus.container_runtime.subprocess.run")
    def test_timeout_is_forwarded(self, mock_run, monkeypatch):
        _only_docker(monkeypatch)
        mock_run.return_value = MagicMock(returncode=0)
        cr.run_container("alpine:3.18", [], timeout=30)
        assert mock_run.call_args[1]["timeout"] == 30

    @patch("argus.container_runtime.subprocess.run")
    def test_no_volumes_means_no_v_flag(self, mock_run, monkeypatch):
        """``volumes=None`` must not emit a stray ``-v``."""
        _only_docker(monkeypatch)
        mock_run.return_value = MagicMock(returncode=0)
        cr.run_container("alpine:3.18", [], volumes=None)
        assert "-v" not in mock_run.call_args[0][0]

    @patch("argus.container_runtime.subprocess.run")
    def test_result_is_returned_to_the_caller(self, mock_run, monkeypatch):
        _only_docker(monkeypatch)
        sentinel = MagicMock(returncode=7, stdout="out")
        mock_run.return_value = sentinel
        assert cr.run_container("alpine:3.18", []) is sentinel

    @patch("argus.container_runtime.subprocess.run")
    def test_honors_the_detected_runtime(self, mock_run, monkeypatch):
        """argv[0] follows runtime detection, not a hardcoded docker."""
        monkeypatch.setattr(
            "shutil.which",
            lambda name: "/usr/bin/podman" if name == "podman" else None,
        )
        mock_run.return_value = MagicMock(returncode=0)
        cr.run_container("alpine:3.18", [])
        assert mock_run.call_args[0][0][0] == "podman"


class TestNativePlatform:
    """``_native_platform`` maps the host arch to a container platform string.

    Tested directly rather than through ``pull_image``: the two tests that
    reach the retry branch stub this function out, so without these the
    real mapping is never executed. It only looked covered locally because
    ``docker manifest inspect`` talks to the registry rather than the
    daemon, so a network-dependent path in the wider suite happened to run
    it on one machine and not in CI.
    """

    @pytest.mark.parametrize("machine,expected", [
        ("x86_64", "linux/amd64"),
        ("AMD64", "linux/amd64"),     # uname on Windows hosts
        ("amd64", "linux/amd64"),
        ("aarch64", "linux/arm64"),   # uname on Linux arm64
        ("arm64", "linux/arm64"),     # uname on Apple silicon
        ("ARM64", "linux/arm64"),
    ])
    def test_known_architectures_normalise(self, machine, expected, monkeypatch):
        monkeypatch.setattr("platform.machine", lambda: machine)
        assert cr._native_platform() == expected

    def test_unknown_architecture_passes_through(self, monkeypatch):
        """An unmapped arch is still a usable platform string.

        s390x and ppc64le already use the name Docker expects, so passing
        them through beats guessing or raising — the value is only ever
        compared against what the registry manifest reported.
        """
        monkeypatch.setattr("platform.machine", lambda: "s390x")
        assert cr._native_platform() == "linux/s390x"

    def test_os_component_is_always_linux(self, monkeypatch):
        """Container images are Linux images even on macOS/Windows hosts.

        Docker Desktop runs a Linux VM, so keying the OS component off the
        host OS would produce a platform no registry publishes.
        """
        monkeypatch.setattr("platform.machine", lambda: "arm64")
        monkeypatch.setattr("platform.system", lambda: "Darwin")
        assert cr._native_platform().startswith("linux/")


# =====================================================================
# PR #427 review follow-ups
# =====================================================================

class TestManifestParsingAcrossRuntimes:
    """``detect_image_platforms`` must not be Docker-only.

    It parsed Docker's ``Descriptor.platform`` shape exclusively, so under
    Podman (an OCI index under ``manifests``, and no ``--verbose`` flag)
    or nerdctl (no ``manifest inspect`` at all) it returned ``[]`` and the
    foreign-architecture retry never fired — while the config reference
    told users this "normally needs no configuration".
    """

    @patch("argus.container_runtime.subprocess.run")
    def test_docker_verbose_shape(self, mock_run, monkeypatch):
        _only_docker(monkeypatch)
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=json.dumps([
                {"Descriptor": {"platform": {
                    "os": "linux", "architecture": "arm64", "variant": "v8",
                }}},
            ]),
            stderr="",
        )
        assert cr.detect_image_platforms("app:1") == ["linux/arm64/v8"]
        assert mock_run.call_count == 1
        assert "--verbose" in mock_run.call_args[0][0]

    @patch("argus.container_runtime.subprocess.run")
    def test_podman_oci_index_shape(self, mock_run, monkeypatch):
        """Podman rejects --verbose and nests platforms under `manifests`."""
        _only_podman(monkeypatch)
        oci_index = json.dumps({
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {"platform": {"os": "linux", "architecture": "amd64"}},
                {"platform": {"os": "linux", "architecture": "arm64",
                              "variant": "v8"}},
                {"platform": {"os": "unknown", "architecture": "unknown"}},
            ],
        })
        mock_run.return_value = MagicMock(
            returncode=0, stdout=oci_index, stderr="",
        )
        assert cr.detect_image_platforms("app:1") == [
            "linux/amd64", "linux/arm64/v8",
        ]
        # One call, and without the flag podman would reject.
        assert mock_run.call_count == 1
        assert "--verbose" not in mock_run.call_args[0][0]

    @patch("argus.container_runtime.subprocess.run")
    def test_nerdctl_is_not_probed_at_all(self, mock_run, monkeypatch):
        """nerdctl has no `manifest inspect`, so asking is pure waste.

        This runs after every failed pull; a guaranteed-failing subprocess
        there is exactly the cost ADR-038 set out to remove.
        """
        _only_nerdctl(monkeypatch)
        assert cr.detect_image_platforms("app:1") == []
        assert mock_run.call_count == 0

    @patch("argus.container_runtime.subprocess.run")
    def test_unknown_runtime_tries_both_forms(self, mock_run, monkeypatch):
        """ARGUS_CONTAINER_RUNTIME can name anything on PATH."""
        cr._cached_runtime = None
        monkeypatch.setenv("ARGUS_CONTAINER_RUNTIME", "mystery")
        monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/mystery")
        mock_run.side_effect = [
            MagicMock(returncode=1, stdout="", stderr="unknown flag"),
            MagicMock(returncode=1, stdout="", stderr="unknown subcommand"),
        ]
        assert cr.detect_image_platforms("app:1") == []
        assert mock_run.call_count == 2

    @patch("argus.container_runtime.subprocess.run")
    def test_manifest_read_is_bounded_by_a_timeout(self, mock_run, monkeypatch):
        """A blackholed registry must not hang the CLI forever.

        This runs after every failed pull and there is no job-level
        timeout in local use, so an unbounded wait meant `argus scan
        container` simply never returned.
        """
        import subprocess as _sp
        _only_docker(monkeypatch)
        mock_run.side_effect = _sp.TimeoutExpired(cmd="docker", timeout=60)
        assert cr.detect_image_platforms("app:1") == []
        assert mock_run.call_args[1]["timeout"] == cr._MANIFEST_TIMEOUT


class TestCachedImageRespectsPlatform:
    """``if-not-present`` must not serve a cached copy of the wrong arch.

    The ``image inspect`` short-circuit never checked the cached copy's
    architecture, so an explicit platform was silently ignored whenever
    any variant of the ref was already local — and the exposure/services
    sub-scanners then reported ports and units from the wrong image.
    """

    @patch("argus.container_runtime.subprocess.run")
    def test_mismatched_cache_is_repulled(self, mock_run, monkeypatch):
        _only_docker(monkeypatch)
        mock_run.side_effect = [
            MagicMock(returncode=0),                          # image inspect: hit
            MagicMock(returncode=0, stdout="linux/amd64\n", stderr=""),  # cached arch
            MagicMock(returncode=0, stderr=""),               # pull --platform
        ]
        assert cr.pull_image(
            "app:1", policy="if-not-present", platform="linux/arm64",
        ) is True
        pull = mock_run.call_args_list[-1][0][0]
        assert "pull" in pull
        assert pull[pull.index("--platform") + 1] == "linux/arm64"

    @patch("argus.container_runtime.subprocess.run")
    def test_matching_cache_short_circuits(self, mock_run, monkeypatch):
        """A variant suffix must not defeat the match."""
        _only_docker(monkeypatch)
        mock_run.side_effect = [
            MagicMock(returncode=0),                                      # inspect
            MagicMock(returncode=0, stdout="linux/arm64\n", stderr=""),   # cached arch
        ]
        assert cr.pull_image(
            "app:1", policy="if-not-present", platform="linux/arm64/v8",
        ) is True
        assert mock_run.call_count == 2  # no pull

    @patch("argus.container_runtime.subprocess.run")
    def test_cache_hit_without_explicit_platform_is_unchanged(
        self, mock_run, monkeypatch,
    ):
        _only_docker(monkeypatch)
        mock_run.side_effect = [MagicMock(returncode=0)]
        assert cr.pull_image("app:1", policy="if-not-present") is True
        assert mock_run.call_count == 1  # no extra arch probe

    @patch("argus.container_runtime.subprocess.run")
    def test_unpullable_ref_falls_back_to_the_cached_variant(
        self, mock_run, monkeypatch, caplog,
    ):
        """A locally-built image must survive an explicit platform.

        ``docker build`` on an arm64 Mac with ``containers.platform:
        linux/amd64`` produces a cache hit of the wrong arch for a ref
        that was never pushed. Re-pulling it can only fail, and
        returning False there turns a working scan into "could not
        pull or locate image". The mismatch rule exists to stop a
        *silent* substitution, so the fallback is loud.
        """
        _only_docker(monkeypatch)
        mock_run.side_effect = [
            MagicMock(returncode=0),                                     # inspect: hit
            MagicMock(returncode=0, stdout="linux/arm64\n", stderr=""),  # cached arch
            MagicMock(                                                   # pull fails
                returncode=1, stderr="pull access denied for myapp",
            ),
        ]
        with caplog.at_level("WARNING"):
            assert cr.pull_image(
                "myapp:local", policy="if-not-present",
                platform="linux/amd64",
            ) is True
        assert "falling back" in caplog.text
        assert "linux/arm64" in caplog.text

    @patch("argus.container_runtime.subprocess.run")
    def test_no_cache_hit_still_fails_on_pull_error(
        self, mock_run, monkeypatch,
    ):
        """The fallback needs a local copy — it does not invent one."""
        _only_docker(monkeypatch)
        mock_run.side_effect = [
            MagicMock(returncode=1),                       # inspect: miss
            MagicMock(returncode=1, stderr="not found"),   # pull fails
        ]
        assert cr.pull_image(
            "app:1", policy="if-not-present", platform="linux/amd64",
        ) is False


class TestNativePreferenceIgnoresVariant:
    """``_native_platform`` never emits a variant, so equality missed.

    An arm64 host facing ``["linux/amd64", "linux/arm64/v8"]`` — the shape
    most multi-arch images publish — fell through to ``candidates[0]`` and
    pulled amd64, the exact opposite of "prefer this host's architecture".
    """

    def test_os_arch_drops_the_variant(self):
        assert cr._os_arch("linux/arm64/v8") == "linux/arm64"
        assert cr._os_arch("linux/amd64") == "linux/amd64"

    @patch("argus.container_runtime.subprocess.run")
    def test_variant_suffixed_native_platform_is_preferred(
        self, mock_run, monkeypatch,
    ):
        _only_docker(monkeypatch)
        monkeypatch.setattr(cr, "_native_platform", lambda: "linux/arm64")
        manifest = json.dumps({"manifests": [
            {"platform": {"os": "linux", "architecture": "amd64"}},
            {"platform": {"os": "linux", "architecture": "arm64",
                          "variant": "v8"}},
        ]})
        mock_run.side_effect = [
            MagicMock(returncode=1),                       # image inspect
            MagicMock(returncode=1, stderr="transient"),   # native pull
            MagicMock(returncode=0, stdout=manifest, stderr=""),  # manifest
            MagicMock(returncode=0, stderr=""),            # retry pull
        ]
        assert cr.pull_image("app:1", policy="if-not-present") is True
        retry = mock_run.call_args_list[-1][0][0]
        assert retry[retry.index("--platform") + 1] == "linux/arm64/v8"


class TestManifestProbeFailureModes:
    """The probe must degrade to "no information", never raise."""

    @patch("argus.container_runtime.subprocess.run")
    def test_oserror_is_no_information(self, mock_run, monkeypatch):
        """A runtime binary that vanishes between which() and run()."""
        _only_docker(monkeypatch)
        mock_run.side_effect = OSError("binary disappeared")
        assert cr.detect_image_platforms("app:1") == []

    @patch("argus.container_runtime.subprocess.run")
    def test_unparsable_payload_is_no_information(self, mock_run, monkeypatch):
        _only_docker(monkeypatch)
        mock_run.return_value = MagicMock(
            returncode=0, stdout="not json at all", stderr="",
        )
        assert cr.detect_image_platforms("app:1") == []

    @patch("argus.container_runtime.subprocess.run")
    def test_non_dict_entries_are_skipped(self, mock_run, monkeypatch):
        _only_docker(monkeypatch)
        mock_run.return_value = MagicMock(
            returncode=0, stdout=json.dumps(["nonsense", 42, None]), stderr="",
        )
        assert cr.detect_image_platforms("app:1") == []


class TestLocalImageArchProbe:
    """``_local_image_os_arch`` backs the cache-hit architecture check."""

    @patch("argus.container_runtime.subprocess.run")
    def test_reads_os_and_architecture(self, mock_run, monkeypatch):
        _only_docker(monkeypatch)
        mock_run.return_value = MagicMock(
            returncode=0, stdout="linux/arm64\n", stderr="",
        )
        assert cr._local_image_os_arch("app:1") == "linux/arm64"

    @patch("argus.container_runtime.subprocess.run")
    def test_inspect_failure_is_unknown(self, mock_run, monkeypatch):
        _only_docker(monkeypatch)
        mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="no such image")
        assert cr._local_image_os_arch("app:1") is None

    @patch("argus.container_runtime.subprocess.run")
    def test_timeout_is_unknown(self, mock_run, monkeypatch):
        """Unknown must mean "don't second-guess the cache", not a crash."""
        import subprocess as _sp
        _only_docker(monkeypatch)
        mock_run.side_effect = _sp.TimeoutExpired(cmd="docker", timeout=60)
        assert cr._local_image_os_arch("app:1") is None

    @patch("argus.container_runtime.subprocess.run")
    def test_empty_output_is_unknown(self, mock_run, monkeypatch):
        _only_docker(monkeypatch)
        mock_run.return_value = MagicMock(returncode=0, stdout="  \n", stderr="")
        assert cr._local_image_os_arch("app:1") is None

    @patch("argus.container_runtime.subprocess.run")
    def test_unknown_cached_arch_keeps_the_cache_hit(self, mock_run, monkeypatch):
        """If we cannot tell, do not throw away a usable cached image."""
        _only_docker(monkeypatch)
        mock_run.side_effect = [
            MagicMock(returncode=0),                                  # inspect: hit
            MagicMock(returncode=1, stdout="", stderr="cannot read"),  # arch: unknown
        ]
        assert cr.pull_image(
            "app:1", policy="if-not-present", platform="linux/arm64",
        ) is True
        assert mock_run.call_count == 2  # no pull


class TestRuntimeState:
    def test_absent_without_a_cli(self, monkeypatch):
        monkeypatch.delenv("ARGUS_CONTAINER_RUNTIME", raising=False)
        monkeypatch.setattr("shutil.which", lambda name: None)
        assert cr.runtime_state() == "absent"

    @pytest.mark.parametrize("returncode,expected", [(0, "running"), (1, "stopped")])
    def test_asks_the_runtime_that_scans_would_use(self, monkeypatch, returncode, expected):
        _only_podman(monkeypatch)
        run = MagicMock(return_value=MagicMock(returncode=returncode))
        monkeypatch.setattr(cr.subprocess, "run", run)

        assert cr.runtime_state() == expected
        assert run.call_args.args[0] == ["podman", "info"]

    def test_a_hung_daemon_counts_as_stopped(self, monkeypatch):
        _only_docker(monkeypatch)
        monkeypatch.setattr(cr.subprocess, "run", MagicMock(
            side_effect=cr.subprocess.TimeoutExpired("docker", 5),
        ))
        assert cr.runtime_state() == "stopped"

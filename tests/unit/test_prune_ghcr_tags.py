"""Tests for ``scripts/ci/prune_ghcr_tags.py``.

Regression locks for two defects that broke the nightly GHCR Cleanup job:

1. A ``DELETE`` returning HTTP 404 aborted the entire sweep. Deleting a
   manifest-list parent cascades to dependent versions, so a version
   enumerated at the start of the run can already be gone by the time the
   loop reaches it — an outcome that is indistinguishable from success and
   must not raise.

2. Cosign artifacts are tagged ``sha256-<subject digest>``, which matches
   neither ``latest`` nor semver, so every signature and attestation older
   than ``--keep-days`` was pruned — including the ones proving the
   provenance of live releases. Pulling such a release then fails
   ``cosign verify``.
"""

from __future__ import annotations

import base64
import io
import json
import subprocess
import urllib.error

import pytest

from scripts.ci import prune_ghcr_tags as prune


# --------------------------------------------------------------------- #
# Fixtures                                                              #
# --------------------------------------------------------------------- #

DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64


def _version(
    version_id: int,
    tags: list[str],
    created: str = "2020-01-01T00:00:00Z",
    name: str = DIGEST_A,
) -> dict:
    """Build one entry shaped like the GHCR package-versions API."""
    return {
        "id": version_id,
        "name": name,
        "created_at": created,
        "metadata": {"container": {"tags": tags}},
    }


class _FakeProc:
    def __init__(self, returncode: int, stdout: str = "", stderr: str = ""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


# --------------------------------------------------------------------- #
# gh_delete — 404 tolerance                                             #
# --------------------------------------------------------------------- #


class TestGhDeleteTolerates404:
    def test_successful_delete_reports_true(self, monkeypatch):
        monkeypatch.setattr(
            subprocess, "run", lambda *a, **k: _FakeProc(0)
        )
        assert prune.gh_delete("orgs/o/packages/container/p/versions/1") is True

    def test_404_is_treated_as_already_deleted(self, monkeypatch):
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda *a, **k: _FakeProc(
                1,
                stdout='{"message":"Package not found.","status":"404"}',
                stderr="gh: Package not found. (HTTP 404)",
            ),
        )
        assert prune.gh_delete("orgs/o/packages/container/p/versions/1") is False

    def test_other_errors_still_raise(self, monkeypatch):
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda *a, **k: _FakeProc(
                1, stderr="gh: Bad credentials (HTTP 401)"
            ),
        )
        with pytest.raises(RuntimeError, match="DELETE failed"):
            prune.gh_delete("orgs/o/packages/container/p/versions/1")

    def test_sweep_continues_past_a_404(self, monkeypatch):
        """The original bug: one 404 aborted every remaining deletion."""
        calls: list[str] = []

        def fake_run(cmd, *a, **k):
            path = cmd[-1]
            calls.append(path)
            if path.endswith("/2"):
                return _FakeProc(1, stderr="gh: Package not found. (HTTP 404)")
            return _FakeProc(0)

        monkeypatch.setattr(subprocess, "run", fake_run)
        monkeypatch.setattr(
            prune,
            "gh_json",
            lambda args: [
                _version(1, ["build-aaa"]),
                _version(2, ["build-bbb"]),
                _version(3, ["build-ccc"]),
            ],
        )

        deleted = prune.prune("org", "argus/cli", keep_days=14, dry_run=False)

        assert deleted == 3
        assert [c.rsplit("/", 1)[-1] for c in calls] == ["1", "2", "3"]


# --------------------------------------------------------------------- #
# cosign artifact protection                                            #
# --------------------------------------------------------------------- #


class TestCosignSubject:
    @pytest.mark.parametrize(
        "tag",
        [
            "sha256-" + "a" * 64,
            "sha256-" + "a" * 64 + ".sig",
            "sha256-" + "a" * 64 + ".att",
            "sha256-" + "a" * 64 + ".sbom",
        ],
    )
    def test_recognises_cosign_tag_forms(self, tag):
        assert prune.cosign_subject([tag]) == DIGEST_A

    @pytest.mark.parametrize(
        "tag", ["latest", "1.11.0", "build-abc123", "main-abc123", "pr-42"]
    )
    def test_ignores_ordinary_tags(self, tag):
        assert prune.cosign_subject([tag]) is None


class TestCosignArtifactsSurviveWithTheirSubject:
    def test_signature_for_released_image_is_kept(self, monkeypatch):
        """A release tag is kept forever, so its signature must be too."""
        deleted_paths: list[str] = []
        monkeypatch.setattr(
            prune,
            "gh_delete",
            lambda path: deleted_paths.append(path) or True,
        )
        monkeypatch.setattr(
            prune,
            "gh_json",
            lambda args: [
                # Released image — kept by the semver rule.
                _version(10, ["1.11.0"], name=DIGEST_A),
                # Its cosign signature, well past the cutoff.
                _version(
                    11,
                    ["sha256-" + "a" * 64],
                    created="2020-01-01T00:00:00Z",
                    name=DIGEST_B,
                ),
            ],
        )

        deleted = prune.prune("org", "argus/cli", keep_days=14, dry_run=False)

        assert deleted == 0
        assert deleted_paths == []

    def test_signature_for_pruned_image_is_deleted(self, monkeypatch):
        """Signatures of throwaway build tags should not accumulate."""
        deleted_ids: list[str] = []
        monkeypatch.setattr(
            prune,
            "gh_delete",
            lambda path: deleted_ids.append(path.rsplit("/", 1)[-1]) or True,
        )
        monkeypatch.setattr(
            prune,
            "gh_json",
            lambda args: [
                # Stale build tag — pruned.
                _version(20, ["build-abc123"], name=DIGEST_A),
                # Its signature — subject is going away, so this goes too.
                _version(21, ["sha256-" + "a" * 64], name=DIGEST_B),
            ],
        )

        deleted = prune.prune("org", "argus/cli", keep_days=14, dry_run=False)

        assert deleted == 2
        assert sorted(deleted_ids) == ["20", "21"]

    def test_signature_for_recent_image_is_kept(self, monkeypatch):
        """Subject inside the keep window counts as surviving."""
        monkeypatch.setattr(
            prune,
            "gh_delete",
            lambda path: pytest.fail(f"unexpected delete: {path}"),
        )
        recent = (
            __import__("datetime")
            .datetime.now(__import__("datetime").timezone.utc)
            .strftime("%Y-%m-%dT%H:%M:%SZ")
        )
        monkeypatch.setattr(
            prune,
            "gh_json",
            lambda args: [
                _version(30, ["build-fresh"], created=recent, name=DIGEST_A),
                _version(31, ["sha256-" + "a" * 64], name=DIGEST_B),
            ],
        )

        assert prune.prune("org", "argus/cli", 14, dry_run=False) == 0


# --------------------------------------------------------------------- #
# existing keep rules still hold                                        #
# --------------------------------------------------------------------- #


class TestKeepRules:
    @pytest.mark.parametrize(
        "tags",
        [
            ["latest"],
            ["1.0.0"],
            ["1.0.0-rc.1"],
            ["1.0.0-beta.2"],
            ["sha-0123456789ab", "1.0.0"],  # merge build, later released
            ["sha-0123456789ab", "latest"],
        ],
    )
    def test_keepers(self, tags):
        assert prune.is_keeper(tags) is True

    @pytest.mark.parametrize(
        "tags",
        [
            ["build-abc"],
            ["pr-7"],
            ["main-abc123"],
            ["test-thing"],
            ["sha-0123456789ab"],
            [],  # untagged: decided by reachability, not by is_keeper
        ],
    )
    def test_prunable(self, tags):
        assert prune.is_keeper(tags) is False

    def test_dry_run_deletes_nothing(self, monkeypatch):
        monkeypatch.setattr(
            prune,
            "gh_delete",
            lambda path: pytest.fail("dry run must not delete"),
        )
        monkeypatch.setattr(
            prune, "gh_json", lambda args: [_version(40, ["build-abc"])]
        )

        assert prune.prune("org", "argus/cli", 14, dry_run=True) == 1


# --------------------------------------------------------------------- #
# merge-built images: sha- tags and untagged versions                   #
# --------------------------------------------------------------------- #

OLD = "2020-01-01T00:00:00Z"


def _young() -> str:
    now = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%SZ")


def _digest(char: str) -> str:
    return "sha256:" + char * 64


def _run(monkeypatch, versions, references, *, fail=False, dry_run=False):
    """Run prune() on fixture data. Returns (deleted ids, resolver calls)."""
    deleted: list[int] = []
    resolved: list[str] = []
    monkeypatch.setattr(prune, "gh_json", lambda args: versions)
    monkeypatch.setattr(
        prune,
        "gh_delete",
        lambda path: deleted.append(int(path.rsplit("/", 1)[-1])) or True,
    )

    def resolver(org, package, digest):
        resolved.append(digest)
        if fail:
            raise prune.ReferenceResolutionError("registry unreachable")
        return references.get(digest, [])

    count = prune.prune("org", "argus/cli", 14, dry_run, resolver=resolver)
    assert count == len(deleted) or dry_run
    return sorted(deleted), resolved


class TestMergeBuiltImages:
    def test_semver_and_latest_are_kept(self, monkeypatch):
        versions = [
            _version(1, ["1.15.1"], OLD, _digest("1")),
            _version(2, ["latest"], OLD, _digest("2")),
        ]
        assert _run(monkeypatch, versions, {})[0] == []

    def test_old_sha_tag_is_pruned(self, monkeypatch):
        versions = [_version(3, ["sha-0123456789ab"], OLD, _digest("3"))]
        assert _run(monkeypatch, versions, {})[0] == [3]

    def test_young_sha_tag_is_kept(self, monkeypatch):
        versions = [_version(4, ["sha-0123456789ab"], _young(), _digest("4"))]
        assert _run(monkeypatch, versions, {})[0] == []

    def test_old_sha_tag_on_a_released_digest_is_kept(self, monkeypatch):
        versions = [
            _version(5, ["sha-0123456789ab", "1.15.1"], OLD, _digest("5"))
        ]
        assert _run(monkeypatch, versions, {})[0] == []

    def test_untagged_referenced_by_kept_index_is_kept(self, monkeypatch):
        versions = [
            _version(6, ["1.15.1"], OLD, _digest("6")),
            _version(7, [], OLD, _digest("7")),  # per-arch manifest
            _version(8, [], OLD, _digest("8")),  # attestation manifest
        ]
        refs = {_digest("6"): [_digest("7")], _digest("7"): [_digest("8")]}
        assert _run(monkeypatch, versions, refs)[0] == []

    def test_untagged_orphan_old_is_pruned(self, monkeypatch):
        versions = [
            _version(9, ["1.15.1"], OLD, _digest("9")),
            _version(10, [], OLD, _digest("a")),
        ]
        assert _run(monkeypatch, versions, {})[0] == [10]

    def test_untagged_orphan_young_is_kept(self, monkeypatch):
        versions = [_version(11, [], _young(), _digest("b"))]
        deleted, resolved = _run(monkeypatch, versions, {})
        assert deleted == []
        assert resolved == []  # nothing to decide, so no registry calls

    def test_pruned_index_children_are_pruned_with_it(self, monkeypatch):
        versions = [
            _version(12, ["sha-0123456789ab"], OLD, _digest("c")),
            _version(13, [], OLD, _digest("d")),
        ]
        refs = {_digest("c"): [_digest("d")]}
        assert _run(monkeypatch, versions, refs)[0] == [12, 13]

    def test_unresolvable_references_block_untagged_deletes(
        self, monkeypatch, capsys
    ):
        versions = [
            _version(14, ["1.15.1"], OLD, _digest("e")),
            _version(15, ["sha-0123456789ab"], OLD, _digest("f")),
            _version(16, [], OLD, _digest("0")),
        ]
        deleted, _ = _run(monkeypatch, versions, {}, fail=True)
        assert deleted == [15]  # tagged prune still happens, untagged does not
        assert "skip untagged versions" in capsys.readouterr().out

    def test_dry_run_deletes_nothing(self, monkeypatch):
        versions = [
            _version(17, ["sha-0123456789ab"], OLD, _digest("1")),
            _version(18, [], OLD, _digest("2")),
        ]
        monkeypatch.setattr(prune, "gh_json", lambda args: versions)
        monkeypatch.setattr(
            prune, "gh_delete", lambda path: pytest.fail("dry run deleted")
        )
        count = prune.prune(
            "org", "argus/cli", 14, True, resolver=lambda *a: []
        )
        assert count == 2


class TestReferencedDigests:
    def test_walks_nested_indexes_and_handles_cycles(self):
        refs = {"r": ["a"], "a": ["b", "r"]}
        found = prune.referenced_digests(
            "o", "p", {"r"}, lambda o, p, d: refs.get(d, [])
        )
        assert found == {"a", "b", "r"}


# --------------------------------------------------------------------- #
# Registry and CLI plumbing                                             #
# --------------------------------------------------------------------- #


class _FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _fake_urlopen(bodies, seen):
    """urlopen stand-in: returns each body in turn, records each request."""
    queue = list(bodies)

    def urlopen(request, timeout):
        seen.append(request)
        body = queue.pop(0)
        if isinstance(body, Exception):
            raise body
        return _FakeResponse(json.dumps(body).encode())

    return urlopen


class TestFetchChildDigests:
    def test_returns_index_children(self, monkeypatch):
        monkeypatch.setenv("GH_TOKEN", "t0ken")
        seen = []
        index = {"manifests": [{"digest": DIGEST_A}, {"digest": DIGEST_B}]}
        monkeypatch.setattr(
            prune.urllib.request, "urlopen",
            _fake_urlopen([{"token": "bearer-x"}, index], seen),
        )

        assert prune.fetch_child_digests("Huntridge-Labs", "argus/cli", "sha256:r") == [
            DIGEST_A, DIGEST_B,
        ]
        token_request, manifest_request = seen
        assert "scope=repository:huntridge-labs/argus/cli:pull" in token_request.full_url
        assert token_request.get_header("Authorization") == (
            "Basic " + base64.b64encode(b"token:t0ken").decode()
        )
        assert manifest_request.full_url == (
            "https://ghcr.io/v2/huntridge-labs/argus/cli/manifests/sha256:r"
        )
        assert manifest_request.get_header("Authorization") == "Bearer bearer-x"
        assert "oci.image.index" in manifest_request.get_header("Accept")

    def test_plain_image_has_no_children(self, monkeypatch):
        monkeypatch.setenv("GH_TOKEN", "t")
        monkeypatch.setattr(
            prune.urllib.request, "urlopen",
            _fake_urlopen([{"token": "b"}, {"layers": []}], []),
        )
        assert prune.fetch_child_digests("o", "p", "sha256:x") == []

    def test_falls_back_to_github_token(self, monkeypatch):
        monkeypatch.delenv("GH_TOKEN", raising=False)
        monkeypatch.setenv("GITHUB_TOKEN", "gha")
        seen = []
        monkeypatch.setattr(
            prune.urllib.request, "urlopen",
            _fake_urlopen([{"token": "b"}, {}], seen),
        )
        prune.fetch_child_digests("o", "p", "sha256:x")
        assert seen[0].get_header("Authorization") == (
            "Basic " + base64.b64encode(b"token:gha").decode()
        )

    def test_no_token_refuses(self, monkeypatch):
        monkeypatch.delenv("GH_TOKEN", raising=False)
        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
        with pytest.raises(prune.ReferenceResolutionError, match="no GH_TOKEN"):
            prune.fetch_child_digests("o", "p", "sha256:x")

    @pytest.mark.parametrize(
        "bodies",
        [
            [urllib.error.URLError("down")],
            [{"token": "b"}, urllib.error.HTTPError("u", 401, "nope", {}, None)],
            [{"no-token-key": 1}],
            [{"token": "b"}, TimeoutError("slow")],
        ],
        ids=["token-unreachable", "manifest-401", "token-missing", "timeout"],
    )
    def test_registry_failures_become_resolution_errors(self, monkeypatch, bodies):
        monkeypatch.setenv("GH_TOKEN", "t")
        monkeypatch.setattr(
            prune.urllib.request, "urlopen", _fake_urlopen(bodies, [])
        )
        with pytest.raises(prune.ReferenceResolutionError):
            prune.fetch_child_digests("o", "p", "sha256:x")


class TestGhJson:
    def test_paginates_and_parses(self, monkeypatch):
        calls = []

        def check_output(cmd, text):
            calls.append(cmd)
            return '[{"id": 1}]'

        monkeypatch.setattr(prune.subprocess, "check_output", check_output)
        assert prune.gh_json(["orgs/o/packages"]) == [{"id": 1}]
        assert calls == [["gh", "api", "--paginate", "orgs/o/packages"]]


class TestMain:
    def test_prunes_each_package_and_reports_total(self, monkeypatch, capsys):
        calls = []

        def fake_prune(org, package, keep_days, dry_run):
            calls.append((org, package, keep_days, dry_run))
            return 2

        monkeypatch.setattr(prune, "prune", fake_prune)
        monkeypatch.setattr(
            prune.sys, "argv",
            ["prune", "--org", "o", "--keep-days", "7", "--dry-run", "a/x", "a/y"],
        )

        assert prune.main() == 0
        assert calls == [("o", "a/x", 7, True), ("o", "a/y", 7, True)]
        out = capsys.readouterr().out
        assert "a/x: 2 version(s) would be deleted" in out
        assert "TOTAL: 4" in out

    def test_live_run_says_deleted(self, monkeypatch, capsys):
        monkeypatch.setattr(prune, "prune", lambda *a: 1)
        monkeypatch.setattr(prune.sys, "argv", ["prune", "--org", "o", "a/x"])
        prune.main()
        assert "a/x: 1 version(s) deleted" in capsys.readouterr().out

"""Tests for argus.core.exclusions — path exclusion and ignore file handling."""

from pathlib import Path

import pytest

from argus.core.exclusions import (
    build_exclusion_set,
    filter_findings,
    is_excluded,
    _parse_ignore_file,
    _BUILTIN_EXCLUDES,
)
from argus.core.models import Finding, Severity


class TestBuildExclusionSet:
    """Tests for build_exclusion_set() combining all exclusion sources."""

    def test_includes_builtins(self):
        patterns = build_exclusion_set(scan_path="/nonexistent")
        for builtin in ["node_modules", ".git", "__pycache__", ".venv"]:
            assert builtin in patterns

    def test_argus_results_excluded_by_default(self):
        """argus-results contains raw scanner output that repeated scans
        would otherwise snowball-detect as findings (e.g. checkov flagging
        the gitleaks raw JSON on every subsequent run). See issue #168-C."""
        patterns = build_exclusion_set(scan_path="/nonexistent")
        assert "argus-results" in patterns

    def test_adds_cli_excludes(self):
        patterns = build_exclusion_set(
            scan_path="/nonexistent",
            cli_excludes="mydir,other",
        )
        assert "mydir" in patterns
        assert "other" in patterns

    def test_adds_config_excludes(self):
        patterns = build_exclusion_set(
            scan_path="/nonexistent",
            config_excludes="vendor,third_party",
        )
        assert "vendor" in patterns
        assert "third_party" in patterns

    def test_combines_all_sources(self):
        patterns = build_exclusion_set(
            scan_path="/nonexistent",
            cli_excludes="cli_dir",
            config_excludes="config_dir",
        )
        assert "node_modules" in patterns  # builtin
        assert "cli_dir" in patterns
        assert "config_dir" in patterns

    def test_deduplicates(self):
        patterns = build_exclusion_set(
            scan_path="/nonexistent",
            cli_excludes="node_modules,.git",
        )
        assert patterns.count("node_modules") == 1
        assert patterns.count(".git") == 1

    def test_strips_whitespace(self):
        patterns = build_exclusion_set(
            scan_path="/nonexistent",
            cli_excludes="  foo , bar  ",
        )
        assert "foo" in patterns
        assert "bar" in patterns

    def test_ignores_empty_entries(self):
        patterns = build_exclusion_set(
            scan_path="/nonexistent",
            cli_excludes="foo,,bar,",
        )
        assert "" not in patterns

    def test_reads_gitignore(self, tmp_path):
        (tmp_path / ".gitignore").write_text("*.log\nsecrets/\n# comment\n\n")
        patterns = build_exclusion_set(scan_path=str(tmp_path))
        assert "*.log" in patterns
        assert "secrets" in patterns

    def test_reads_dockerignore(self, tmp_path):
        (tmp_path / ".dockerignore").write_text("Dockerfile\n.env\n")
        patterns = build_exclusion_set(scan_path=str(tmp_path))
        assert "Dockerfile" in patterns
        assert ".env" in patterns

    def test_reads_multiple_ignore_files(self, tmp_path):
        (tmp_path / ".gitignore").write_text("*.log\n")
        (tmp_path / ".dockerignore").write_text("*.tar\n")
        (tmp_path / ".semgrepignore").write_text("generated/\n")
        patterns = build_exclusion_set(scan_path=str(tmp_path), scanner="opengrep")
        assert "*.log" in patterns
        assert "*.tar" in patterns
        assert "generated" in patterns


class TestIgnoreFileScope:
    """A tool's own ignore file applies to that tool only.

    Regression: every ignore file used to be merged into one set applied to
    every scanner, so a ``.semgrepignore`` line like ``**/*.json`` silently
    dropped all of OSV's lockfile findings (package-lock.json) and ``*.txt``
    dropped requirements.txt.
    """

    def test_semgrepignore_applies_to_opengrep(self, tmp_path):
        (tmp_path / ".semgrepignore").write_text("**/*.json\n")
        assert "**/*.json" in build_exclusion_set(scan_path=str(tmp_path), scanner="opengrep")

    @pytest.mark.parametrize("scanner", ["osv", "bandit", "trivy", "gitleaks", "zizmor", None])
    def test_semgrepignore_does_not_reach_other_scanners(self, tmp_path, scanner):
        (tmp_path / ".semgrepignore").write_text("**/*.json\n**/*.txt\n.github/\n")
        patterns = build_exclusion_set(scan_path=str(tmp_path), scanner=scanner)
        assert "**/*.json" not in patterns
        assert "**/*.txt" not in patterns
        assert ".github" not in patterns

    def test_osv_keeps_lockfile_findings_under_a_json_semgrepignore(self, tmp_path):
        (tmp_path / ".semgrepignore").write_text("**/*.json\n**/*.txt\n")
        findings = [
            Finding(id="1", severity=Severity.HIGH, title="lock", location="package-lock.json"),
            Finding(id="2", severity=Severity.LOW, title="req", location="requirements.txt"),
        ]
        kept, excluded = filter_findings(
            findings, build_exclusion_set(scan_path=str(tmp_path), scanner="osv"),
        )
        assert excluded == 0
        assert [f.id for f in kept] == ["1", "2"]

    @pytest.mark.parametrize("ignore_file,scanner", [
        (".trivyignore", "trivy-iac"),
        (".gitleaksignore", "gitleaks"),
    ])
    def test_id_ignore_files_are_not_path_patterns(self, tmp_path, ignore_file, scanner):
        # These list rule IDs / fingerprints; the tool applies them itself.
        (tmp_path / ignore_file).write_text("vendored\n")
        assert "vendored" not in build_exclusion_set(scan_path=str(tmp_path), scanner=scanner)

    @pytest.mark.parametrize("ignore_file", [".gitignore", ".dockerignore"])
    @pytest.mark.parametrize("scanner", ["osv", "opengrep", "bandit", None])
    def test_repo_wide_ignore_files_apply_to_every_scanner(self, tmp_path, ignore_file, scanner):
        (tmp_path / ignore_file).write_text("secrets/\n")
        assert "secrets" in build_exclusion_set(scan_path=str(tmp_path), scanner=scanner)

    def test_missing_ignore_files_no_error(self):
        patterns = build_exclusion_set(scan_path="/nonexistent/path")
        assert len(patterns) >= len(_BUILTIN_EXCLUDES)

    def test_use_defaults_false_drops_builtins(self):
        patterns = build_exclusion_set(
            scan_path="/nonexistent", cli_excludes="mine", use_defaults=False
        )
        assert "node_modules" not in patterns
        assert ".git" not in patterns
        assert patterns == ["mine"]

    def test_use_defaults_false_skips_ignore_files(self, tmp_path):
        (tmp_path / ".gitignore").write_text("*.log\n")
        patterns = build_exclusion_set(
            scan_path=str(tmp_path),
            cli_excludes="mine",
            use_defaults=False,
        )
        assert "*.log" not in patterns
        assert patterns == ["mine"]


class TestDoublestarGlob:
    """is_excluded must understand ``**`` the way users/git/semgrep do."""

    def test_doublestar_tests_dir_matches_nested(self):
        assert is_excluded("src/foo/tests/bar.py", ["**/tests/**"])

    def test_doublestar_matches_leading_segments(self):
        assert is_excluded("a/b/c/tests/x.py", ["**/tests/**"])

    def test_doublestar_respects_segment_boundary(self):
        # "tests" appearing mid-name is NOT a directory match — guard against
        # the naive "tests" substring false positive that fnmatch alone has.
        assert not is_excluded(
            "src/contests/run.py", ["**/tests/**"]
        )

    def test_doublestar_with_trailing_glob(self):
        assert is_excluded("generated/pb.py", ["generated/**"])
        assert is_excluded("generated/nested/pb.py", ["generated/**"])

    def test_star_does_not_cross_segment(self):
        # Single * must not consume path separators
        assert not is_excluded("src/a/b.py", ["src/*.py"])
        assert is_excluded("src/b.py", ["src/*.py"])

    def test_question_mark_single_char(self):
        assert is_excluded("a/b.py", ["a/?.py"])
        assert not is_excluded("a/bc.py", ["a/?.py"])

    def test_builtin_matches_nested_component(self):
        assert is_excluded(
            "proj/node_modules/pkg/index.js", ["node_modules"]
        )

    def test_windows_style_path_matches_posix_pattern(self):
        assert is_excluded(
            "src\\tests\\x.py", ["**/tests/**"]
        )


class TestParseIgnoreFile:
    """Tests for _parse_ignore_file() gitignore-style parsing."""

    def test_basic_patterns(self, tmp_path):
        f = tmp_path / ".gitignore"
        f.write_text("*.pyc\n__pycache__/\ndist\n")
        patterns = _parse_ignore_file(f)
        assert "*.pyc" in patterns
        assert "__pycache__" in patterns
        assert "dist" in patterns

    def test_skips_comments(self, tmp_path):
        f = tmp_path / ".gitignore"
        f.write_text("# Build output\ndist\n# Logs\n*.log\n")
        patterns = _parse_ignore_file(f)
        assert len(patterns) == 2
        assert "dist" in patterns
        assert "*.log" in patterns

    def test_skips_empty_lines(self, tmp_path):
        f = tmp_path / ".gitignore"
        f.write_text("\n\ndist\n\n*.log\n\n")
        patterns = _parse_ignore_file(f)
        assert len(patterns) == 2

    def test_keeps_negation_patterns(self, tmp_path):
        f = tmp_path / ".gitignore"
        f.write_text("*.log\n!important.log\ndist\n")
        assert _parse_ignore_file(f) == ["*.log", "!important.log", "dist"]

    def test_strips_trailing_slash(self, tmp_path):
        f = tmp_path / ".gitignore"
        f.write_text("node_modules/\nbuild/\n")
        patterns = _parse_ignore_file(f)
        assert "node_modules" in patterns
        assert "build" in patterns

    def test_handles_missing_file(self, tmp_path):
        f = tmp_path / "nonexistent"
        patterns = _parse_ignore_file(f)
        assert patterns == []

    def test_handles_binary_file(self, tmp_path):
        f = tmp_path / ".gitignore"
        f.write_bytes(b"\x00\x01\x02\xff")
        patterns = _parse_ignore_file(f)
        assert isinstance(patterns, list)


class TestIsExcluded:
    """Tests for is_excluded() pattern matching."""

    def test_component_match(self):
        assert is_excluded("tests/test_main.py", ["tests"])
        assert is_excluded("src/vendor/lib.py", ["vendor"])

    def test_no_match(self):
        assert not is_excluded("src/main.py", ["tests"])
        assert not is_excluded("app/views.py", ["vendor"])

    def test_glob_match_extension(self):
        assert is_excluded("src/cache.pyc", ["*.pyc"])
        assert not is_excluded("src/main.py", ["*.pyc"])

    def test_glob_match_directory(self):
        assert is_excluded("node_modules/express/index.js", ["node_modules"])

    def test_glob_wildcard(self):
        assert is_excluded("src/foo.egg-info/PKG-INFO", ["*.egg-info"])

    def test_empty_patterns(self):
        assert not is_excluded("anything.py", [])

    def test_empty_path(self):
        assert not is_excluded("", ["tests"])

    def test_multiple_patterns_first_match_wins(self):
        assert is_excluded("vendor/lib.py", ["src", "vendor"])

    def test_nested_path_matches(self):
        assert is_excluded("deep/nested/__pycache__/module.pyc", ["__pycache__"])


class TestFilterFindings:
    """Tests for filter_findings() bulk filtering."""

    def _make_findings(self, locations):
        return [
            Finding(
                id=str(i), severity=Severity.LOW,
                title=f"finding-{i}", location=loc,
            )
            for i, loc in enumerate(locations)
        ]

    def test_filters_matching(self):
        findings = self._make_findings([
            "src/main.py",
            "tests/test_main.py",
            "src/utils.py",
        ])
        kept, excluded = filter_findings(findings, ["tests"])
        assert excluded == 1
        assert len(kept) == 2

    def test_no_patterns_keeps_all(self):
        findings = self._make_findings(["a.py", "b.py"])
        kept, excluded = filter_findings(findings, [])
        assert excluded == 0
        assert len(kept) == 2

    def test_all_excluded(self):
        findings = self._make_findings(["tests/a.py", "tests/b.py"])
        kept, excluded = filter_findings(findings, ["tests"])
        assert excluded == 2
        assert len(kept) == 0

    def test_finding_without_location_kept(self):
        findings = [
            Finding(id="1", severity=Severity.LOW, title="no loc", location=None),
            Finding(id="2", severity=Severity.LOW, title="has loc", location="tests/x.py"),
        ]
        kept, excluded = filter_findings(findings, ["tests"])
        assert excluded == 1
        assert len(kept) == 1
        assert kept[0].id == "1"

    def test_multiple_patterns(self):
        findings = self._make_findings([
            "src/main.py",
            "vendor/lib.py",
            "tests/test.py",
            "docs/readme.md",
        ])
        kept, excluded = filter_findings(findings, ["vendor", "tests"])
        assert excluded == 2
        assert len(kept) == 2

    def test_glob_pattern_filtering(self):
        findings = self._make_findings([
            "src/main.py",
            "src/cache.pyc",
            "lib/compiled.pyc",
        ])
        kept, excluded = filter_findings(findings, ["*.pyc"])
        assert excluded == 2
        assert len(kept) == 1


# (path, pattern, excluded). Every pattern rule, in both directions.
_MATCH_TABLE = [
    # No slash: one whole component, any depth.
    ("node_modules/a/b.js", "node_modules", True),
    ("pkg/node_modules/a.js", "node_modules", True),
    (".github/workflows/ci.yml", ".git", False),
    (".gitlab-ci.yml", ".git", False),
    (".git/config", ".git", True),
    ("src/builder.py", "build", False),
    ("infra/rebuild.tf", "build", False),
    ("build/out.py", "build", True),
    ("src/build/out.py", "build", True),
    ("app/distribution.py", "dist", False),
    ("coverage_calc.py", "coverage", False),
    ("a/coverage/x.py", "coverage", True),
    ("src/Build/x.py", "build", False),  # case-sensitive everywhere
    ("src/app.test.py", "*.test.py", True),
    ("src/app.test.pyc", "*.test.py", False),
    ("src/foo.egg-info/PKG-INFO", "*.egg-info", True),
    ("src/mybuild/x.py", "*build*", True),  # substring needs explicit stars
    ("src/builder.py", "*build*", True),
    # Wildcards only span one component.
    ("src/a/b.py", "src/*.py", False),
    ("src/b.py", "src/*.py", True),
    # With a slash: consecutive components, any depth, below a match too.
    ("src/vendor/lib.py", "src/vendor", True),
    ("a/src/vendor/lib.py", "src/vendor", True),
    ("src/vendors/lib.py", "src/vendor", False),
    ("src/vendor", "src/vendor", True),
    ("tests/fixtures/a.json", "tests/fixtures/", True),
    ("src/tests/a.py", "src/tests/*.py", True),
    ("src/tests/deep/a.py", "src/tests/*.py", False),
    ("src/foo/tests/bar.py", "**/tests/**", True),
    ("src/contests/run.py", "**/tests/**", False),
    ("a/b/c.py", "a/**/c.py", True),
    ("a/c.py", "a/**/c.py", True),
    # Trailing slash: directories only.
    ("src/build/x.py", "build/", True),
    ("src/build", "build/", False),
    # Leading slash: anchored to the scan root.
    ("build/x.py", "/build", True),
    ("src/build/x.py", "/build", False),
    ("src/vendor/x.py", "/src/vendor", True),
    ("a/src/vendor/x.py", "/src/vendor", False),
    ("./build/x.py", "build", True),
    # Never excluded by an empty or slash-only pattern.
    ("a.py", "", False),
    ("a.py", "/", False),
]


@pytest.mark.parametrize("path,pattern,expected", _MATCH_TABLE)
def test_pattern_table(path, pattern, expected):
    assert is_excluded(path, [pattern]) is expected


@pytest.mark.parametrize("location,expected", [
    ("src/app.test.py:12", True),
    ("src/app.test.py:12:5", True),
    ("src/app.test.py:12-15", True),
    ("src/app.py:12", False),
    ("C:\\repo\\src\\app.test.py:7", True),
    ("C:\\repo\\src\\app.py:7", False),
])
def test_line_suffix_is_ignored(location, expected):
    assert is_excluded(location, ["*.test.py"]) is expected


def test_urls_are_never_excluded():
    assert not is_excluded("https://build.example.com/dist/app", ["build", "dist"])


class TestRelativeToRoot:
    """Only the part of a path below the scan root is matched."""

    def test_root_under_a_build_folder_is_not_excluded(self, tmp_path):
        root = tmp_path / "build" / "repo"
        root.mkdir(parents=True)
        absolute = f"{root}/app.py:3"
        assert not is_excluded(absolute, ["build", "repo"], str(root))
        # Without a root the whole path is matched as given.
        assert is_excluded(absolute, ["build"])

    def test_folders_inside_the_root_still_match(self, tmp_path):
        root = tmp_path / "build" / "repo"
        root.mkdir(parents=True)
        assert is_excluded(f"{root}/dist/a.py", ["dist"], str(root))
        assert is_excluded(f"{root}/src/vendor/a.py", ["/src/vendor"], str(root))
        assert not is_excluded(f"{root}/x/src/vendor/a.py", ["/src/vendor"], str(root))

    def test_relative_root_resolves_against_cwd(self, tmp_path, monkeypatch):
        (tmp_path / "build").mkdir()
        monkeypatch.chdir(tmp_path / "build")
        absolute = f"{Path.cwd()}/app.py"
        assert not is_excluded(absolute, ["build"], ".")

    def test_path_outside_root_is_matched_as_given(self, tmp_path):
        root = tmp_path / "repo"
        root.mkdir()
        assert is_excluded("/opt/build/a.py", ["build"], str(root))

    def test_container_mount_is_the_root(self, tmp_path):
        assert not is_excluded("/workspace/src/builder.py", ["build"], str(tmp_path))
        assert is_excluded("/workspace/build/a.py", ["build"], str(tmp_path))

    def test_windows_root_ignores_drive_letter_case(self):
        assert not is_excluded("c:/work/build/repo/a.py", ["build"], "C:\\work\\build\\repo")
        assert is_excluded("c:/work/build/repo/dist/a.py", ["dist"], "C:\\work\\build\\repo")


class TestNegation:
    def test_later_reinclude_wins(self):
        patterns = ["build", "!build/keep.py"]
        assert is_excluded("build/gen.py", patterns)
        assert not is_excluded("build/keep.py", patterns)

    def test_later_pattern_excludes_again(self):
        assert is_excluded("a/x.log", ["*.log", "!a/x.log", "a"])

    def test_negation_only_never_excludes(self):
        assert not is_excluded("a/x.py", ["!a"])

    def test_ignore_file_negation_reaches_filter(self, tmp_path):
        (tmp_path / ".gitignore").write_text("*.log\n!important.log\n")
        patterns = build_exclusion_set(scan_path=str(tmp_path))
        assert is_excluded("logs/a.log", patterns)
        assert not is_excluded("logs/important.log", patterns)


class TestFilterSummary:
    def test_counts_by_pattern(self):
        findings = [
            Finding(id=str(i), severity=Severity.LOW, title="t", location=loc)
            for i, loc in enumerate([
                "build/a.py:1", "build/b.py", "dist/c.py", "src/builder.py",
            ])
        ]
        counts: dict = {}
        kept, excluded = filter_findings(findings, ["build", "dist"], None, counts)
        assert excluded == 3
        assert counts == {"build": 2, "dist": 1}
        assert [f.location for f in kept] == ["src/builder.py"]

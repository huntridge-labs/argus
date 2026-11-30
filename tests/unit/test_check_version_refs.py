"""Tests for scripts/ci/check_version_refs.py.

Covers the core utility functions: _expand_braces, find_version_refs,
is_ref_covered, find_dead_rules, and the release-it-ignore marker behaviour.
"""

import json
import re
from pathlib import Path

import pytest
import yaml

from scripts.ci.check_version_refs import (
    _expand_braces,
    find_dead_rules,
    find_version_refs,
    is_ref_covered,
    load_release_it_rules,
    IGNORE_MARKER,
)


class TestExpandBraces:
    """Tests for _expand_braces() brace expansion."""

    def test_simple_brace_expansion(self):
        result = _expand_braces("*.{yml,yaml}")
        assert result == ["*.yml", "*.yaml"]

    def test_no_braces_returns_single_item(self):
        result = _expand_braces("*.md")
        assert result == ["*.md"]

    def test_brace_expansion_with_glob_prefix(self):
        result = _expand_braces("docs/**/*.{md,txt}")
        assert result == ["docs/**/*.md", "docs/**/*.txt"]

    def test_three_alternatives(self):
        result = _expand_braces("file.{a,b,c}")
        assert result == ["file.a", "file.b", "file.c"]

    def test_single_alternative_in_braces(self):
        result = _expand_braces("file.{txt}")
        assert result == ["file.txt"]

    def test_empty_string(self):
        result = _expand_braces("")
        assert result == [""]


class TestFindImageRefs:
    """Argus image tags in docs and YAML are version refs too (#608)."""

    IMAGE = "ghcr.io/huntridge-labs/argus/scanner-mumps:1.15.1"

    def test_finds_image_ref_in_markdown(self, tmp_path):
        (tmp_path / "doc.md").write_text(f"docker run {self.IMAGE}\n")
        assert [r["text"] for r in find_version_refs(tmp_path)] == [self.IMAGE]

    def test_finds_image_ref_in_yaml(self, tmp_path):
        (tmp_path / "w.yaml").write_text(f"cmd: docker build -t {self.IMAGE} .\n")
        assert [r["text"] for r in find_version_refs(tmp_path)] == [self.IMAGE]

    def test_ignores_image_ref_in_python(self, tmp_path):
        """Tests pin old image versions on purpose."""
        (tmp_path / "test_x.py").write_text(f'IMG = "{self.IMAGE}"\n')
        assert find_version_refs(tmp_path) == []

    def test_ignores_non_version_tag(self, tmp_path):
        (tmp_path / "doc.md").write_text(
            "ghcr.io/huntridge-labs/argus/scanner-mumps:mumps-preview\n"
        )
        assert find_version_refs(tmp_path) == []

    def test_ignores_decision_records(self, tmp_path):
        (tmp_path / ".ai" / "decisions").mkdir(parents=True)
        (tmp_path / ".ai" / "decisions" / "ADR-1.yaml").write_text(f"x: {self.IMAGE}\n")
        (tmp_path / ".ai" / "decisions.yaml").write_text(f"x: {self.IMAGE}\n")
        assert find_version_refs(tmp_path) == []

    def test_scans_a_checkout_under_a_skipped_dir_name(self, tmp_path):
        """A worktree at .claude/worktrees/x must still be scanned."""
        root = tmp_path / ".claude" / "worktrees" / "x"
        root.mkdir(parents=True)
        (root / "doc.md").write_text(f"{self.IMAGE}\n")
        assert len(find_version_refs(root)) == 1


class TestFindVersionRefs:
    """Tests for find_version_refs() scanning temp file trees."""

    def test_skips_placeholder_ref(self, tmp_path):
        """A placeholder like @<tag> is documentation, not a version to bump."""
        doc = tmp_path / "doc.yaml"
        doc.write_text("x: 'uses: huntridge-labs/argus/.github/actions/scanner-<name>@<tag>'\n")
        assert find_version_refs(tmp_path) == []

    def test_finds_action_ref(self, tmp_path):
        """Detects huntridge-labs/argus/.github/actions/<name>@<version> refs."""
        workflow = tmp_path / "workflow.yml"
        workflow.write_text(
            "uses: huntridge-labs/argus/.github/actions/scanner-bandit@0.7.0\n"
        )
        refs = find_version_refs(tmp_path)
        assert len(refs) == 1
        assert "scanner-bandit@0.7.0" in refs[0]['text']
        assert refs[0]['file'] == "workflow.yml"

    def test_finds_workflow_ref(self, tmp_path):
        """Detects huntridge-labs/argus/.github/workflows/<name>.yml@<version> refs."""
        doc = tmp_path / "readme.md"
        doc.write_text(
            "uses: huntridge-labs/argus/.github/workflows/reusable-security.yml@0.7.0\n"
        )
        refs = find_version_refs(tmp_path)
        assert len(refs) == 1
        assert "reusable-security.yml@0.7.0" in refs[0]['text']

    def test_finds_schema_url_ref(self, tmp_path):
        """Detects raw.githubusercontent.com/huntridge-labs/argus/<version>/.github/ refs."""
        config = tmp_path / "config.json"
        config.write_text(
            '"$id": "https://raw.githubusercontent.com/huntridge-labs/argus/0.7.0/.github/schemas/foo.json"\n'
        )
        refs = find_version_refs(tmp_path)
        assert len(refs) == 1
        assert "raw.githubusercontent.com/huntridge-labs/argus/0.7.0/.github/" in refs[0]['text']

    def test_finds_hrl_ref_pattern(self, tmp_path):
        """Detects HRL_REF fallback patterns."""
        workflow = tmp_path / "deploy.yml"
        workflow.write_text(
            "HRL_REF: ${{ inputs.ref || '0.7.0' }}\n"
        )
        refs = find_version_refs(tmp_path)
        assert len(refs) == 1
        assert "HRL_REF:" in refs[0]['text']
        assert "'0.7.0'" in refs[0]['text']

    def test_skips_release_it_ignore_lines(self, tmp_path):
        """Lines containing the release-it-ignore marker are skipped entirely."""
        workflow = tmp_path / "example.yml"
        workflow.write_text(
            "uses: huntridge-labs/argus/.github/actions/scanner-bandit@0.5.0  # release-it-ignore\n"
            "uses: huntridge-labs/argus/.github/actions/scanner-bandit@0.7.0\n"
        )
        refs = find_version_refs(tmp_path)
        assert len(refs) == 1
        assert "0.7.0" in refs[0]['text']

    def test_skips_excluded_directories(self, tmp_path):
        """Files inside SKIP_DIRS (e.g. node_modules) are not scanned."""
        nm_dir = tmp_path / "node_modules"
        nm_dir.mkdir()
        (nm_dir / "dep.yml").write_text(
            "uses: huntridge-labs/argus/.github/actions/scanner-bandit@0.7.0\n"
        )
        refs = find_version_refs(tmp_path)
        assert len(refs) == 0

    def test_skips_excluded_files(self, tmp_path):
        """Files in SKIP_FILES are not scanned."""
        changelog = tmp_path / "CHANGELOG.md"
        changelog.write_text(
            "uses: huntridge-labs/argus/.github/actions/scanner-bandit@0.6.0\n"
        )
        refs = find_version_refs(tmp_path)
        assert len(refs) == 0

    def test_skips_non_text_extensions(self, tmp_path):
        """Binary or unknown-extension files are not scanned."""
        binary = tmp_path / "image.png"
        binary.write_text(
            "uses: huntridge-labs/argus/.github/actions/scanner-bandit@0.7.0\n"
        )
        refs = find_version_refs(tmp_path)
        assert len(refs) == 0

    def test_multiple_refs_same_file(self, tmp_path):
        """Multiple version refs in a single file are all captured."""
        workflow = tmp_path / "multi.yml"
        workflow.write_text(
            "uses: huntridge-labs/argus/.github/actions/scanner-bandit@0.7.0\n"
            "uses: huntridge-labs/argus/.github/actions/scanner-gitleaks@0.7.0\n"
        )
        refs = find_version_refs(tmp_path)
        assert len(refs) == 2

    def test_returns_empty_for_no_refs(self, tmp_path):
        """A file with no version references returns an empty list."""
        plain = tmp_path / "notes.md"
        plain.write_text("Nothing to see here.\n")
        refs = find_version_refs(tmp_path)
        assert refs == []


class TestIsRefCovered:
    """Tests for is_ref_covered() checking release-it rule coverage."""

    def test_covered_by_pattern_rule(self):
        """A ref matching a rule's pattern for the correct file is covered."""
        rules = [{
            'covered_files': {'workflow.yml'},
            'pattern': r'(huntridge-labs/argus/\.github/actions/[^@]+)@[^\s]+',
        }]
        assert is_ref_covered(
            'workflow.yml',
            'huntridge-labs/argus/.github/actions/scanner-bandit@0.7.0',
            'uses: huntridge-labs/argus/.github/actions/scanner-bandit@0.7.0',
            rules,
        )

    def test_not_covered_wrong_file(self):
        """A ref in a file not listed in any rule is not covered."""
        rules = [{
            'covered_files': {'other.yml'},
            'pattern': r'(huntridge-labs/argus/\.github/actions/[^@]+)@[^\s]+',
        }]
        assert not is_ref_covered(
            'workflow.yml',
            'huntridge-labs/argus/.github/actions/scanner-bandit@0.7.0',
            'uses: huntridge-labs/argus/.github/actions/scanner-bandit@0.7.0',
            rules,
        )

    def test_not_covered_pattern_mismatch(self):
        """A ref that does not match the rule's pattern is not covered."""
        rules = [{
            'covered_files': {'workflow.yml'},
            'pattern': r'DOES_NOT_MATCH',
        }]
        assert not is_ref_covered(
            'workflow.yml',
            'huntridge-labs/argus/.github/actions/scanner-bandit@0.7.0',
            'uses: huntridge-labs/argus/.github/actions/scanner-bandit@0.7.0',
            rules,
        )

    def test_covered_by_no_pattern_rule(self):
        """A rule with pattern=None covers the whole file (e.g. version.yaml)."""
        rules = [{
            'covered_files': {'version.yaml'},
            'pattern': None,
        }]
        assert is_ref_covered(
            'version.yaml',
            'anything',
            'anything on a line',
            rules,
        )

    def test_covered_via_full_line_match(self):
        """Pattern matching against the full line (not just ref_text) works."""
        rules = [{
            'covered_files': {'schema.json'},
            'pattern': r'\$id.*raw\.githubusercontent\.com',
        }]
        assert is_ref_covered(
            'schema.json',
            'raw.githubusercontent.com/huntridge-labs/argus/0.7.0/.github/',
            '"$id": "https://raw.githubusercontent.com/huntridge-labs/argus/0.7.0/.github/schemas/foo.json"',
            rules,
        )

    def test_invalid_regex_pattern_skipped(self):
        """A rule with an invalid regex pattern is skipped without error."""
        rules = [{
            'covered_files': {'file.yml'},
            'pattern': r'[invalid',
        }]
        assert not is_ref_covered(
            'file.yml',
            'huntridge-labs/argus/.github/actions/scanner-bandit@0.7.0',
            'uses: huntridge-labs/argus/.github/actions/scanner-bandit@0.7.0',
            rules,
        )

    def test_multiple_rules_first_match_wins(self):
        """When multiple rules exist, coverage is True if any rule matches."""
        rules = [
            {
                'covered_files': {'workflow.yml'},
                'pattern': r'DOES_NOT_MATCH',
            },
            {
                'covered_files': {'workflow.yml'},
                'pattern': r'huntridge-labs/argus',
            },
        ]
        assert is_ref_covered(
            'workflow.yml',
            'huntridge-labs/argus/.github/actions/scanner-bandit@0.7.0',
            'uses: huntridge-labs/argus/.github/actions/scanner-bandit@0.7.0',
            rules,
        )

    def test_empty_rules_list(self):
        """An empty rules list means nothing is covered."""
        assert not is_ref_covered(
            'file.yml',
            'huntridge-labs/argus/.github/actions/scanner-bandit@0.7.0',
            'uses: huntridge-labs/argus/.github/actions/scanner-bandit@0.7.0',
            [],
        )


class TestReleaseItIgnoreMarker:
    """Ensure the IGNORE_MARKER constant is the expected value."""

    def test_ignore_marker_value(self):
        assert IGNORE_MARKER == 'release-it-ignore'


# The .ai/context.yaml rule from .release-it.json, which matched nothing
# while the file held an unquoted version (#557).
CONTEXT_PATTERN = r'(^  version: ")\d+\.\d+\.\d+(?:[-+][\w.-]+)?(")'


def _write_release_it(root, out):
    config = {'plugins': {'@j-ulrich/release-it-regex-bumper': {'out': out}}}
    (root / '.release-it.json').write_text(json.dumps(config), encoding='utf-8')


class TestFindDeadRules:
    """Tests for find_dead_rules() catching patterns that match nothing."""

    def test_unquoted_version_is_dead(self, tmp_path):
        """The #557 bug: the rule expects a quoted version, the file has none."""
        (tmp_path / 'context.yaml').write_text('project:\n  version: 1.4.1\n')
        rules = [{'covered_files': {'context.yaml'}, 'pattern': CONTEXT_PATTERN, 'flags': 'm'}]
        dead = find_dead_rules(tmp_path, rules)
        assert dead == [{'pattern': CONTEXT_PATTERN, 'files': ['context.yaml']}]

    def test_quoted_version_is_live(self, tmp_path):
        (tmp_path / 'context.yaml').write_text('project:\n  version: "1.15.0"\n')
        rules = [{'covered_files': {'context.yaml'}, 'pattern': CONTEXT_PATTERN, 'flags': 'm'}]
        assert find_dead_rules(tmp_path, rules) == []

    def test_multiline_flag_is_honoured(self, tmp_path):
        """Without the m flag, ^ only matches at the start of the file."""
        (tmp_path / 'context.yaml').write_text('project:\n  version: "1.15.0"\n')
        rules = [{'covered_files': {'context.yaml'}, 'pattern': CONTEXT_PATTERN, 'flags': ''}]
        assert len(find_dead_rules(tmp_path, rules)) == 1

    def test_live_if_any_file_matches(self, tmp_path):
        (tmp_path / 'a.yml').write_text('nothing here\n')
        (tmp_path / 'b.yml').write_text('uses: huntridge-labs/argus/.github/actions/x@1.0.0\n')
        rules = [{
            'covered_files': {'a.yml', 'b.yml'},
            'pattern': r'(huntridge-labs/argus/\.github/actions/[^@]+)@[^\s]+',
            'flags': 'g',
        }]
        assert find_dead_rules(tmp_path, rules) == []

    def test_rule_with_no_files_is_dead(self, tmp_path):
        rules = [{'covered_files': set(), 'pattern': 'x', 'flags': 'g'}]
        assert find_dead_rules(tmp_path, rules) == [{'pattern': 'x', 'files': []}]

    def test_whole_file_rule_is_never_dead(self, tmp_path):
        rules = [{'covered_files': {'version.yaml'}, 'pattern': None}]
        assert find_dead_rules(tmp_path, rules) == []

    def test_pattern_python_cannot_compile_is_skipped(self, tmp_path, capsys):
        (tmp_path / 'f.txt').write_text('text\n')
        rules = [{'covered_files': {'f.txt'}, 'pattern': '(unclosed', 'flags': ''}]
        assert find_dead_rules(tmp_path, rules) == []
        captured = capsys.readouterr()
        assert "WARNING: could not check rule '(unclosed'" in captured.err
        assert captured.out == ''

    def test_load_keeps_flags(self, tmp_path):
        (tmp_path / 'context.yaml').write_text('  version: "1.0.0"\n')
        _write_release_it(tmp_path, [
            'version.yaml',
            {'files': ['context.yaml'], 'search': {'pattern': CONTEXT_PATTERN, 'flags': 'm'}},
        ])
        rules = load_release_it_rules(tmp_path)
        assert rules[1]['flags'] == 'm'
        assert find_dead_rules(tmp_path, rules) == []


class TestRepoReleaseItConfig:
    """Every rule in the real .release-it.json must match something."""

    def test_no_dead_rules(self):
        repo_root = Path(__file__).resolve().parents[2]
        rules = load_release_it_rules(repo_root)
        assert find_dead_rules(repo_root, rules) == []


def _bump_rules(repo_root: Path) -> list:
    """The .release-it.json rules that rewrite part of a file, as (pattern, replace, files)."""
    config = json.loads((repo_root / '.release-it.json').read_text(encoding='utf-8'))
    out = config['plugins']['@j-ulrich/release-it-regex-bumper']['out']
    rules = []
    for entry in out:
        if not isinstance(entry, dict) or 'pattern' not in entry.get('search', {}):
            continue
        files = {
            p for glob_pat in entry['files'] for expanded in _expand_braces(glob_pat)
            for p in repo_root.glob(expanded) if p.is_file()
        }
        replace = entry['replace'].replace('{{version}}', '9.9.9-rc.0')
        # JS replacement syntax ($1, ${1}) to Python's \g<1>.
        replace = re.sub(r'\$\{?(\d+)\}?', r'\\g<\1>', replace)
        rules.append((entry['search']['pattern'], replace, files))
    return rules


class TestReleaseBumpKeepsYamlValid:
    """A release bump must never leave a YAML file that no longer parses (#582)."""

    @pytest.mark.parametrize('ref', ['1.15.0', 'v1.15', '1.15.1-rc.0'])
    @pytest.mark.parametrize('kind', ['actions/scanner-bandit', 'workflows/reusable.yml'])
    def test_stops_at_closing_quote(self, ref, kind):
        repo_root = Path(__file__).resolve().parents[2]
        line = f"x: 'uses: huntridge-labs/argus/.github/{kind}@{ref}'"
        for pattern, replace, _ in _bump_rules(repo_root):
            line = re.sub(pattern, replace, line)
        assert line == f"x: 'uses: huntridge-labs/argus/.github/{kind}@9.9.9-rc.0'"

    def test_leaves_placeholder_alone(self):
        repo_root = Path(__file__).resolve().parents[2]
        line = "x: 'uses: huntridge-labs/argus/.github/actions/scanner-<name>@<tag>'"
        for pattern, replace, _ in _bump_rules(repo_root):
            assert re.sub(pattern, replace, line) == line

    def test_repo_yaml_still_parses_after_bump(self):
        repo_root = Path(__file__).resolve().parents[2]
        bumped: dict = {}
        for pattern, replace, files in _bump_rules(repo_root):
            for path in files:
                if path.suffix in ('.yml', '.yaml'):
                    text = bumped.get(path, path.read_text(encoding='utf-8'))
                    bumped[path] = re.sub(pattern, replace, text)
        broken = []
        for path, text in bumped.items():
            try:
                list(yaml.safe_load_all(path.read_text(encoding='utf-8')))
            except yaml.YAMLError:
                continue  # already unparsable before the bump; not this test's job
            try:
                list(yaml.safe_load_all(text))
            except yaml.YAMLError as exc:
                broken.append(f'{path.relative_to(repo_root)}: {exc.problem}')
        assert bumped, 'no YAML files matched any bump rule'
        assert broken == []


class TestMainDeadRules:
    """main() fails on a dead rule even when every ref is covered."""

    @pytest.fixture
    def patched(self, monkeypatch):
        from scripts.ci import check_version_refs as mod
        monkeypatch.setattr(mod, 'load_release_it_rules', lambda root: [])
        return mod

    def test_dead_rule_fails(self, patched, monkeypatch, capsys):
        monkeypatch.setattr(patched, 'find_version_refs', lambda root: [])
        monkeypatch.setattr(patched, 'find_dead_rules', lambda root, rules: [
            {'pattern': 'p', 'files': []},
        ])
        assert patched.main() == 1
        out = capsys.readouterr().out
        assert 'DEAD RULES (1)' in out
        assert '(no files match the glob)' in out

    def test_dead_rule_fails_with_covered_refs(self, patched, monkeypatch):
        monkeypatch.setattr(patched, 'find_version_refs', lambda root: [
            {'file': 'a.yml', 'text': 't', 'full_line': 't', 'line': 1},
        ])
        monkeypatch.setattr(patched, 'is_ref_covered', lambda *a: True)
        monkeypatch.setattr(patched, 'find_dead_rules', lambda root, rules: [
            {'pattern': 'p', 'files': ['a.yml']},
        ])
        assert patched.main() == 1

    def test_no_dead_rules_passes(self, patched, monkeypatch):
        monkeypatch.setattr(patched, 'find_version_refs', lambda root: [])
        monkeypatch.setattr(patched, 'find_dead_rules', lambda root, rules: [])
        assert patched.main() == 0

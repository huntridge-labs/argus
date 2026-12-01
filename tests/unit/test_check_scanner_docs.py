"""Tests for scripts/ci/check_scanner_docs.py."""

from pathlib import Path

import pytest

from scripts.ci import check_scanner_docs as mod
from scripts.ci.check_scanner_docs import (
    BEGIN,
    END,
    generate_tables,
    main,
    missing_sections,
    splice,
)


def _sdk_names() -> list[str]:
    from argus.scanners import SCANNER_REGISTRY

    return [n for n, c in SCANNER_REGISTRY.items() if getattr(c, "category", "") != "linter"]


class TestGenerateTables:
    def test_wrapped_in_markers(self):
        block = generate_tables()
        assert block.startswith(BEGIN)
        assert block.endswith(END)

    def test_lists_every_sdk_scanner(self):
        block = generate_tables()
        for name in _sdk_names():
            assert f"| [`{name}`](#{name}) |" in block

    def test_excludes_linters(self):
        assert "lint-yaml" not in generate_tables()

    def test_links_existing_actions_only(self):
        block = generate_tables()
        assert "[`scanner-bandit`](../.github/actions/scanner-bandit/README.md)" in block
        # gosec has an SDK scanner but no composite action.
        gosec_row = next(line for line in block.splitlines() if "[`gosec`]" in line)
        assert "scanner-gosec" not in gosec_row

    def test_action_without_readme_links_action_yml(self):
        # scanner-syft ships only action.yml; a README link would 404.
        block = generate_tables()
        assert "[`scanner-syft`](../.github/actions/scanner-syft/action.yml)" in block

    def test_action_only_table_skips_helpers_and_sdk_names(self):
        block = generate_tables()
        assert "scanner-codeql" in block
        assert "scanner-dependency-review" in block
        assert "scanner-container-summary" not in block
        assert "scanner-zap-summary" not in block

    def test_sbom_column_follows_supports_sbom(self):
        rows = {
            line.split("`")[1]: line
            for line in generate_tables().splitlines()
            if line.startswith("| [`")
        }
        assert "| Yes |" in rows["osv"]
        assert "| Yes |" not in rows["bandit"]


class TestSplice:
    def test_replaces_only_the_block(self):
        page = f"intro\n{BEGIN}\nold\n{END}\noutro\n"
        assert splice(page, f"{BEGIN}\nnew\n{END}") == f"intro\n{BEGIN}\nnew\n{END}\noutro\n"

    def test_missing_markers_raise(self):
        with pytest.raises(ValueError):
            splice("no markers here", "x")


class TestMissingSections:
    def test_reports_scanners_without_a_heading(self):
        page = "\n".join(f"### `{n}`" for n in _sdk_names() if n != "osv")
        assert missing_sections(page) == ["osv"]

    def test_none_missing_when_all_present(self):
        page = "\n".join(f"### `{n}`" for n in _sdk_names())
        assert missing_sections(page) == []


class TestMain:
    def test_committed_page_is_current(self):
        assert main() == 0

    def _write_page(self, tmp_path: Path, body: str) -> Path:
        page = tmp_path / "scanners.md"
        page.write_text(body, encoding="utf-8")
        return page

    def _sections(self) -> str:
        return "\n".join(f"### `{n}`" for n in _sdk_names())

    def test_stale_tables_fail(self, tmp_path, monkeypatch):
        page = self._write_page(tmp_path, f"{BEGIN}\nstale\n{END}\n{self._sections()}\n")
        monkeypatch.setattr(mod, "DOCS_PATH", page)
        monkeypatch.setattr("sys.argv", ["check_scanner_docs"])
        assert main() == 1

    def test_fix_rewrites_stale_tables(self, tmp_path, monkeypatch):
        page = self._write_page(tmp_path, f"{BEGIN}\nstale\n{END}\n{self._sections()}\n")
        monkeypatch.setattr(mod, "DOCS_PATH", page)
        monkeypatch.setattr("sys.argv", ["check_scanner_docs", "--fix"])
        assert main() == 0
        assert generate_tables() in page.read_text(encoding="utf-8")

    def test_missing_section_fails_even_with_fix(self, tmp_path, monkeypatch):
        page = self._write_page(tmp_path, f"{BEGIN}\n{END}\n")
        monkeypatch.setattr(mod, "DOCS_PATH", page)
        monkeypatch.setattr("sys.argv", ["check_scanner_docs", "--fix"])
        assert main() == 1

    def test_missing_markers_fail(self, tmp_path, monkeypatch):
        page = self._write_page(tmp_path, self._sections())
        monkeypatch.setattr(mod, "DOCS_PATH", page)
        monkeypatch.setattr("sys.argv", ["check_scanner_docs"])
        assert main() == 1

    def test_missing_page_fails(self, tmp_path, monkeypatch):
        monkeypatch.setattr(mod, "DOCS_PATH", tmp_path / "nope.md")
        monkeypatch.setattr("sys.argv", ["check_scanner_docs"])
        assert main() == 1

    def test_crlf_checkout_is_current_and_fix_keeps_crlf(self, tmp_path, monkeypatch):
        body = f"{generate_tables()}\n{self._sections()}\n".replace("\n", "\r\n")
        page = tmp_path / "scanners.md"
        page.write_bytes(body.encode("utf-8"))
        monkeypatch.setattr(mod, "DOCS_PATH", page)
        monkeypatch.setattr("sys.argv", ["check_scanner_docs"])
        assert main() == 0

        page.write_bytes(f"{BEGIN}\r\nstale\r\n{END}\r\n{self._sections()}\r\n".encode("utf-8"))
        monkeypatch.setattr("sys.argv", ["check_scanner_docs", "--fix"])
        assert main() == 0
        assert b"\n" not in page.read_bytes().replace(b"\r\n", b"")

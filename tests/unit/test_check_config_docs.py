"""Tests for scripts/ci/check_config_docs.py."""

import re
from pathlib import Path

import pytest

from scripts.ci import check_config_docs as mod
from scripts.ci.check_config_docs import _begin, _end, generate_blocks, splice


def _page(blocks: dict[str, str]) -> str:
    return "\n\n".join(f"{_begin(n)}\n{body}\n{_end(n)}" for n, body in blocks.items()) + "\n"


def _run(monkeypatch, path: Path, *args) -> int:
    monkeypatch.setattr(mod, "DOCS_PATH", path)
    monkeypatch.setattr("sys.argv", ["check_config_docs", *args])
    return mod.main()


class TestGenerate:
    def test_every_scanner_with_its_own_keys_has_a_section(self):
        from argus.core.config_options import BASE_OPTIONS, scanner_config_options
        from argus.scanners import SCANNER_REGISTRY

        base = {o.key for o in BASE_OPTIONS}
        specific = generate_blocks()["scanners-specific"]
        for name, cls in SCANNER_REGISTRY.items():
            own = [o for o in scanner_config_options(name, cls) if o.key not in base]
            assert (f"<code>{name}</code>" in specific) == bool(own), name

    def test_every_block_key_is_a_row(self):
        from argus.core.config_options import BLOCK_OPTIONS

        blocks = generate_blocks()
        for block in ("reporting", "execution", "view", "containers"):
            for opt in BLOCK_OPTIONS[block]:
                assert f"| `{opt.key}`" in blocks[block], f"{block}.{opt.key}"

    def test_credentials_list_both_forms(self):
        assert "| `registry_username`, `registry_username_env` |" in generate_blocks()["containers"]

    def test_keys_with_no_effect_say_so(self):
        specific = generate_blocks()["scanners-specific"]
        assert "| `healthcheck_url` | string |  | Accepted but has no effect. |" in specific

    def test_enum_lists_its_choices(self):
        assert "One of `auto`, `local`, `docker`." in generate_blocks()["execution"]

    def test_docs_override_help(self):
        assert "`argus-results.json` is always written and redacted" in generate_blocks()["reporting"]


class TestOrphans:
    def test_none_today(self):
        assert mod.orphaned_docs() == []

    def test_docs_for_an_undeclared_key_fail(self, monkeypatch, tmp_path):
        monkeypatch.setitem(mod.DOCS, "reporting.no_such_key", "x")
        page = tmp_path / "page.md"
        page.write_text(_page(generate_blocks()), encoding="utf-8")
        assert mod.orphaned_docs() == ["reporting.no_such_key"]
        assert _run(monkeypatch, page) == 1


    @pytest.mark.parametrize("path", [
        "scanners.checkov.skip_check",   # a common key: shown once, under scanners.*
        "scanners.zap.healthcheck_url",  # no effect: its text is fixed
    ])
    def test_docs_that_would_never_render_are_orphans(self, monkeypatch, path):
        monkeypatch.setitem(mod.DOCS, path, "x")
        assert path in mod.orphaned_docs()


class TestCells:
    def test_pipes_in_text_are_escaped(self, monkeypatch):
        from argus.core.config_options import BLOCK_OPTIONS

        monkeypatch.setitem(mod.DOCS, "view.editor", "vim | code")
        row = next(line for line in mod._table(BLOCK_OPTIONS["view"], "view").splitlines() if "`editor`" in line)
        assert r"vim \| code" in row
        cells = re.split(r"(?<!\\)\|", row)[1:-1]
        assert len(cells) == 4  # the escaped pipe didn't add a column

    def test_common_defaults_are_shown(self):
        common = generate_blocks()["scanners-common"]
        assert '| `enabled` | boolean | `true` |' in common
        assert '| `path` | string | `"."` |' in common


class TestContainersPortKeys:
    @pytest.mark.parametrize("key", ["expose_warn_ports", "expose_ignore_ports", "services_warn", "services_ignore"])
    def test_containers_rows_reuse_the_scanner_text(self, key):
        text = mod.DOCS[f"scanners.container.{key}"]
        assert mod.DOCS[f"containers.{key}"] == text
        assert text in generate_blocks()["containers"]


class TestSplice:
    def test_replaces_only_marked_text(self):
        page = f"intro\n{_begin('view')}\nold\n{_end('view')}\noutro\n"
        assert splice(page, {"view": "new"}) == f"intro\n{_begin('view')}\nnew\n{_end('view')}\noutro\n"

    def test_missing_markers_raise(self):
        with pytest.raises(ValueError):
            splice("no markers", {"view": "x"})

    @pytest.mark.parametrize("dup", ["pair", "begin", "end"])
    def test_duplicated_markers_raise(self, dup):
        block = f"{_begin('view')}\nold\n{_end('view')}\n"
        extra = {"pair": block, "begin": f"{_begin('view')}\n", "end": f"{_end('view')}\n"}[dup]
        with pytest.raises(ValueError, match="appears 2 times"):
            splice(block + extra, {"view": "new"})


class TestMain:
    def test_committed_page_is_current(self):
        assert mod.main() == 0

    def test_stale_tables_fail_then_fix(self, monkeypatch, tmp_path):
        page = tmp_path / "page.md"
        page.write_text(_page({n: "stale" for n in generate_blocks()}), encoding="utf-8")
        assert _run(monkeypatch, page) == 1
        assert _run(monkeypatch, page, "--fix") == 0
        assert _run(monkeypatch, page) == 0

    def test_missing_markers_fail(self, monkeypatch, tmp_path):
        page = tmp_path / "page.md"
        page.write_text("no markers\n", encoding="utf-8")
        assert _run(monkeypatch, page) == 1

    def test_duplicated_block_fails(self, monkeypatch, tmp_path):
        page = tmp_path / "page.md"
        blocks = generate_blocks()
        page.write_text(_page(blocks) + _page({"view": blocks["view"]}), encoding="utf-8")
        assert _run(monkeypatch, page) == 1

    def test_missing_page_fails(self, monkeypatch, tmp_path):
        assert _run(monkeypatch, tmp_path / "nope.md") == 1

    def test_crlf_checkout_is_current_and_fix_keeps_crlf(self, monkeypatch, tmp_path):
        page = tmp_path / "page.md"
        page.write_bytes(_page(generate_blocks()).replace("\n", "\r\n").encode("utf-8"))
        assert _run(monkeypatch, page) == 0
        page.write_bytes(_page({n: "stale" for n in generate_blocks()}).replace("\n", "\r\n").encode("utf-8"))
        assert _run(monkeypatch, page, "--fix") == 0
        assert b"\n" not in page.read_bytes().replace(b"\r\n", b"")

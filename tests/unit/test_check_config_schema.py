"""Tests for scripts/ci/check_config_schema.py."""

from scripts.ci import check_config_schema as mod


def _run(monkeypatch, path, *args):
    monkeypatch.setattr(mod, "SCHEMA_PATH", path)
    monkeypatch.setattr("sys.argv", ["check_config_schema", *args])
    return mod.main()


def test_committed_schema_is_current():
    assert mod.main() == 0


def test_stale_schema_fails(tmp_path, monkeypatch):
    path = tmp_path / "schema.json"
    path.write_text("{}\n", encoding="utf-8")
    assert _run(monkeypatch, path) == 1


def test_fix_rewrites_then_passes(tmp_path, monkeypatch):
    path = tmp_path / "schema.json"
    path.write_text("{}\n", encoding="utf-8")
    assert _run(monkeypatch, path, "--fix") == 0
    assert path.read_text(encoding="utf-8") == mod.generate()
    assert _run(monkeypatch, path) == 0


def test_missing_file_fails(tmp_path, monkeypatch):
    assert _run(monkeypatch, tmp_path / "nope.json") == 1


def test_crlf_checkout_is_current(tmp_path, monkeypatch):
    path = tmp_path / "schema.json"
    path.write_bytes(mod.generate().replace("\n", "\r\n").encode("utf-8"))
    assert _run(monkeypatch, path) == 0

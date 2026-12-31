"""``gitleaks:`` with nothing under it means: run it with its defaults."""

import asyncio
import json

import pytest

from argus.cli import main
from argus.core.config import ArgusConfig, ScannerConfig

LISTED = "scanners:\n  bandit:\n  gitleaks:\n    enabled: true\n"


def _cli(argv, capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(argv)
    return exit_info.value.code, capsys.readouterr().out


def _project(tmp_path, monkeypatch, config):
    (tmp_path / "argus.yml").write_text(config)
    monkeypatch.chdir(tmp_path)


def test_listed_scanner_with_no_settings_is_planned(tmp_path, monkeypatch, capsys):
    _project(tmp_path, monkeypatch, LISTED)
    code, out = _cli(["scan", "--dry-run"], capsys)
    assert code == 0
    assert "Scanners:    bandit, gitleaks\n" in out


def test_it_gets_the_default_settings():
    config = ArgusConfig.from_dict({"scanners": {"bandit": None, "gitleaks": {}}})
    assert config.get_scanner_config("bandit") == ScannerConfig()


def test_empty_scanners_block_means_no_choice_was_made(tmp_path, monkeypatch, capsys):
    _project(tmp_path, monkeypatch, "scanners:\n")
    code, out = _cli(["scan", "--dry-run"], capsys)
    assert code == 0
    assert "bandit" in out and "gitleaks" in out
    assert ArgusConfig.from_dict({"scanners": None}).scanners == {}


@pytest.mark.parametrize("config", ["scanners:\n", LISTED])
def test_validate_and_mcp_validate_accept_it(tmp_path, monkeypatch, capsys, config):
    _project(tmp_path, monkeypatch, config)
    code, out = _cli(["validate"], capsys)
    assert code == 0
    assert "is valid" in out

    mcp = pytest.importorskip("argus.mcp")
    reply = json.loads(asyncio.run(mcp.argus_validate("argus.yml")))
    assert reply["valid"] is True
    assert reply["scanners_enabled"] == ([] if config == "scanners:\n" else ["bandit", "gitleaks"])

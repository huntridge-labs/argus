"""``argus validate`` explains a badly shaped config instead of crashing."""

import pytest

from argus.cli import EXIT_ERROR, EXIT_SUCCESS, build_parser, cmd_validate


def _validate(tmp_path, text: str, *flags: str) -> int:
    config = tmp_path / "argus.yml"
    config.write_text('version: "1.0"\n' + text)
    return cmd_validate(build_parser().parse_args(["validate", "--config", str(config), *flags]))


@pytest.mark.parametrize("text,key", [
    ("scanners:\n  - bandit\n  - gitleaks\n", "scanners"),
    ("scanners: bandit\n", "scanners"),
    ("scanners:\n  bandit:\n    enabled: true\nreporting: [json]\n", "reporting"),
    ("scanners:\n  bandit:\n    enabled: true\nexecution: local\n", "execution"),
])
def test_wrong_block_type_is_reported(tmp_path, capsys, text, key):
    assert _validate(tmp_path, text) == EXIT_ERROR
    assert f"[ERROR] {key}: Must be a mapping" in capsys.readouterr().out


@pytest.mark.parametrize("text", [
    "reporting:\n  formats:\n    - json: true\n",
    "reporting:\n  formats: [[json]]\n",
    "reporting:\n  formats: [true, 1]\n",
    "scanners:\n  1: {}\n  2: {enabled: false}\n",
    "containers:\n  discover: true\n  search_paths: [1]\n",
    "containers:\n  discover: true\n  search_paths: 1\n",
    "scanners:\n  gitleaks: {}\nexecution:\n  registry_map: 1\n",
])
def test_wrong_value_types_are_reported(tmp_path, capsys, text):
    assert _validate(tmp_path, text, "--check-tools") == EXIT_ERROR
    assert "[ERROR]" in capsys.readouterr().out


def test_deep_still_checks_the_registry_when_docker_is_stopped(tmp_path, monkeypatch):
    """Reading an image's manifest doesn't need the daemon."""
    asked = []
    monkeypatch.setattr("argus.container_runtime.runtime_state", lambda: "stopped")
    monkeypatch.setattr("argus.scanners.gitleaks.GitleaksScanner.is_available", lambda self: False)
    monkeypatch.setattr(
        "argus.preflight.deep_checks.check_registry_reachability",
        lambda images, **kwargs: asked.extend(images) or [],
    )
    _validate(tmp_path, "scanners:\n  gitleaks:\n    enabled: true\n", "--deep")

    assert any("gitleaks" in image for image in asked)


def test_empty_blocks_are_fine(tmp_path):
    assert _validate(tmp_path, "scanners:\nreporting:\nexecution:\n") == EXIT_SUCCESS


def test_check_tools_says_docker_is_not_running(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("argus.container_runtime.runtime_state", lambda: "stopped")
    monkeypatch.setattr("argus.container_runtime.runtime_cmd", lambda: "docker")
    monkeypatch.setattr("argus.scanners.gitleaks.GitleaksScanner.is_available", lambda self: False)
    text = "scanners:\n  gitleaks:\n    enabled: true\n"

    assert _validate(tmp_path, text, "--check-tools") == EXIT_SUCCESS
    out = capsys.readouterr().out
    assert "❌ gitleaks" in out
    assert "docker is installed but not running" in out
    assert _validate(tmp_path, text, "--check-tools", "--strict") == EXIT_ERROR

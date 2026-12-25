"""ZAP runs as its own user, so its work folder must be writable by any user."""

import json
import os
import stat
import subprocess
from pathlib import Path

import pytest

from argus import container_runtime
from argus.dast import DastEngine
from argus.dast.runner import DastTarget

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


@pytest.fixture
def folders(monkeypatch):
    """Stand in for ``docker run`` and record the modes ZAP would meet."""
    seen = {}

    def docker_run(cmd, **kwargs):
        mount = next(arg for arg in cmd if ":/zap/wrk" in arg)
        folder = Path(mount.split(":/zap/wrk")[0])
        seen["folder"], seen["parent"] = mode(folder), mode(folder.parent)
        (folder / "results.json").write_text(json.dumps({"site": []}))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(container_runtime, "is_available", lambda: True)
    monkeypatch.setattr(container_runtime, "pull_image", lambda image: True)
    monkeypatch.setattr(container_runtime, "runtime_cmd", lambda: "docker")
    monkeypatch.setattr("argus.dast.engine.subprocess.run", docker_run)
    return seen


def scan_url(engine):
    return engine._run_zap_scan_url("http://localhost:9")


def scan_image(engine):
    return engine._run_zap_scan(DastTarget(
        image_ref="app:1", container_id="c", name="app", host="localhost",
        port=80, url="http://localhost:80", network_name="n",
    ))


@pytest.mark.parametrize("scan", [scan_url, scan_image])
def test_any_user_can_write_but_not_reach_it_from_the_host(
    scan, folders, monkeypatch,
):
    monkeypatch.setattr(DastEngine, "_target_container_port", lambda self, t: 80)

    assert scan(DastEngine({})) == []

    assert folders == {"folder": 0o777, "parent": 0o700}

"""``argus scan zap -f json`` says what was found, not only how many."""

import json
import subprocess
from pathlib import Path

import pytest

from argus import container_runtime
from argus.cli import main

# Made-up alerts, listed mildest first so the report has to reorder them.
TOKEN = "ghp_" + "a1B2" * 9
ALERTS = [
    ("10001", "0", "Comment in page", ""),
    ("10002", "3", "SQL injection", f"Sent token {TOKEN} back"),
    ("10003", "1", "Cookie without flag", ""),
]


def _zap_report():
    return {"site": [{"alerts": [
        {
            "pluginid": plugin, "riskcode": risk, "name": name, "desc": desc,
            "cweid": "89",
            "instances": [{"uri": "http://shop.example/login", "method": "GET"}],
        }
        for plugin, risk, name, desc in ALERTS
    ]}]}


@pytest.fixture
def fake_zap(monkeypatch):
    def run(command, **kwargs):
        mount = next((a for a in command if a.endswith(":/zap/wrk:rw")), None)
        if mount is None:
            return real_run(command, **kwargs)
        out = Path(mount[: -len(":/zap/wrk:rw")]) / "results.json"
        out.write_text(json.dumps(_zap_report()))
        return subprocess.CompletedProcess(command, 0, "", "")

    real_run = subprocess.run
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(container_runtime, "is_available", lambda: True)
    monkeypatch.setattr(container_runtime, "pull_image", lambda image: True)
    monkeypatch.setattr(container_runtime, "runtime_cmd", lambda: "docker")


def test_json_lists_the_findings_worst_first(tmp_path, monkeypatch, fake_zap):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as exit_info:
        main([
            "scan", "zap", "--target", "http://shop.example",
            "-f", "json", "-o", str(tmp_path / "out"),
        ])
    assert exit_info.value.code == 0

    report = next((tmp_path / "out").rglob("dast-scan.json"))
    text = report.read_text()
    assert TOKEN not in text
    data = json.loads(text)
    (result,) = data["results"]

    findings = result["findings"]
    assert [f["severity"] for f in findings] == ["high", "low", "info"]
    assert findings[0]["title"] == "SQL injection"
    assert findings[0]["location"] == "GET http://shop.example/login"
    assert set(findings[0]) == {
        "id", "severity", "title", "description", "location", "cwe", "cve",
        "scanner", "metadata",
    }
    # The keys the ZAP action and others read are still there.
    assert data["total_findings"] == result["finding_count"] == 3
    assert data["high_count"] == result["high_count"] == 1

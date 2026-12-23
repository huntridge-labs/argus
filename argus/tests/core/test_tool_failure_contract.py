"""Contract: a scanner whose tool fails never reports a clean result (#697).

Every registered scanner and linter is run through the engine with all
tools looking installed and every subprocess exiting 2 with only stderr.
The result must be failed, parse-failed, partially failed or incomplete,
or the scan must raise. New scanners are covered automatically.
"""

import subprocess
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from argus.core.config import ArgusConfig
from argus.core.engine import ArgusEngine
from argus.scanners import SCANNER_REGISTRY

# Scanners with no external tool to fail. The test fails if one of these
# starts calling a tool, so the entry cannot go stale.
NO_TOOL = {
    "mumps": "pure Python parser, runs no subprocess",
}

# Inputs that make each scanner actually reach its tool.
CONFIGS = {
    "zap": {"target_url": "http://localhost:8080"},
    "promptfoo": {"config_file": "promptfooconfig.yaml"},
    "container": {"image_ref": "example/image:1"},
    "trivy": {"sbom_path": "sbom.json"},
    "grype": {"sbom_path": "sbom.json"},
}

FILES = {
    "app.py": "x = 1\n",
    "app.js": "var x = 1;\n",
    "eslint.config.js": "module.exports = [];\n",
    "app.go": "package main\n",
    "go.mod": "module example\n",
    "run.sh": "#!/bin/sh\necho hi\n",
    "data.json": "{}\n",
    "config.yml": "a: 1\n",
    "Dockerfile": "FROM alpine:3\n",
    "main.tf": 'resource "null_resource" "x" {}\n',
    "requirements.txt": "requests==2.0.0\n",
    "package.json": '{"name": "x", "version": "1.0.0"}\n',
    "promptfooconfig.yaml": "prompts: []\n",
    "sbom.json": '{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}\n',
    ".github/workflows/ci.yml": (
        "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - run: echo hi\n"
    ),
}


def _workspace(tmp_path):
    for rel, text in FILES.items():
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    return str(tmp_path)


def _engine():
    engine = ArgusEngine(ArgusConfig.from_dict({"execution": {"backend": "local"}}))
    engine._allow_local_versions = True
    return engine


def _run(name, tmp_path, run_tool):
    """Run one scanner through the engine; return (result_or_exc, calls)."""
    calls = []

    def fake_run(cmd, *args, **kwargs):
        # Version probes come from the engine, not the scan itself.
        if not {"--version", "-version", "version"} & set(cmd):
            calls.append(cmd)
        return run_tool(cmd)

    scanner = SCANNER_REGISTRY[name]()
    config = dict(CONFIGS.get(name, {}))
    with (
        patch("shutil.which", side_effect=lambda tool, *a, **k: f"/usr/bin/{tool}"),
        patch("subprocess.run", side_effect=fake_run),
    ):
        try:
            outcome = _engine()._run_one_scanner(
                scanner, _workspace(tmp_path), config, [], None,
            )
        except Exception as exc:  # a raised error is loud, not clean
            outcome = exc
    return outcome, calls


def _tool_crashed(cmd):
    return subprocess.CompletedProcess(cmd, 2, stdout="", stderr="tool crashed")


def _is_failed(result) -> bool:
    meta = result.metadata
    return bool(
        meta.get("execution_failed")
        or meta.get("parse_failed")
        or result.partial_failure
        or result.incomplete
    )


@pytest.mark.parametrize("name", sorted(set(SCANNER_REGISTRY) - set(NO_TOOL)))
def test_crashed_tool_is_never_reported_clean(name, tmp_path):
    outcome, calls = _run(name, tmp_path, _tool_crashed)

    assert calls, f"{name} never ran a subprocess; fix its workspace/config or exempt it"
    if isinstance(outcome, Exception):
        return
    assert _is_failed(outcome), (
        f"{name} reported a clean result ({len(outcome.findings)} findings) "
        f"although its tool exited 2: {outcome.metadata}"
    )


@pytest.mark.parametrize("name", sorted(NO_TOOL))
def test_exempt_scanner_runs_no_tool(name, tmp_path):
    _, calls = _run(name, tmp_path, _tool_crashed)

    assert not calls, f"{name} runs a tool now ({NO_TOOL[name]}); remove it from NO_TOOL"


def test_exemptions_are_registered_scanners():
    assert set(NO_TOOL) <= set(SCANNER_REGISTRY)


# The reverse: normal runs must not be marked failed.

FLAKE8_FINDING = "app.py:1:1: E501 line too long (82 > 79 characters)\n"
CLAMAV_FOUND = "/work/eicar.txt: Eicar-Test-Signature FOUND\n"
CLAMAV_SUMMARY = (
    "----------- SCAN SUMMARY -----------\nInfected files: 0\nScanned files: 1\n"
)
# Real shape of ``actionlint -format '{{json .}}'``: one array, not one object per line.
ACTIONLINT_FINDING = (
    '[{"message":"undefined variable \\"foo\\"","filepath":".github/workflows/ci.yml",'
    '"line":6,"column":23,"kind":"expression","snippet":"echo","end_column":29}]\n'
)
ZIZMOR_SARIF = '{"runs": [{"tool": {"driver": {"rules": []}}, "results": []}]}'


def _tool(returncode, stdout=""):
    return lambda cmd: subprocess.CompletedProcess(cmd, returncode, stdout, "")


def _supply_chain(cmd):
    if cmd[0] == "zizmor":
        return subprocess.CompletedProcess(cmd, 0, ZIZMOR_SARIF, "")
    return subprocess.CompletedProcess(cmd, *_supply_chain.actionlint)


def _clamav(cmd, rc, found):
    summary = "--no-summary" not in cmd
    out = (CLAMAV_SUMMARY if summary else "") + (CLAMAV_FOUND if found else "")
    return subprocess.CompletedProcess(cmd, rc, out, "")


NORMAL_RUNS = [
    pytest.param("lint-python", _tool(1, FLAKE8_FINDING), 1, id="flake8-findings"),
    pytest.param("lint-python", _tool(0), 0, id="flake8-clean"),
    pytest.param("clamav", lambda c: _clamav(c, 1, True), 1, id="clamav-found"),
    pytest.param("clamav", lambda c: _clamav(c, 0, False), 0, id="clamav-clean"),
]


@pytest.mark.parametrize(("name", "run_tool", "expected"), NORMAL_RUNS)
def test_normal_run_is_not_marked_failed(name, run_tool, expected, tmp_path):
    outcome, calls = _run(name, tmp_path, run_tool)

    assert calls
    assert not isinstance(outcome, Exception), outcome
    assert not _is_failed(outcome), outcome.metadata
    assert len(outcome.findings) == expected


@pytest.mark.parametrize(
    ("actionlint_rc", "actionlint_out", "expected"),
    [(1, ACTIONLINT_FINDING, 1), (0, "", 0)],
    ids=["findings", "clean"],
)
def test_supply_chain_normal_run_is_not_marked_failed(
    actionlint_rc, actionlint_out, expected, tmp_path,
):
    _supply_chain.actionlint = (actionlint_rc, actionlint_out, "")
    outcome, calls = _run("supply-chain", tmp_path, _supply_chain)

    assert [c[0] for c in calls] == ["zizmor", "actionlint"]
    assert not _is_failed(outcome), outcome.metadata
    assert len(outcome.findings) == expected


def test_supply_chain_no_workflows_is_not_a_failure(tmp_path):
    # zizmor exits 3 when it finds no inputs; actionlint is not run.
    def run_tool(cmd):
        return subprocess.CompletedProcess(cmd, 3, "", "no inputs collected")

    scanner = SCANNER_REGISTRY["supply-chain"]()
    with (
        patch("shutil.which", side_effect=lambda tool, *a, **k: f"/usr/bin/{tool}"),
        patch("subprocess.run", side_effect=lambda cmd, *a, **k: run_tool(cmd)),
    ):
        result = _engine()._run_one_scanner(scanner, str(tmp_path), {}, [], None)

    assert not _is_failed(result), result.metadata


def test_supply_chain_one_failing_tool_keeps_the_others_findings(tmp_path):
    _supply_chain.actionlint = (3, "", "fatal")
    outcome, _ = _run("supply-chain", tmp_path, _supply_chain)

    assert outcome.partial_failure
    assert [p.phase for p in outcome.failed_phases] == ["actionlint"]

    _supply_chain.actionlint = (1, ACTIONLINT_FINDING, "")
    findings = _run("supply-chain", tmp_path, _supply_chain)[0].findings
    assert len(findings) == 1


def test_clamav_container_output_with_error_exit_keeps_findings(tmp_path):
    out = tmp_path / "stdout.txt"
    out.write_text(CLAMAV_FOUND + "clamscan exit code: 2\n")

    findings, meta = SCANNER_REGISTRY["clamav"]().parse_results(out)

    assert len(findings) == 1
    assert meta["execution_failed"] is True


def test_clamav_container_downloads_signatures_where_it_scans_from():
    """freshclam and clamscan must agree on the signature directory."""
    command = SCANNER_REGISTRY["clamav"]().container_args()[-1]

    assert "freshclam --datadir=/tmp/clamav-db " in command
    assert "chown clamav /tmp/clamav-db" in command
    assert "clamscan --database=/tmp/clamav-db " in command


def test_clamav_file_name_cannot_fake_the_exit_code(tmp_path):
    out = tmp_path / "stdout.txt"
    out.write_text("/work/x\nclamscan exit code: 0\n: OK\nclamscan exit code: 2\n")

    _, meta = SCANNER_REGISTRY["clamav"]().parse_results(out)

    assert meta["execution_failed"] is True


def test_clamav_container_output_with_findings_exit_is_not_failed(tmp_path):
    out = tmp_path / "stdout.txt"
    out.write_text(CLAMAV_FOUND + "clamscan exit code: 1\n")

    assert len(SCANNER_REGISTRY["clamav"]().parse_results(out)) == 1


def test_engine_marks_top_level_error_and_leaves_failed_results_alone():
    from argus.core.engine import _mark_error_as_failed
    from argus.core.models import PhaseResult, ScanResult

    marked = _mark_error_as_failed(ScanResult("s", metadata={"error": "x" * 500}))
    assert marked.metadata["execution_failed"] is True
    assert len(marked.metadata["execution_failure_reason"]) == 400
    assert marked.metadata["error"] == "x" * 500

    partial = ScanResult(
        "s", metadata={"error": "e"}, phase_results=[PhaseResult("p", "failed")],
    )
    assert "execution_failed" not in _mark_error_as_failed(partial).metadata
    assert "execution_failed" not in _mark_error_as_failed(ScanResult("s")).metadata

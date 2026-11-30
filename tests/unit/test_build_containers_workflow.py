"""Guards for ``.github/workflows/build-containers.yml`` (#610).

A run that concurrency cancelled used to run the summary job anyway
(``always()``), crash on the missing ``scanner-summaries/`` directory and
leave red checks on the PR next to the newer run that passed.
"""

from __future__ import annotations

from pathlib import Path

import yaml

WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/build-containers.yml"


def _summary_job() -> dict:
    return yaml.safe_load(WORKFLOW.read_text())["jobs"]["comment-pr"]


def test_summary_skips_cancelled_runs():
    condition = _summary_job()["if"]
    assert "!cancelled()" in condition
    assert "always()" not in condition


def test_combine_step_creates_the_summaries_dir_first():
    steps = _summary_job()["steps"]
    combine = next(s for s in steps if s.get("name") == "Combine scanner summaries")
    run = combine["run"]
    assert run.index("mkdir -p scanner-summaries") < run.index("python3")

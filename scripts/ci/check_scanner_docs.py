#!/usr/bin/env python3
"""Check that the scanner tables in docs/scanners.md match the code.

The page opens with two generated tables: every SDK scanner in
``SCANNER_REGISTRY`` (linters excluded) and every ``scanner-*`` composite
action that has no SDK scanner of the same name. Both sit between marker
comments and are rebuilt from the registry and ``.github/actions/``, so
adding a scanner or an action without updating the page fails CI.

The check also fails when a scanner row links to a section the page doesn't
have: each SDK scanner needs a ``### `<name>` `` heading below the table.

Usage:
    python -m scripts.ci.check_scanner_docs          # check only
    python -m scripts.ci.check_scanner_docs --fix    # rewrite the tables
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).parent.parent.parent
DOCS_PATH = REPO_ROOT / "docs" / "scanners.md"
ACTIONS_DIR = REPO_ROOT / ".github" / "actions"

sys.path.insert(0, str(REPO_ROOT))

BEGIN = "<!-- BEGIN GENERATED: scanner tables (python -m scripts.ci.check_scanner_docs --fix) -->"
END = "<!-- END GENERATED: scanner tables -->"

# Display order and label for each scanner category. A category missing here
# still renders (after these, under its raw name), so a new one never breaks
# the check; add it here to give it a proper label and position.
CATEGORY_LABELS = {
    "sast": "SAST",
    "secrets": "Secrets",
    "sca": "Dependencies",
    "container": "Containers",
    "iac": "Infrastructure as code",
    "supply-chain": "Supply chain",
    "malware": "Malware",
    "dast": "DAST",
    "llm-security": "LLM security",
}

# Composite actions named scanner-* that are helpers, not scanners.
_HELPER_SUFFIXES = ("-summary",)


def _sdk_scanners() -> list[dict]:
    """Return one row per SDK scanner, linters excluded, in display order."""
    from argus.scanners import SCANNER_REGISTRY

    order = list(CATEGORY_LABELS)
    rows = []
    for name, cls in SCANNER_REGISTRY.items():
        category = getattr(cls, "category", "")
        if category == "linter":
            continue
        rows.append({
            "name": name,
            "category": category,
            "description": " ".join(str(getattr(cls, "description", "")).split()),
            "sbom": bool(getattr(cls, "supports_sbom", False)),
            "action": (ACTIONS_DIR / f"scanner-{name}" / "action.yml").exists(),
        })
    rows.sort(key=lambda r: (
        order.index(r["category"]) if r["category"] in order else len(order),
        r["category"],
        r["name"],
    ))
    return rows


def _action_only_scanners(sdk_names: set[str]) -> list[dict]:
    """Return scanner-* actions that have no SDK scanner of the same name."""
    rows = []
    for action_yml in sorted(ACTIONS_DIR.glob("scanner-*/action.yml")):
        name = action_yml.parent.name.removeprefix("scanner-")
        if name in sdk_names or name.endswith(_HELPER_SUFFIXES):
            continue
        data = yaml.safe_load(action_yml.read_text(encoding="utf-8")) or {}
        description = str(data.get("description", "")).strip()
        first_paragraph = " ".join(description.split("\n\n")[0].split())
        rows.append({"name": name, "description": first_paragraph.rstrip(".")})
    return rows


def _action_link(name: str) -> str:
    """Link an action to its README, or to action.yml when it has no README."""
    action_dir = ACTIONS_DIR / f"scanner-{name}"
    target = "README.md" if (action_dir / "README.md").is_file() else "action.yml"
    return f"[`scanner-{name}`](../.github/actions/scanner-{name}/{target})"


def generate_tables() -> str:
    """Build the generated block, markers included."""
    sdk = _sdk_scanners()
    lines = [
        BEGIN,
        "",
        "| Scanner | Category | What it does | Reads an SBOM | GitHub Action |",
        "|---|---|---|---|---|",
    ]
    for row in sdk:
        lines.append(
            f"| [`{row['name']}`](#{row['name']}) "
            f"| {CATEGORY_LABELS.get(row['category'], row['category'])} "
            f"| {row['description']} "
            f"| {'Yes' if row['sbom'] else ''} "
            f"| {_action_link(row['name']) if row['action'] else ''} |"
        )

    action_only = _action_only_scanners({r["name"] for r in sdk})
    if action_only:
        lines += [
            "",
            "These run only as GitHub Actions, with no SDK scanner of their own:",
            "",
            "| GitHub Action | What it does |",
            "|---|---|",
        ]
        for row in action_only:
            lines.append(f"| {_action_link(row['name'])} | {row['description']} |")

    lines += ["", END]
    return "\n".join(lines)


def splice(page: str, block: str) -> str:
    """Replace the generated block in ``page``; raise if the markers are missing."""
    start = page.find(BEGIN)
    end = page.find(END)
    if start == -1 or end == -1 or end < start:
        raise ValueError(f"{DOCS_PATH.name} is missing the generated-table markers")
    return page[:start] + block + page[end + len(END):]


def missing_sections(page: str) -> list[str]:
    """Return SDK scanners whose ``### `<name>` `` heading is missing from the page."""
    headings = set(re.findall(r"^###\s+`([^`]+)`\s*$", page, flags=re.MULTILINE))
    return [r["name"] for r in _sdk_scanners() if r["name"] not in headings]


def main() -> int:
    fix_mode = "--fix" in sys.argv

    if not DOCS_PATH.exists():
        print(f"ERROR: {DOCS_PATH} does not exist.")
        return 1

    # Compare with LF endings so a CRLF checkout (core.autocrlf) isn't "stale";
    # --fix writes back with the file's own endings.
    raw = DOCS_PATH.read_bytes().decode("utf-8")
    newline = "\r\n" if "\r\n" in raw else "\n"
    committed = raw.replace("\r\n", "\n")
    try:
        expected = splice(committed, generate_tables())
    except ValueError as exc:
        print(f"ERROR: {exc}. Add the {BEGIN!r} and {END!r} lines back.")
        return 1

    status = 0
    if expected != committed:
        if fix_mode:
            DOCS_PATH.write_bytes(expected.replace("\n", newline).encode("utf-8"))
            print(f"Updated {DOCS_PATH}")
        else:
            print(f"ERROR: the scanner tables in {DOCS_PATH} are out of date.")
            print("Run: python -m scripts.ci.check_scanner_docs --fix")
            status = 1

    missing = missing_sections(expected)
    if missing:
        names = ", ".join(missing)
        print(f"ERROR: {DOCS_PATH} has no section for: {names}.")
        print("Add a '### `<name>`' heading for each (--fix can't write these).")
        status = 1

    return status


if __name__ == "__main__":
    sys.exit(main())

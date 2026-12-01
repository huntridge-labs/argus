#!/usr/bin/env python3
"""Check that pnpm actually applies the supply-chain settings we rely on.

pnpm 11 stopped reading most settings from .npmrc, which silently turned
off the 24-hour release cooldown for months (#532). This asks pnpm itself
(``pnpm config get``) rather than reading the files, so the next pnpm major
can't drop a setting without CI noticing.

Needs pnpm on PATH, so it runs in the Release Preview workflow, after
``pnpm/action-setup``.

Usage:
    python -m scripts.ci.check_pnpm_config
"""

from __future__ import annotations

import shutil
import subprocess
import sys

# Don't install a version until it's been published this many minutes.
# A longer cooldown is stricter, so anything at or above this passes.
MIN_RELEASE_AGE_MINUTES = 1440


def _at_least_min_age(value: str) -> bool:
    return value.isdigit() and int(value) >= MIN_RELEASE_AGE_MINUTES


# setting -> (check on what ``pnpm config get`` prints, what that check wants)
EXPECTED: dict[str, tuple] = {
    "minimumReleaseAge": (_at_least_min_age, f"a number of minutes >= {MIN_RELEASE_AGE_MINUTES}"),
    # Fail the install on a Node.js release outside engines.node.
    "engineStrict": (lambda value: value == "true", "'true'"),
}


def pnpm_config_get(key: str) -> str:
    """What pnpm resolves ``key`` to: the last line it prints.

    The last non-empty line, so a warning or update notice printed before
    the value doesn't read as the value. Raises CalledProcessError when
    pnpm itself fails.
    """
    # The resolved path, so a Windows pnpm.cmd shim runs too.
    result = subprocess.run(
        [shutil.which("pnpm") or "pnpm", "config", "get", key],
        capture_output=True, text=True, check=True,
    )
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    return lines[-1] if lines else ""


def find_problems(get=None) -> list[str]:
    """One message per setting pnpm doesn't resolve to an accepted value."""
    get = get or pnpm_config_get
    problems = []
    for key, (accepts, wanted) in EXPECTED.items():
        try:
            actual = get(key)
        except subprocess.CalledProcessError as exc:
            detail = (exc.stderr or exc.stdout or "").strip().splitlines()
            problems.append(
                f"pnpm config get {key} failed (exit {exc.returncode})"
                + (f": {detail[-1]}" if detail else "")
            )
            continue
        if not accepts(actual):
            problems.append(f"pnpm config get {key} returned {actual!r}, expected {wanted}")
    return problems


def main() -> int:
    if not shutil.which("pnpm"):
        print("ERROR: pnpm not found on PATH; this check must run after pnpm is installed.")
        return 1
    problems = find_problems()
    if problems:
        print("ERROR: pnpm isn't applying settings the repo relies on:")
        for problem in problems:
            print(f"  {problem}")
        print("Set them in pnpm-workspace.yaml; pnpm 11 ignores most of .npmrc.")
        return 1
    print("pnpm applies the expected supply-chain settings.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

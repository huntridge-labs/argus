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

# setting -> the value ``pnpm config get`` must print
EXPECTED: dict[str, str] = {
    # Don't install a version until it's been published for 24 hours.
    "minimumReleaseAge": "1440",
    # Fail the install on a Node.js release outside engines.node.
    "engineStrict": "true",
}


def pnpm_config_get(key: str) -> str:
    """What pnpm resolves ``key`` to, as it prints it."""
    # The resolved path, so a Windows pnpm.cmd shim runs too.
    result = subprocess.run(
        [shutil.which("pnpm") or "pnpm", "config", "get", key],
        capture_output=True, text=True, check=True,
    )
    return result.stdout.strip()


def find_problems(get=None) -> list[str]:
    """One message per setting pnpm doesn't resolve to the expected value."""
    get = get or pnpm_config_get
    problems = []
    for key, expected in EXPECTED.items():
        actual = get(key)
        if actual != expected:
            problems.append(f"pnpm config get {key} returned {actual!r}, expected {expected!r}")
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

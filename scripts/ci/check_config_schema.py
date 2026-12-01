#!/usr/bin/env python3
"""Check that argus-config.schema.json matches the argus.yml declarations.

The editor schema is generated from ``argus/core/config_options.py``, the
same declarations ``argus validate`` takes its key sets from (ADR-622).
Exits non-zero when the committed file is stale.

Usage:
    python -m scripts.ci.check_config_schema          # check only
    python -m scripts.ci.check_config_schema --fix    # regenerate in place
"""

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent.parent
SCHEMA_PATH = REPO_ROOT / "argus-config.schema.json"

# Ensure argus is importable
sys.path.insert(0, str(REPO_ROOT))


def generate() -> str:
    """The schema file's text, formatted the way the pretty-format-json hook expects."""
    from argus.core.config_options import json_schema

    return json.dumps(json_schema(), indent=2, ensure_ascii=True) + "\n"


def main() -> int:
    fix_mode = "--fix" in sys.argv
    generated = generate()

    if fix_mode:
        SCHEMA_PATH.write_bytes(generated.encode("utf-8"))
        print(f"Updated {SCHEMA_PATH}")
        return 0

    if not SCHEMA_PATH.exists():
        print(f"ERROR: {SCHEMA_PATH} does not exist.")
        print("Run: python -m scripts.ci.check_config_schema --fix")
        return 1

    committed = SCHEMA_PATH.read_bytes().decode("utf-8").replace("\r\n", "\n")
    if committed != generated:
        print(f"ERROR: {SCHEMA_PATH.name} is out of date with argus/core/config_options.py.")
        print("Run: python -m scripts.ci.check_config_schema --fix")
        return 1

    print(f"{SCHEMA_PATH.name} is up to date.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

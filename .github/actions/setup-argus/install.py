"""Install Argus from this checkout, with every package it needs taken from uv.lock.

``pip install <checkout>`` alone picks the newest release of each dependency at
that moment, so a bad release would reach every user of our actions at once.
Here pip gets the exact versions and checksums from uv.lock and refuses
anything else. setuptools, which builds Argus and any dependency without a
ready-made wheel for this Python, is locked the same way. It goes into a
temporary folder, so it never touches the job's own setuptools.

Run it with the Python that should get Argus.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def requirements(packages: list[dict], needed: list[dict]) -> str:
    """pip requirements, with checksums, for ``needed`` and all they depend on."""
    lines: dict[str, str] = {}
    queue = list(needed)
    while queue:
        need = queue.pop()
        name = need["name"]
        if name in lines:
            continue
        matches = [p for p in packages if p["name"] == name]
        # A marker, an extra or a second version needs more care than this
        # script takes. The unit test hits this before a user does.
        if set(need) != {"name"} or len(matches) != 1:
            sys.exit(f"install.py can't read this uv.lock entry for {name}: {need}")
        package = matches[0]
        files = [*package.get("wheels", []), *([package["sdist"]] if "sdist" in package else [])]
        hashes = "".join(f" --hash={f['hash']}" for f in files)
        lines[name] = f"{name}=={package['version']}{hashes}"
        queue += package.get("dependencies", [])
    return "\n".join(sorted(lines.values())) + "\n"


def pip_install(*args: str, **env: str) -> None:
    # The pip that belongs to this Python.
    command = [sys.executable, "-P", "-m", "pip", "install", "--quiet", *args]
    done = subprocess.run(command, env={**os.environ, **env})
    if done.returncode:
        sys.exit(done.returncode)


def main() -> None:
    packages = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))["package"]
    argus = next(p for p in packages if p["name"] == "argus-security")
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        (tmp / "argus.txt").write_text(requirements(packages, argus["dependencies"]), encoding="utf-8")
        (tmp / "build.txt").write_text(
            requirements(packages, argus["dev-dependencies"]["build"]), encoding="utf-8"
        )
        build = str(tmp / "build")
        # --no-user: a runner that sets PIP_USER can't combine it with --target.
        pip_install("--require-hashes", "--no-user", "--target", build, "-r", str(tmp / "build.txt"))
        # With build isolation, pip would fetch the newest build tools, unchecked.
        pip_install("--no-build-isolation", "--require-hashes", "-r", str(tmp / "argus.txt"), PYTHONPATH=build)
        pip_install("--no-build-isolation", "--no-deps", str(ROOT), PYTHONPATH=build)


if __name__ == "__main__":
    main()

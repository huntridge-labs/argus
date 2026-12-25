"""Pure-logic readiness checks for registered scanners.

Extracted from `argus validate --check-tools` so the same logic can drive
`argus init` (so users see what's runnable on this machine right after
generating a config) and end-of-scan nudges (so a user who just got an
empty scan knows *why* and where to look). Nothing here prints, so
callers own their own formatting.
"""

from __future__ import annotations

from argus import container_runtime
from argus.preflight.report_body import ToolStatus


def resolve_image(image: str, registry: str) -> str:
    """Apply a registry override to an image reference."""
    if not registry or not image:
        return image
    parts = image.split("/", 1)
    if len(parts) == 2 and ("." in parts[0] or ":" in parts[0]):
        return f"{registry}/{parts[1]}"
    return f"{registry}/{image}"


def check_scanner_readiness(
    scanner_names: list[str],
    backend: str = "auto",
    registry: str = "",
    runtime: str | None = None,
) -> list[ToolStatus]:
    """Return a ToolStatus per scanner name.

    A scanner is available when (a) its local binary is installed, or
    (b) the backend allows containers, a container runtime is running and
    the scanner has an image. Unknown scanners are reported as unavailable with
    method="none" rather than raising, so callers can surface a full
    status table even when the config references typos.

    ``runtime`` is a ``container_runtime.runtime_state()`` result the caller
    already has; omit it to ask here.
    """
    from argus.containers import get_image
    from argus.preflight.network_deps import get_network_deps
    from argus.scanners import SCANNER_REGISTRY

    if runtime is None:
        runtime = "absent" if backend == "local" else container_runtime.runtime_state()
    statuses: list[ToolStatus] = []

    for name in scanner_names:
        net_deps = get_network_deps(name)
        cls = SCANNER_REGISTRY.get(name)
        if cls is None:
            statuses.append(ToolStatus(name, False, "none", network_deps=net_deps))
            continue

        scanner = cls()
        local = scanner.is_available()
        raw_image = get_image(name) or getattr(scanner, "container_image", "")
        image = resolve_image(raw_image, registry)

        if local:
            statuses.append(ToolStatus(name, True, "local", network_deps=net_deps))
        elif backend == "local":
            statuses.append(ToolStatus(name, False, "none", network_deps=net_deps))
        elif runtime != "running":
            # Keep the image: a registry check doesn't need the daemon
            statuses.append(
                ToolStatus(name, False, "none", image=image or None, network_deps=net_deps)
            )
        elif image:
            statuses.append(
                ToolStatus(name, True, "container", image=image, network_deps=net_deps)
            )
        else:
            statuses.append(ToolStatus(name, False, "none", network_deps=net_deps))

    return statuses


def summarize(statuses: list[ToolStatus]) -> dict[str, int]:
    """Bucket statuses by method for compact one-line summaries."""
    buckets = {"local": 0, "container": 0, "missing": 0}
    for s in statuses:
        if not s.available:
            buckets["missing"] += 1
        elif s.method == "local":
            buckets["local"] += 1
        elif s.method == "container":
            buckets["container"] += 1
    return buckets


def unavailable_names(statuses: list[ToolStatus]) -> list[str]:
    """Names of scanners that cannot run with the current setup."""
    return [s.name for s in statuses if not s.available]

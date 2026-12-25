"""Structured logging with colored console output and JSON log file.

Dual output:
  - Colored console on stderr (human-friendly)
  - One-JSON-object-per-line log file (machine-friendly evidence)

All output is run through secret masking before being emitted.
"""

import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

from argus.core.terminal_caps import supports_color

from .secrets import mask_secrets


# ---------------------------------------------------------------------------
# ANSI color codes (stdlib only, no external deps)
# ---------------------------------------------------------------------------

class _Colors:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    CYAN = "\033[36m"
    GRAY = "\033[90m"
    BG_RED = "\033[41m"
    BG_GREEN = "\033[42m"
    BG_YELLOW = "\033[43m"


_LEVEL_COLORS = {
    logging.DEBUG: _Colors.GRAY,
    logging.INFO: _Colors.CYAN,
    logging.WARNING: _Colors.YELLOW,
    logging.ERROR: _Colors.RED,
    logging.CRITICAL: _Colors.BG_RED + _Colors.BOLD,
}


# ---------------------------------------------------------------------------
# Formatters
# ---------------------------------------------------------------------------

class ColoredConsoleFormatter(logging.Formatter):
    """Colored formatter for terminal output. Masks secrets."""

    def __init__(self, use_color: bool = True):
        super().__init__()
        self._use_color = use_color

    def format(self, record: logging.LogRecord) -> str:
        # Mask the rendered output, NOT record.msg — see the note in
        # JsonLogFormatter.format() for why masking the format string
        # breaks ``%s`` substitution.
        ts = self.formatTime(record, "%H:%M:%S")
        name = record.name.replace("argus.", "")
        msg = mask_secrets(record.getMessage())

        if not self._use_color:
            return f"{ts} {record.levelname:<8} {name} {msg}"

        color = _LEVEL_COLORS.get(record.levelno, "")
        levelname = f"{color}{record.levelname:<8}{_Colors.RESET}"
        ts_colored = f"{_Colors.GRAY}{ts}{_Colors.RESET}"
        module = f"{_Colors.BLUE}{name}{_Colors.RESET}"
        return f"{ts_colored} {levelname} {module} {msg}"


class JsonLogFormatter(logging.Formatter):
    """Structured JSON formatter for log files. Masks secrets.

    Writes one JSON object per line (JSONL) for easy parsing.
    """

    def format(self, record: logging.LogRecord) -> str:
        # NOTE: do NOT mask ``record.msg`` directly. The msg is a
        # printf-style format string; if its non-whitespace section
        # matches a secret-masking pattern (e.g., ``"token: %s"`` matches
        # ``r"token[=:]\s*[^\s]+"``), masking turns the format string
        # into a literal with no placeholders, and the subsequent
        # ``record.getMessage()`` raises TypeError on ``%s`` substitution.
        # Mask the *rendered* message string below instead.
        entry: dict = {
            "timestamp": datetime.fromtimestamp(
                record.created, tz=timezone.utc
            ).isoformat(),
            "level": record.levelname,
            "module": record.name,
            "function": record.funcName,
            "line": record.lineno,
            # ``getMessage()`` re-renders the format string with
            # ``record.args`` interpolated back in. If a caller passed
            # a secret as a printf-style arg
            # (``logger.info("token: %s", real_token)``), that secret
            # never touched ``record.msg`` — only ``record.args`` — so
            # masking ``record.msg`` above wouldn't catch it. We mask
            # the *rendered* result to cover both paths.
            "message": mask_secrets(record.getMessage()),
        }
        # Include extra fields if present (scanner name, phase, etc.)
        for key in ("scanner", "phase", "image", "duration_ms"):
            if hasattr(record, key):
                entry[key] = getattr(record, key)
        # Defense-in-depth: walk the assembled entry and re-mask any
        # string a contributor might add to the ``extra`` set above
        # without remembering to mask first. ``mask_secrets_in_obj``
        # is idempotent — already-masked values pass through unchanged.
        from argus.audit.secrets import mask_secrets_in_obj
        return json.dumps(mask_secrets_in_obj(entry), default=str)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def get_logger(
    name: str = "argus",
    output_dir: str | Path | None = None,
    verbose: bool = False,
    quiet: bool = False,
) -> logging.Logger:
    """Get a configured argus logger with colored console + JSON file output.

    Console level resolution (verbose wins over quiet on conflict):
      - ``verbose=True``   → DEBUG
      - ``quiet=True``     → WARNING (per-phase progress lines suppressed)
      - neither            → INFO (default)

    If *output_dir* is provided, writes structured JSON logs to
    ``{output_dir}/argus.log`` alongside scan results — the file
    handler always captures DEBUG regardless of console level, so
    ``--quiet`` mutes the terminal without losing audit fidelity.

    The logger is created once per *name*; subsequent calls with the same
    name return the existing logger without adding duplicate handlers.
    """
    console_level = (
        logging.DEBUG if verbose
        else (logging.WARNING if quiet else logging.INFO)
    )

    logger = logging.getLogger(name)
    if logger.handlers:
        # Existing loggers should still honor a later verbose / quiet
        # change, especially when shared across command flows.
        for handler in logger.handlers:
            if isinstance(handler, logging.StreamHandler):
                if handler.level != console_level:
                    handler.setLevel(console_level)

        # Add file logging if this call requests it and none exists yet.
        has_file_handler = any(
            isinstance(handler, logging.FileHandler)
            for handler in logger.handlers
        )
        if output_dir and not has_file_handler:
            log_dir = Path(output_dir)
            log_dir.mkdir(parents=True, exist_ok=True)
            log_path = log_dir / "argus.log"
            file_handler = logging.FileHandler(
                log_path, mode="a", encoding="utf-8"
            )
            file_handler.setLevel(logging.DEBUG)
            file_handler.setFormatter(JsonLogFormatter())
            logger.addHandler(file_handler)

        return logger

    logger.setLevel(logging.DEBUG)

    # Console handler — colored, level resolved above
    # (DEBUG when verbose, WARNING when quiet, INFO otherwise).
    use_color = supports_color(sys.stderr)
    console = logging.StreamHandler(sys.stderr)
    console.setLevel(console_level)
    console.setFormatter(ColoredConsoleFormatter(use_color=use_color))
    logger.addHandler(console)

    # File handler -- JSON, DEBUG level (captures everything)
    if output_dir:
        log_dir = Path(output_dir)
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / "argus.log"
        file_handler = logging.FileHandler(
            log_path, mode="a", encoding="utf-8"
        )
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(JsonLogFormatter())
        logger.addHandler(file_handler)

    return logger

# SPDX-License-Identifier: MIT
# Copyright (c) 2026 William / Analyst Toolkit (ATK)
"""File logging for the ATK fork.

Every command, web request and MCP tool call is written to
<GRIMOIRE_HOME>/logs/atk_grimoire.log (rotating, 5 x 2 MB), beside the code -
never to C:\\ or a user-profile folder unless GRIMOIRE_HOME points there.

Logging never writes to stdout: the MCP server uses stdout for JSON-RPC, so a
stray print there would corrupt the protocol stream. If the log folder cannot
be created, logging silently falls back to a no-op rather than crashing.

Set GRIMOIRE_LOG_LEVEL=DEBUG for more detail (default INFO).
"""
import logging
import logging.handlers
import os

from . import config

_ROOT = "atk_grimoire"
_configured = False


def _configure():
    global _configured
    if _configured:
        return
    _configured = True
    root = logging.getLogger(_ROOT)
    root.propagate = False
    level = os.environ.get("GRIMOIRE_LOG_LEVEL", "INFO").upper()
    root.setLevel(getattr(logging, level, logging.INFO))
    try:
        config.LOG_DIR.mkdir(parents=True, exist_ok=True)
        h = logging.handlers.RotatingFileHandler(
            config.LOG_DIR / "atk_grimoire.log", maxBytes=2_000_000,
            backupCount=5, encoding="utf-8")
        h.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)-7s [%(name)s] %(message)s"))
        root.addHandler(h)
    except OSError:
        root.addHandler(logging.NullHandler())


def get(name: str) -> logging.Logger:
    """Return a child logger, e.g. get('mcp') -> 'atk_grimoire.mcp'."""
    _configure()
    return logging.getLogger(f"{_ROOT}.{name}")


class _Tee:
    """Console stream that also copies every line into a log file (ANSI colour
    codes stripped). Anything it does not override goes to the real stream."""

    def __init__(self, stream, fh):
        self._stream, self._fh = stream, fh

    def write(self, s):
        n = self._stream.write(s)
        try:
            self._fh.write(_ANSI.sub("", s))
            self._fh.flush()
        except (OSError, ValueError):
            pass
        return n

    def flush(self):
        self._stream.flush()

    def __getattr__(self, name):
        return getattr(self._stream, name)


import re as _re  # noqa: E402  (kept next to its only use)
_ANSI = _re.compile(r"\x1b\[[0-9;]*m")


def tee_stdout(filename: str):
    """Copy everything this command prints into logs/<filename> (overwritten
    each run). Never used for `mcp`, whose stdout is the JSON-RPC channel."""
    import sys
    try:
        config.LOG_DIR.mkdir(parents=True, exist_ok=True)
        fh = open(config.LOG_DIR / filename, "w", encoding="utf-8")
    except OSError:
        return
    sys.stdout = _Tee(sys.stdout, fh)

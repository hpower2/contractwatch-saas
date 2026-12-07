"""Unbuffered, timestamped logging for ContractWatch."""

from __future__ import annotations

import datetime
import sys
import threading

_LOG_LOCK = threading.Lock()


def log(level: str, component: str, message: str) -> None:
    """Emit a timestamped [HH:MM:SS] log line with immediate flush."""
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    line = f"[{ts}] [{level.upper():5s}] [{component}] {message}"
    with _LOG_LOCK:
        print(line, file=sys.stdout, flush=True)


def info(component: str, message: str) -> None:
    log("INFO", component, message)


def warn(component: str, message: str) -> None:
    log("WARN", component, message)


def error(component: str, message: str) -> None:
    log("ERROR", component, message)

"""Structured logging: one line per event, written to stdout as `key=value` pairs.

`configure_logging(level)` replaces the root logger's handlers with a single handler that uses
`KeyValueFormatter`. A line looks like:
    2026-11-22T00:50:00 INFO    app.main sentinel_started env='development'
Extra fields passed with `log.info("event_name", extra={...})` are appended as key=value
pairs, which makes the logs easy to read and to search. Exceptions are appended below the line.
The noisy uvicorn access log is reduced to warnings.

Rule for everything that logs: never write secrets, tokens, passwords or raw sample content.
Log identifiers, counts and reasons instead (for example the analysis id or a sample hash).
"""

from __future__ import annotations

import logging
import sys

_RESERVED = set(logging.LogRecord("", 0, "", 0, "", (), None).__dict__) | {"message", "asctime"}


class KeyValueFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        record.message = record.getMessage()
        extras = " ".join(
            f"{k}={v!r}" for k, v in record.__dict__.items() if k not in _RESERVED
        )
        base = f"{self.formatTime(record, '%Y-%m-%dT%H:%M:%S')} {record.levelname:<7} {record.name} {record.message}"
        line = f"{base} {extras}".rstrip()
        if record.exc_info:
            line += "\n" + self.formatException(record.exc_info)
        return line


def configure_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(KeyValueFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)

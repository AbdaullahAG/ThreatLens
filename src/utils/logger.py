"""
Logger — console logging that never prints configured credentials.
"""

from __future__ import annotations

import logging
import traceback
from typing import Iterable

from rich.logging import RichHandler

from src.utils.security import redact_secrets


class _RedactingFilter(logging.Filter):
    """Remove known secret values from every record, whichever library wrote it."""

    def __init__(self) -> None:
        super().__init__()
        self.secrets: tuple[str, ...] = ()

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact_secrets(record.getMessage(), *self.secrets)
        record.args = ()
        if record.exc_info:
            # A traceback can quote a request URL, and with it a key.
            lines = traceback.format_exception(*record.exc_info)
            text = "".join(lines).rstrip().split("\n")
            record.msg += "\n" + "\n".join(redact_secrets(line, *self.secrets) for line in text)
            record.exc_info = record.exc_text = None
        return True


_redaction = _RedactingFilter()


def protect_secrets(values: Iterable[str]) -> None:
    """Register credential values that must not appear in any log line."""
    _redaction.secrets = tuple(value for value in values if value)


def setup_logger(verbose: bool = False) -> logging.Logger:
    handler = RichHandler(show_path=verbose, markup=False)
    handler.addFilter(_redaction)
    # HTTP libraries log full request URLs, including keys sent as parameters,
    # so only ThreatLens itself becomes more verbose.
    logging.basicConfig(level=logging.WARNING, format="%(message)s", datefmt="[%X]", handlers=[handler])
    logger = logging.getLogger("threatlens")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    return logger

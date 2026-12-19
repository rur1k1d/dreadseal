from __future__ import annotations

import logging

from dreadseal.core.redact import redact_string


class RedactingFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        original_msg = record.msg
        original_args = record.args
        try:
            rendered = record.getMessage()
            record.msg = redact_string(rendered)
            record.args = ()
            formatted = super().format(record)
            return redact_string(formatted)
        finally:
            record.msg = original_msg
            record.args = original_args


def setup_logging(level: int = logging.INFO, name: str = "dreadseal") -> logging.Logger:
    logger = logging.getLogger(name)
    logger.setLevel(level)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(RedactingFormatter("%(levelname)s %(name)s: %(message)s"))
        logger.addHandler(handler)
    logger.propagate = False
    return logger


def get_logger(name: str = "dreadseal") -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        return setup_logging(name=name)
    return logger

"""Structured logging configuration with PII and credential redaction."""

import logging
import re

_EMAIL_REGEX = re.compile(r"([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
_SECRET_REGEX = re.compile(
    r"(?i)(api[_-]?key|token|password|secret|authorization)\s*[:=]\s*\S+"
)


def redact_sensitive_text(text: str) -> str:
    """Mask email local-parts and credential-like values before logging."""
    masked = _EMAIL_REGEX.sub(r"\1***@\2", text)
    return _SECRET_REGEX.sub(r"\1=[REDACTED]", masked)


class SensitiveDataFilter(logging.Filter):
    """Logging filter that scrubs sensitive strings from log messages."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_sensitive_text(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    redact_sensitive_text(arg) if isinstance(arg, str) else arg
                    for arg in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    key: redact_sensitive_text(val) if isinstance(val, str) else val
                    for key, val in record.args.items()
                }
        return True


def configure_logging(level: str = "INFO") -> logging.Logger:
    """Configure application logger with redaction filter."""
    logger = logging.getLogger("jobtruth")
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    logger.setLevel(numeric_level)

    if not logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)s | %(name)s | %(message)s"
        )
        handler.setFormatter(formatter)
        handler.addFilter(SensitiveDataFilter())
        logger.addHandler(handler)

    logger.propagate = False
    return logger

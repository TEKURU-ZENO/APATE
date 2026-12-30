"""Structured JSON logging with OpenTelemetry-compatible trace correlation (P1-23)."""

from __future__ import annotations

import json
import logging
import sys
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

from backend.config.secrets import redact_secrets

request_id_ctx: ContextVar[str | None] = ContextVar("apate_request_id", default=None)
trace_id_ctx: ContextVar[str | None] = ContextVar("apate_trace_id", default=None)
assessment_id_ctx: ContextVar[str | None] = ContextVar("apate_assessment_id", default=None)

_STANDARD_LOG_ATTRS: frozenset[str] = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "module",
        "msecs",
        "message",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "thread",
        "threadName",
        "taskName",
    }
)


class StructuredJSONFormatter(logging.Formatter):
    """Formats log records as single-line JSON with secret redaction and trace context."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_secrets(record.getMessage()),
        }

        req_id = request_id_ctx.get()
        if req_id:
            payload["request_id"] = req_id
        tr_id = trace_id_ctx.get()
        if tr_id:
            payload["trace_id"] = tr_id
        asm_id = assessment_id_ctx.get()
        if asm_id:
            payload["assessment_id"] = asm_id

        extra_fields = {
            key: value
            for key, value in record.__dict__.items()
            if key not in _STANDARD_LOG_ATTRS and not key.startswith("_")
        }
        if extra_fields:
            payload["context"] = redact_secrets(extra_fields)

        if record.exc_info:
            payload["exception"] = redact_secrets(self.formatException(record.exc_info))

        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO", log_format: str = "json") -> None:
    """Configure root logging handlers with structured JSON or readable text output."""
    root = logging.getLogger()
    root.setLevel(level.upper())
    root.handlers.clear()

    handler = logging.StreamHandler(sys.stdout)
    if log_format == "json":
        handler.setFormatter(StructuredJSONFormatter())
    else:
        handler.setFormatter(
            logging.Formatter("%(asctime)s | %(levelname)-8s | %(name)s | %(message)s")
        )
    root.addHandler(handler)

    # Keep verbose third-party loggers aligned without drowning app logs
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)


def get_logger(name: str) -> logging.Logger:
    """Return a module-scoped logger."""
    return logging.getLogger(name)

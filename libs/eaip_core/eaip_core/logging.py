"""Structured JSON logging with correlation context.

Every log line is a single JSON object on stdout, ready for Loki/ELK. The
correlation ID and acting user propagate via contextvars so all services in
one request chain share them (the gateway propagates ``X-Correlation-ID``).
"""

from __future__ import annotations

import contextvars
import json
import logging
import os
import sys
from typing import Any

from .ids import new_id
from .timeutils import iso, utcnow

__all__ = [
    "configure_logging",
    "get_logger",
    "set_correlation_id",
    "current_correlation_id",
    "set_user",
    "current_user_id",
    "log_event",]

_correlation_id: contextvars.ContextVar[str] = contextvars.ContextVar("correlation_id", default="")
_user_id: contextvars.ContextVar[str] = contextvars.ContextVar("user_id", default="")

_RESERVED = {
    "name", "msg", "args", "levelname", "levelno", "pathname", "filename",
    "module", "exc_info", "exc_text", "stack_info", "lineno", "funcName",
    "created", "msecs", "relativeCreated", "thread", "threadName",
    "processName", "process", "taskName", "message", "asctime",}

class JsonFormatter(logging.Formatter):
    """Render log records as single-line JSON."""
 
    def __init__(self, service: str = "") -> None:
        super().__init__()
        self.service = service or os.environ.get("EAIP_SERVICE_NAME", "")

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": iso(utcnow()),
            "level": record.levelname,
            "service": self.service,
            "logger": record.name,
            "msg": record.getMessage(),}
        cid = _correlation_id.get()
        if cid:
            payload["correlation_id"] = cid
        uid = _user_id.get()
        if uid:
            payload["user_id"] = uid
        # Structured extras: logger.info("...", extra={"event": "...", "detail": {...}})
        for key, value in record.__dict__.items():
            if key in ("event", "detail") and key not in payload:
                payload[key] = value
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        try:
            return json.dumps(payload, default=str, ensure_ascii=False)
        except (TypeError, ValueError):
            return json.dumps({"ts": payload["ts"], "level": "ERROR", "msg": "unserializable log payload"})


def configure_logging(level: str | int | None = None, service: str = "") -> None:
    """Install the JSON formatter on the root logger (idempotent)."""
    root = logging.getLogger()
    if getattr(root, "_eaip_configured", False):
        return
    resolved = level if level is not None else os.environ.get("EAIP_LOG_LEVEL", "INFO")
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter(service=service))
    root.handlers[:] = [handler]
    root.setLevel(resolved if isinstance(resolved, int) else getattr(logging, str(resolved).upper(), logging.INFO))
    root._eaip_configured = True  # type: ignore[attr-defined]


def get_logger(name: str) -> logging.Logger:
    configure_logging()
    return logging.getLogger(name)


def set_correlation_id(correlation_id: str | None = None) -> str:
    """Set (or create) the correlation ID for this context; returns it."""
    cid = correlation_id or new_id("cor")
    _correlation_id.set(cid)
    return cid


def current_correlation_id() -> str:
    return _correlation_id.get()


def set_user(user_id: str) -> None:
    _user_id.set(user_id or "")


def current_user_id() -> str:
    return _user_id.get()


def log_event(logger: logging.Logger, event: str, level: int = logging.INFO, **fields: Any) -> None:
    """Emit a structured event with arbitrary JSON-serializable fields."""
    logger.log(level, event, extra={"event": event, "detail": fields or None})

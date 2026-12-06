"""Stderr-only logging and structured audit log helpers for KacaSQL.

IMPORTANT: MCP v1 uses `stdio` transport. Never write logs to `stdout`.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone
from typing import Any


from kacasql.core.audit import get_audit_writer, prepare_sql_for_audit
from kacasql.core.errors import sanitize_message

_DRIVER_LOGGERS_TO_SANITIZE: tuple[str, ...] = ("psycopg.pool", "psycopg", "aiomysql", "pymysql")


class SanitizingFilter(logging.Filter):
    """Logging filter that strips DSNs, passwords, usernames, and hosts from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        record.msg = sanitize_message(rendered)
        record.args = ()
        if record.exc_text:
            record.exc_text = sanitize_message(record.exc_text)
        return True


def _build_stderr_handler() -> logging.Handler:
    handler = logging.StreamHandler(sys.stderr)
    formatter = logging.Formatter(
        fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
    )
    handler.setFormatter(formatter)
    handler.addFilter(SanitizingFilter())
    return handler


def configure_driver_logging() -> None:
    """Suppress noisy driver retry logs and sanitize any emitted driver errors.

    Prevents `psycopg.pool` from falling through to `logging.lastResort` and printing
    raw libpq errors (which can contain plaintext passwords or hosts) to stderr.
    """
    for logger_name in _DRIVER_LOGGERS_TO_SANITIZE:
        driver_logger = logging.getLogger(logger_name)
        driver_logger.setLevel(logging.ERROR)
        driver_logger.propagate = False

        if not any(isinstance(f, SanitizingFilter) for f in driver_logger.filters):
            driver_logger.addFilter(SanitizingFilter())
        if not driver_logger.handlers:
            driver_logger.addHandler(_build_stderr_handler())


def configure_logging(level: int = logging.INFO) -> logging.Logger:
    """Configure the `kacasql` logger and driver loggers to emit sanitized logs to stderr."""
    logger = logging.getLogger("kacasql")
    logger.setLevel(level)
    logger.propagate = False

    if not logger.handlers:
        logger.addHandler(_build_stderr_handler())

    configure_driver_logging()
    return logger


def audit_log(
    *,
    tool: str,
    connection_id: str | None,
    status: str,
    duration_ms: float,
    row_count: int | None = None,
    detail: str | None = None,
    raw_sql: str | None = None,
    dialect: str = "postgres",
    ast_status: str | None = None,
    block_reason: str | None = None,
    truncated: bool | None = None,
    truncation_reason: str | None = None,
) -> None:
    """Emit a structured JSON audit record to stderr and optional local JSONL file without sensitive values."""
    logger = logging.getLogger("kacasql.audit")
    writer = get_audit_writer()

    record: dict[str, Any] = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "tool": tool,
        "connection_id": connection_id,
        "status": status,
        "duration_ms": round(duration_ms, 2),
    }
    if row_count is not None:
        record["row_count"] = row_count
    if ast_status is not None:
        record["ast_status"] = ast_status
    if block_reason is not None:
        record["block_reason"] = sanitize_message(block_reason)
    if truncated is not None:
        record["truncated"] = truncated
    if truncation_reason is not None:
        record["truncation_reason"] = truncation_reason
    if detail is not None:
        record["detail"] = sanitize_message(detail)

    if raw_sql is not None:
        redact_literals = writer.config.redact_sql_literals if writer is not None else True
        max_sql_chars = writer.config.max_sql_chars if writer is not None else 2000
        field_name, prepared_sql, sql_hash = prepare_sql_for_audit(
            raw_sql,
            dialect=dialect,
            redact_literals=redact_literals,
            max_sql_chars=max_sql_chars,
        )
        record[field_name] = prepared_sql
        record["sql_hash"] = sql_hash

    logger.info(json.dumps(record, ensure_ascii=False))
    if writer is not None and writer.enabled:
        writer.write_record(record)

"""Stderr-only logging and structured audit log helpers for KacaSQL.

IMPORTANT: MCP v1 uses `stdio` transport. Never write logs to `stdout`.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone
from typing import Any


def configure_logging(level: int = logging.INFO) -> logging.Logger:
    """Configure the `kacasql` logger to emit strictly to stderr."""
    logger = logging.getLogger("kacasql")
    logger.setLevel(level)
    logger.propagate = False

    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        formatter = logging.Formatter(
            fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%SZ",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)

    return logger


def audit_log(
    *,
    tool: str,
    connection_id: str | None,
    status: str,
    duration_ms: float,
    row_count: int | None = None,
    detail: str | None = None,
) -> None:
    """Emit a structured JSON audit record to stderr without sensitive values."""
    logger = logging.getLogger("kacasql.audit")
    record: dict[str, Any] = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "tool": tool,
        "connection_id": connection_id,
        "status": status,
        "duration_ms": round(duration_ms, 2),
    }
    if row_count is not None:
        record["row_count"] = row_count
    if detail is not None:
        record["detail"] = detail
    logger.info(json.dumps(record, ensure_ascii=False))

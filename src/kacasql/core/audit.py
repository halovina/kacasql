"""Privacy-first local JSONL audit trail with SQL literal redaction and safe rotation (v1.1)."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
from pathlib import Path
from typing import Any

import sqlglot
from sqlglot import exp

from kacasql.core.config import AuditConfig
from kacasql.core.errors import sanitize_message

logger = logging.getLogger("kacasql.audit.file")

_FALLBACK_STRING_LITERAL_RE = re.compile(r"'(?:''|[^'])*'")
_FALLBACK_LONG_NUMBER_RE = re.compile(r"\b\d{4,}\b")


def redact_sql_literals(sql: str, *, dialect: str = "postgres") -> str:
    """Replace string and numeric literals with `?` via sqlglot AST to prevent PII leakage in logs.

    Falls back to safe regex redaction when the SQL cannot be parsed (e.g., syntax error or blocked).
    """
    cleaned = sql.strip()
    if not cleaned:
        return ""

    try:
        expressions = sqlglot.parse(cleaned, read=dialect)
        redacted_parts: list[str] = []
        for expr in expressions:
            if expr is None:
                continue
            # Render a literal `?` (not the dialect placeholder such as PostgreSQL `%s`) so the same
            # query yields the same template and `sql_hash` on every engine.
            transformed = expr.transform(
                lambda node: exp.Var(this="?") if isinstance(node, exp.Literal) else node
            )
            redacted_parts.append(transformed.sql(dialect=dialect))
        if redacted_parts:
            return sanitize_message("; ".join(redacted_parts))
    except Exception:
        pass

    # Fallback redaction for unparseable / malformed SQL
    masked = _FALLBACK_STRING_LITERAL_RE.sub("'?'", cleaned)
    masked = _FALLBACK_LONG_NUMBER_RE.sub("?", masked)
    return sanitize_message(masked)


def sql_fingerprint_hash(sql_text: str) -> str:
    """Return a short SHA-256 hex digest (16 chars) for correlating audit records."""
    normalized = " ".join(sql_text.split())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


def prepare_sql_for_audit(
    raw_sql: str,
    *,
    dialect: str = "postgres",
    redact_literals: bool = True,
    max_sql_chars: int = 2000,
) -> tuple[str, str, str]:
    """Prepare SQL for audit logging.

    Returns `(field_name, sql_value, sql_hash)` where `field_name` is `'sql_template'`
    when redacted or `'raw_sql'` when verbatim logging is explicitly enabled.
    """
    if redact_literals:
        field_name = "sql_template"
        processed = redact_sql_literals(raw_sql, dialect=dialect)
    else:
        field_name = "raw_sql"
        processed = sanitize_message(raw_sql.strip())

    digest = sql_fingerprint_hash(processed)
    if len(processed) > max_sql_chars:
        processed = f"{processed[:max_sql_chars]}... [truncated]"
    return field_name, processed, digest


class LocalAuditWriter:
    """Thread-safe, fail-safe, size-capped local JSONL audit writer with 0600 file permissions."""

    def __init__(self, config: AuditConfig) -> None:
        self._config = config
        self._lock = threading.Lock()
        self._path: Path | None = (
            Path(config.audit_log_path).expanduser()
            if config.audit_log_path and config.audit_log_path.strip()
            else None
        )

    @property
    def config(self) -> AuditConfig:
        return self._config

    @property
    def enabled(self) -> bool:
        return self._path is not None

    def _rotate_if_needed(self, path: Path) -> None:
        if not path.exists():
            return
        try:
            size = path.stat().st_size
        except OSError:
            return
        if size >= self._config.max_bytes:
            backup = Path(f"{path}.1")
            os.replace(path, backup)

    def write_record(self, record: dict[str, Any]) -> None:
        """Append a single JSONL audit record. Never raises on I/O failure."""
        if self._path is None:
            return

        line = json.dumps(record, ensure_ascii=False) + "\n"
        try:
            with self._lock:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                self._rotate_if_needed(self._path)
                is_new = not self._path.exists()
                with self._path.open("a", encoding="utf-8") as fh:
                    fh.write(line)
                if is_new and os.name == "posix":
                    try:
                        os.chmod(self._path, 0o600)
                    except OSError:
                        pass
        except Exception as exc:
            logger.warning("Failed to write local audit record to '%s': %s", self._path, exc)


_ACTIVE_AUDIT_WRITER: LocalAuditWriter | None = None


def configure_audit_writer(config: AuditConfig | None) -> LocalAuditWriter | None:
    """Configure (or reset) the active process-wide local JSONL audit writer."""
    global _ACTIVE_AUDIT_WRITER
    _ACTIVE_AUDIT_WRITER = LocalAuditWriter(config) if config is not None else None
    return _ACTIVE_AUDIT_WRITER


def get_audit_writer() -> LocalAuditWriter | None:
    """Return the active local JSONL audit writer, if configured."""
    return _ACTIVE_AUDIT_WRITER

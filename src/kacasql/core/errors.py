"""Structured, LLM-friendly exceptions and error sanitization for KacaSQL."""

from __future__ import annotations

import re
from typing import Any

# Patterns that may contain credentials, hostnames, or connection strings.
_SENSITIVE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(postgres(?:ql)?|mysql(?:\+\w+)?|ssh)://[^\s'\"`]+", re.IGNORECASE),
        r"\1://***REDACTED***",
    ),
    (
        re.compile(r"(password|passwd|pwd|passphrase|secret|token)\s*=\s*[^\s;,'\"]+", re.IGNORECASE),
        r"\1=***REDACTED***",
    ),
    # libpq URI percent-encoding error echoes raw password/userinfo token
    (
        re.compile(r'(invalid percent-encoded token:\s*)"[^"]*"', re.IGNORECASE),
        r'\1"***REDACTED***"',
    ),
    (
        re.compile(r"(invalid percent-encoded token:\s*)[^\s,;\"']+", re.IGNORECASE),
        r"\1***REDACTED***",
    ),
    # libpq conninfo parsing error may echo raw credential fragments
    (
        re.compile(r'(missing "=" after\s+)"[^"]*"(\s+in connection info string)', re.IGNORECASE),
        r'\1"***REDACTED***"\2',
    ),
    # libpq connection failure host/port leakage
    (
        re.compile(r'(connection to server at\s+)"[^"]+"(?:,\s*port\s+\d+)?', re.IGNORECASE),
        r'\1"***REDACTED***"',
    ),
    (
        re.compile(
            r"(host:\s*)'[^']+'(?:,\s*port:\s*'[^']+')?(?:,\s*hostaddr:\s*'[^']+')?",
            re.IGNORECASE,
        ),
        r"\1'***REDACTED***'",
    ),
    # PostgreSQL / MySQL auth & connection host/username leakage
    (
        re.compile(r"(Can't connect to MySQL server on\s+)'[^']+'", re.IGNORECASE),
        r"\1'***REDACTED***'",
    ),
    (
        re.compile(r"(Access denied for user\s+)'[^']+'@'[^']+'", re.IGNORECASE),
        r"\1'***REDACTED***'@'***REDACTED***'",
    ),
    (
        re.compile(r'(for user\s+)"[^"]+"', re.IGNORECASE),
        r'\1"***REDACTED***"',
    ),
    (
        re.compile(r"(for user\s+)'[^']+'", re.IGNORECASE),
        r"\1'***REDACTED***'",
    ),
)


def sanitize_message(message: str) -> str:
    """Remove any accidental DSN or credential fragments from error messages."""
    sanitized = message
    for pattern, replacement in _SENSITIVE_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized


class KacaSQLError(Exception):
    """Base exception for all KacaSQL errors with LLM-friendly hints."""

    error_type: str = "kacasql_error"

    def __init__(self, message: str, *, hint: str | None = None) -> None:
        self.message = sanitize_message(message)
        self.hint = sanitize_message(hint) if hint else None
        super().__init__(self.message)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "error": True,
            "error_type": self.error_type,
            "message": self.message,
        }
        if self.hint:
            payload["hint"] = self.hint
        return payload


class ConfigError(KacaSQLError):
    """Raised when configuration file or environment variables are invalid."""

    error_type = "config_error"


class ConnectionNotFoundError(KacaSQLError):
    """Raised when the requested connection_id does not exist."""

    error_type = "connection_not_found"


class AmbiguousConnectionError(KacaSQLError):
    """Raised when connection_id is omitted but multiple connections are configured."""

    error_type = "ambiguous_connection"


class SQLGuardError(KacaSQLError):
    """Raised when a SQL statement violates strict read-only guardrails."""

    error_type = "sql_guard_rejected"


class AccessControlError(KacaSQLError):
    """Raised when a query or tool accesses a disallowed schema or blocked table."""

    error_type = "access_control_rejected"


class PlanGuardError(KacaSQLError):
    """Raised when pre-flight EXPLAIN detects a full table scan exceeding threshold."""

    error_type = "plan_guard_rejected"

    def __init__(
        self,
        message: str,
        *,
        hint: str | None = None,
        offending_scans: list[dict[str, Any]] | None = None,
    ) -> None:
        super().__init__(message, hint=hint)
        self.offending_scans = offending_scans or []

    def to_dict(self) -> dict[str, Any]:
        payload = super().to_dict()
        if self.offending_scans:
            payload["offending_scans"] = self.offending_scans
        return payload


class QueryTimeoutError(KacaSQLError):
    """Raised when a query exceeds the configured statement timeout."""

    error_type = "query_timeout"


class DatabaseExecutionError(KacaSQLError):
    """Raised when the underlying database returns an error during execution."""

    error_type = "database_error"


class TunnelError(KacaSQLError):
    """Raised when establishing or maintaining an SSH bastion tunnel fails."""

    error_type = "tunnel_error"


def format_error_for_llm(exc: Exception) -> dict[str, Any]:
    """Convert any exception into a safe, structured dict for MCP tool responses."""
    if isinstance(exc, KacaSQLError):
        return exc.to_dict()
    return {
        "error": True,
        "error_type": "internal_error",
        "message": sanitize_message(str(exc) or exc.__class__.__name__),
        "hint": "Check server logs on stderr for details.",
    }

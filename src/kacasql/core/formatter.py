"""Result formatting: PII column masking, JSON-safe serialization, and cell truncation."""

from __future__ import annotations

import datetime
import decimal
import fnmatch
import ipaddress
import json
import uuid
from typing import Any, Sequence

MASKED_VALUE = "***MASKED***"


def is_column_masked(column_name: str, masked_patterns: Sequence[str]) -> bool:
    """Case-insensitive glob match against configured masked column patterns."""
    lowered = column_name.lower()
    return any(fnmatch.fnmatchcase(lowered, pattern.lower()) for pattern in masked_patterns)


def serialize_value(value: Any) -> Any:
    """Convert non-JSON-native database values into JSON-serializable equivalents."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, decimal.Decimal):
        return str(value)
    if isinstance(value, (datetime.datetime, datetime.date, datetime.time)):
        return value.isoformat()
    if isinstance(value, datetime.timedelta):
        return str(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        return f"<bytes: {len(raw)} bytes>"
    if isinstance(
        value,
        (
            ipaddress.IPv4Address,
            ipaddress.IPv6Address,
            ipaddress.IPv4Network,
            ipaddress.IPv6Network,
        ),
    ):
        return str(value)
    if isinstance(value, dict):
        return {str(k): serialize_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [serialize_value(item) for item in value]
    return str(value)


def truncate_cell(value: Any, max_cell_chars: int) -> Any:
    """Truncate overly long strings or JSON structures to protect the LLM context window."""
    if value is None or isinstance(value, (bool, int, float)):
        return value

    if isinstance(value, str):
        total = len(value)
        if total > max_cell_chars:
            return f"{value[:max_cell_chars]}... [truncated, total {total} chars]"
        return value

    if isinstance(value, (dict, list)):
        serialized = json.dumps(value, ensure_ascii=False, default=str)
        total = len(serialized)
        if total > max_cell_chars:
            return f"{serialized[:max_cell_chars]}... [truncated, total {total} chars]"
        return value

    as_str = str(value)
    total = len(as_str)
    if total > max_cell_chars:
        return f"{as_str[:max_cell_chars]}... [truncated, total {total} chars]"
    return as_str


def format_rows(
    columns: Sequence[str],
    rows: Sequence[Sequence[Any]],
    *,
    masked_patterns: Sequence[str],
    max_cell_chars: int = 1000,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Apply PII masking, JSON-safe serialization, and cell truncation to query rows.

    Returns `(formatted_rows, masked_columns_applied)`.
    """
    col_list = list(columns)
    masked_flags = [is_column_masked(col, masked_patterns) for col in col_list]
    masked_applied = list(dict.fromkeys(col for col, is_m in zip(col_list, masked_flags) if is_m))

    formatted: list[dict[str, Any]] = []
    for row in rows:
        record: dict[str, Any] = {}
        for idx, col_name in enumerate(col_list):
            if masked_flags[idx]:
                record[col_name] = MASKED_VALUE
            else:
                raw_val = row[idx] if idx < len(row) else None
                serialized = serialize_value(raw_val)
                record[col_name] = truncate_cell(serialized, max_cell_chars)
        formatted.append(record)

    return formatted, masked_applied

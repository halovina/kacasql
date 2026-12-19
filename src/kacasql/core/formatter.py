"""Result formatting: column & value PII masking, JSON-safe serialization, cell & payload truncation."""

from __future__ import annotations

import datetime
import decimal
import fnmatch
import ipaddress
import json
import re
import uuid
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Sequence

if TYPE_CHECKING:
    from kacasql.core.config import PIIValuePatternConfig

MASKED_VALUE = "***MASKED***"

# Built-in ReDoS-safe compiled regexes for value-level PII redaction.
BUILTIN_PII_VALUE_PATTERNS: dict[str, re.Pattern[str]] = {
    # Visa/Mastercard/Amex/Discover or 16-digit dashed/spaced card numbers
    "credit_card": re.compile(
        r"\b(?:\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}|4\d{12}(?:\d{3})?|5[1-5]\d{14}|3[47]\d{13}|6(?:011|5\d{2})\d{12})\b"
    ),
    # Standard 3-segment JWT tokens (header.payload.signature)
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    # Indonesian 16-digit NIK (starts with valid province code 11-94)
    "id_nik": re.compile(
        r"\b(?:1[1-9]|21|[37][1-6]|5[1-3]|6[1-5]|[89][12])\d{14}\b"
    ),
    # Indonesian formatted NPWP (XX.XXX.XXX.X-XXX.XXX)
    "id_npwp": re.compile(r"\b\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}\b"),
    # Email addresses inside free-text or JSONB columns
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
}


def compile_value_pii_patterns(
    presets: Sequence[str] = (),
    custom_patterns: Sequence[PIIValuePatternConfig] = (),
) -> list[tuple[str, re.Pattern[str]]]:
    """Build ordered list of `(pattern_name, compiled_regex)` for value-level PII redaction."""
    compiled: list[tuple[str, re.Pattern[str]]] = []
    seen: set[str] = set()

    for preset in presets:
        if preset in BUILTIN_PII_VALUE_PATTERNS and preset not in seen:
            compiled.append((preset, BUILTIN_PII_VALUE_PATTERNS[preset]))
            seen.add(preset)

    for custom in custom_patterns:
        compiled.append((custom.name, re.compile(custom.pattern)))

    return compiled


def redact_value_pii(
    value: Any,
    compiled_patterns: Sequence[tuple[str, re.Pattern[str]]],
) -> tuple[Any, int]:
    """Recursively redact sensitive value patterns inside strings, dicts, and lists.

    Returns `(redacted_value, redaction_count)`.
    """
    if not compiled_patterns or value is None or isinstance(value, (bool, int, float)):
        return value, 0

    if isinstance(value, str):
        total_hits = 0
        current = value
        for name, pattern in compiled_patterns:
            current, hits = pattern.subn(f"[REDACTED:{name}]", current)
            total_hits += hits
        return current, total_hits

    if isinstance(value, dict):
        total_hits = 0
        out_dict: dict[str, Any] = {}
        for k, v in value.items():
            redacted_v, hits = redact_value_pii(v, compiled_patterns)
            out_dict[k] = redacted_v
            total_hits += hits
        return out_dict, total_hits

    if isinstance(value, list):
        total_hits = 0
        out_list: list[Any] = []
        for item in value:
            redacted_item, hits = redact_value_pii(item, compiled_patterns)
            out_list.append(redacted_item)
            total_hits += hits
        return out_list, total_hits

    return value, 0


def match_masked_column_pattern(column_name: str, masked_patterns: Sequence[str]) -> str | None:
    """Return the first matching glob pattern for `column_name` (case-insensitive), or None."""
    lowered = column_name.lower()
    for pattern in masked_patterns:
        if fnmatch.fnmatchcase(lowered, pattern.lower()):
            return pattern
    return None


def is_column_masked(column_name: str, masked_patterns: Sequence[str]) -> bool:
    """Case-insensitive glob match against configured masked column patterns."""
    return match_masked_column_pattern(column_name, masked_patterns) is not None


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


@dataclass(frozen=True)
class FormattedRowsResult:
    """Rich formatting output including PII stats and payload byte budget truncation."""

    rows: list[dict[str, Any]]
    masked_columns_applied: list[str]
    value_pii_redactions: int
    truncated_by_payload: bool
    payload_bytes: int


def format_query_rows(
    columns: Sequence[str],
    rows: Sequence[Sequence[Any]],
    *,
    masked_patterns: Sequence[str],
    max_cell_chars: int = 1000,
    max_payload_bytes: int | None = None,
    pii_value_presets: Sequence[str] = (),
    custom_pii_value_patterns: Sequence[PIIValuePatternConfig] = (),
) -> FormattedRowsResult:
    """Apply column & value PII masking, JSON serialization, cell truncation, and payload byte cap."""
    col_list = list(columns)
    masked_flags = [is_column_masked(col, masked_patterns) for col in col_list]
    masked_applied = list(dict.fromkeys(col for col, is_m in zip(col_list, masked_flags) if is_m))
    compiled_value_patterns = compile_value_pii_patterns(pii_value_presets, custom_pii_value_patterns)

    formatted: list[dict[str, Any]] = []
    total_value_redactions = 0
    truncated_by_payload = False
    # Account for outer JSON array brackets `[]`
    accumulated_bytes = 2

    for row in rows:
        record: dict[str, Any] = {}
        row_redactions = 0
        for idx, col_name in enumerate(col_list):
            if masked_flags[idx]:
                record[col_name] = MASKED_VALUE
            else:
                raw_val = row[idx] if idx < len(row) else None
                serialized = serialize_value(raw_val)
                # Cap cell size first so regex evaluation time is strictly bounded (ReDoS-safe).
                truncated_val = truncate_cell(serialized, max_cell_chars)
                if compiled_value_patterns:
                    redacted_val, hits = redact_value_pii(truncated_val, compiled_value_patterns)
                    row_redactions += hits
                    record[col_name] = redacted_val
                else:
                    record[col_name] = truncated_val

        row_bytes = len(json.dumps(record, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        separator_bytes = 1 if formatted else 0

        if max_payload_bytes is not None and (accumulated_bytes + separator_bytes + row_bytes) > max_payload_bytes:
            # Always allow at least 1 row if nothing has been added yet, unless even 1 row is huge;
            # still mark truncated_by_payload=True so the LLM knows payload budget was reached.
            if not formatted:
                formatted.append(record)
                total_value_redactions += row_redactions
                accumulated_bytes += row_bytes
                if len(rows) > 1 or accumulated_bytes > max_payload_bytes:
                    truncated_by_payload = True
                break
            truncated_by_payload = True
            break

        formatted.append(record)
        total_value_redactions += row_redactions
        accumulated_bytes += separator_bytes + row_bytes

    return FormattedRowsResult(
        rows=formatted,
        masked_columns_applied=masked_applied,
        value_pii_redactions=total_value_redactions,
        truncated_by_payload=truncated_by_payload,
        payload_bytes=accumulated_bytes,
    )


def format_rows(
    columns: Sequence[str],
    rows: Sequence[Sequence[Any]],
    *,
    masked_patterns: Sequence[str],
    max_cell_chars: int = 1000,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Backward-compatible wrapper returning `(formatted_rows, masked_columns_applied)`."""
    res = format_query_rows(
        columns,
        rows,
        masked_patterns=masked_patterns,
        max_cell_chars=max_cell_chars,
    )
    return res.rows, res.masked_columns_applied


def build_truncation_meta(
    *,
    truncated_by_rows: bool,
    truncated_by_payload: bool,
    returned_rows: int,
    payload_bytes: int,
    max_rows_applied: int,
    max_payload_bytes: int,
) -> dict[str, Any] | None:
    """Build LLM-friendly `_meta` block when results are truncated by row cap or payload byte cap."""
    if not truncated_by_rows and not truncated_by_payload:
        return None

    if truncated_by_payload:
        reason = "max_payload_bytes"
        hint = (
            f"Result truncated at {payload_bytes} bytes (max_payload_bytes={max_payload_bytes}). "
            "Select fewer columns instead of SELECT *, add stricter WHERE filters, or reduce LIMIT."
        )
    else:
        reason = "max_rows"
        hint = (
            f"Result truncated at {returned_rows} rows (max_rows={max_rows_applied}). "
            "Add stricter WHERE filters, aggregation, or an explicit LIMIT."
        )

    return {
        "truncated": True,
        "truncation_reason": reason,
        "returned_rows": returned_rows,
        "payload_bytes": payload_bytes,
        "hint": hint,
    }


def strip_nulls(
    value: Any,
    *,
    preserve_keys: frozenset[str] = frozenset({"rows"}),
) -> Any:
    """Recursively omit `None` fields from response envelopes for token efficiency (v2.0).

    Values under `preserve_keys` (such as SQL query `rows`) are kept verbatim so SQL NULL
    cells inside query/sample results are never dropped.
    """
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if v is None:
                continue
            if k in preserve_keys:
                out[k] = v
            else:
                out[k] = strip_nulls(v, preserve_keys=preserve_keys)
        return out
    if isinstance(value, list):
        return [strip_nulls(item, preserve_keys=preserve_keys) for item in value]
    return value

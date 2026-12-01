"""Unit tests for PII masking, JSON serialization, and cell truncation (formatter.py)."""

from __future__ import annotations

import datetime
import decimal
import ipaddress
import uuid

from kacasql.core.formatter import MASKED_VALUE, format_rows, is_column_masked


def test_is_column_masked_case_insensitive_glob() -> None:
    patterns = ["*password*", "*token*", "nik", "phone*"]
    assert is_column_masked("password_hash", patterns) is True
    assert is_column_masked("USER_PASSWORD", patterns) is True
    assert is_column_masked("api_token", patterns) is True
    assert is_column_masked("NIK", patterns) is True
    assert is_column_masked("phone_number", patterns) is True
    assert is_column_masked("email", patterns) is False
    assert is_column_masked("full_name", patterns) is False


def test_format_rows_applies_masking_and_preserves_other_columns() -> None:
    columns = ["id", "email", "password_hash", "api_token"]
    rows = [
        [1, "alice@example.com", "$2b$12$secret", "tok_live_123"],
        [2, "budi@example.com", None, None],
    ]
    formatted, masked_applied = format_rows(
        columns,
        rows,
        masked_patterns=["*password*", "*token*"],
        max_cell_chars=100,
    )

    assert masked_applied == ["password_hash", "api_token"]
    assert formatted[0]["email"] == "alice@example.com"
    assert formatted[0]["password_hash"] == MASKED_VALUE
    assert formatted[0]["api_token"] == MASKED_VALUE
    # Even NULL values in sensitive columns are masked to avoid presence leakage
    assert formatted[1]["password_hash"] == MASKED_VALUE
    assert formatted[1]["api_token"] == MASKED_VALUE


def test_format_rows_serializes_postgres_types_safely() -> None:
    sample_uuid = uuid.UUID("11111111-1111-1111-1111-111111111111")
    columns = ["uid", "price", "created_at", "raw_bin", "ip", "meta"]
    rows = [
        [
            sample_uuid,
            decimal.Decimal("1250000.50"),
            datetime.datetime(2026, 12, 1, 10, 0, 0, tzinfo=datetime.timezone.utc),
            b"\x00\x01\x02\x03",
            ipaddress.IPv4Address("10.0.0.1"),
            {"nested_dec": decimal.Decimal("9.99"), "tags": ["a", "b"]},
        ]
    ]

    formatted, masked_applied = format_rows(columns, rows, masked_patterns=[], max_cell_chars=500)
    assert masked_applied == []
    row = formatted[0]
    assert row["uid"] == "11111111-1111-1111-1111-111111111111"
    assert row["price"] == "1250000.50"
    assert row["created_at"] == "2026-12-01T10:00:00+00:00"
    assert row["raw_bin"] == "<bytes: 4 bytes>"
    assert row["ip"] == "10.0.0.1"
    assert row["meta"] == {"nested_dec": "9.99", "tags": ["a", "b"]}


def test_format_rows_truncates_long_strings_and_json() -> None:
    long_text = "X" * 200
    long_json = {"payload": "Y" * 200}
    formatted, _ = format_rows(
        ["notes", "data"],
        [[long_text, long_json]],
        masked_patterns=[],
        max_cell_chars=50,
    )
    assert formatted[0]["notes"].startswith("X" * 50)
    assert "[truncated, total 200 chars]" in formatted[0]["notes"]
    assert isinstance(formatted[0]["data"], str)
    assert "[truncated," in formatted[0]["data"]

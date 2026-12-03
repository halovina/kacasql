"""Unit tests for PostgreSQL DSN validation, error clarity, and driver log sanitization."""

from __future__ import annotations

import asyncio
import io
import logging

import psycopg.conninfo as pg_conninfo
import pymysql
import pytest

from kacasql.adapters.mysql import (
    MySQLAdapter,
    _classify_mysql_connection_error,
    _parse_mysql_dsn,
)
from kacasql.adapters.postgres import (
    PostgresAdapter,
    _classify_pg_connection_error,
    _validate_postgres_dsn,
)
from kacasql.core.config import EffectiveConnectionConfig, normalize_dsn_uri
from kacasql.core.errors import ConfigError, sanitize_message
from kacasql.core.logging_utils import SanitizingFilter, configure_driver_logging


def _make_pg_config(dsn_env: str = "TEST_PG_DSN", timeout: int = 2) -> EffectiveConnectionConfig:
    return EffectiveConnectionConfig(
        connection_id="staging_db",
        engine="postgres",
        dsn_env=dsn_env,
        environment="staging",
        access_mode="read_only",
        description="Staging PG",
        query_timeout_sec=timeout,
        default_max_rows=50,
        hard_max_rows=200,
        max_cell_chars=1000,
        pool_min_size=1,
        pool_max_size=2,
        masked_columns=["*password*"],
    )


def test_sanitize_message_redacts_libpq_tokens_hosts_and_users() -> None:
    raw = (
        'error connecting in \'pool-1\': invalid percent-encoded token: "MySec%0iRet"\n'
        'connection to server at "10.20.30.40", port 5432 failed: Connection refused\n'
        "host: 'db.internal', port: '5432', hostaddr: '10.20.30.40'\n"
        'FATAL: password authentication failed for user "db_admin"\n'
        "Access denied for user 'root'@'10.0.0.1'"
    )
    cleaned = sanitize_message(raw)

    assert "MySec%0iRet" not in cleaned
    assert "10.20.30.40" not in cleaned
    assert "db.internal" not in cleaned
    assert "db_admin" not in cleaned
    assert "root" not in cleaned

    # Clear root-cause phrases must remain intact
    assert "invalid percent-encoded token" in cleaned
    assert "Connection refused" in cleaned
    assert "password authentication failed" in cleaned
    assert "Access denied" in cleaned


def test_validate_postgres_dsn_accepts_valid_uri_and_kv() -> None:
    _validate_postgres_dsn(
        "postgresql://readonly:p%25ss%40word@db.example.com:5432/app?sslmode=require",
        connection_id="staging_db",
        dsn_env="STG_DSN",
    )
    _validate_postgres_dsn(
        "postgres://readonly:simple@localhost:5432/app",
        connection_id="local_db",
        dsn_env="LOCAL_DSN",
    )
    _validate_postgres_dsn(
        "host=localhost port=5432 dbname=app user=readonly password=raw%value",
        connection_id="kv_db",
        dsn_env="KV_DSN",
    )


@pytest.mark.parametrize(
    ("bad_dsn", "secret_fragment", "expected_reason"),
    [
        (
            "postgresql://user:MySec%0iRet@db.internal:5432/app",
            "MySec%0iRet",
            "unencoded '%'",
        ),
        (
            "postgresql://user:p@ssword@db.internal:5432/app",
            "p@ssword",
            "unencoded '@'",
        ),
        (
            "postgresql://user:p#ssword@db.internal:5432/app",
            "p#ssword",
            "unexpected '#'",
        ),
        (
            "postgresql://user:secret@db.internal:notaport/app",
            "secret",
            "invalid port",
        ),
        (
            "mysql://user:secret@db.internal:3306/app",
            "secret",
            "Invalid PostgreSQL DSN scheme",
        ),
        (
            "just_a_secret_without_equals",
            "just_a_secret_without_equals",
            "missing '='",
        ),
    ],
)
def test_validate_postgres_dsn_rejects_bad_dsn_without_leaking_credentials(
    bad_dsn: str, secret_fragment: str, expected_reason: str
) -> None:
    with pytest.raises(ConfigError) as exc_info:
        _validate_postgres_dsn(bad_dsn, connection_id="staging_db", dsn_env="STG_DSN")

    err = exc_info.value
    assert expected_reason.lower() in err.message.lower()
    assert secret_fragment not in err.message
    assert "db.internal" not in err.message
    assert err.hint is not None
    assert secret_fragment not in err.hint


def test_classify_pg_connection_error_returns_clear_safe_messages() -> None:
    cases = [
        (
            RuntimeError('connection to server at "10.0.0.5", port 5432 failed: Connection refused'),
            "connection refused",
            "10.0.0.5",
        ),
        (
            RuntimeError('FATAL: password authentication failed for user "secret_user"'),
            "authentication failed",
            "secret_user",
        ),
        (
            RuntimeError('FATAL: database "app_prod" does not exist'),
            "does not exist",
            "secret_pwd",
        ),
        (
            RuntimeError('could not translate host name "db.corp.local" to address: nodename nor servname provided'),
            "DNS resolution failed",
            "db.corp.local",
        ),
        (
            RuntimeError("FATAL: no pg_hba.conf entry for host, no encryption"),
            "SSL/TLS",
            "secret_pwd",
        ),
    ]
    for raw_exc, expected_phrase, forbidden in cases:
        reason, hint = _classify_pg_connection_error(
            raw_exc, connection_id="staging_db", dsn_env="STG_DSN"
        )
        assert expected_phrase.lower() in reason.lower()
        assert forbidden not in reason
        assert forbidden not in hint


def test_configure_driver_logging_suppresses_warnings_and_sanitizes_errors() -> None:
    configure_driver_logging()
    pool_logger = logging.getLogger("psycopg.pool")
    assert pool_logger.propagate is False
    assert pool_logger.level == logging.ERROR
    assert any(isinstance(f, SanitizingFilter) for f in pool_logger.filters)

    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.addFilter(SanitizingFilter())
    pool_logger.addHandler(handler)
    try:
        # WARNING retry noise should be suppressed
        pool_logger.warning('error connecting in %r: invalid percent-encoded token: "Leak%0iWarn"', "pool-1")
        assert stream.getvalue() == ""

        # ERROR logs must be sanitized so no secret ever reaches stderr
        pool_logger.error('error connecting in %r: invalid percent-encoded token: "Leak%0iErr"', "pool-1")
        output = stream.getvalue()
        assert "Leak%0iErr" not in output
        assert "***REDACTED***" in output
        assert "invalid percent-encoded token" in output
    finally:
        pool_logger.removeHandler(handler)


@pytest.mark.parametrize(
    ("raw_dsn", "expected_password"),
    [
        ("postgresql://user:BadPwd%0i123@db.internal:5432/app?sslmode=require", "BadPwd%0i123"),
        ("postgres://user:p@ss#word:1/2?3@db.internal:5432/app", "p@ss#word:1/2?3"),
        ("postgresql://alice@corp.com:BadPwd%0i@db.internal:5432/app", "BadPwd%0i"),
    ],
)
def test_normalize_dsn_uri_auto_encodes_postgres_credentials(
    raw_dsn: str, expected_password: str
) -> None:
    normalized = normalize_dsn_uri(raw_dsn, connection_id="staging_db")
    _validate_postgres_dsn(normalized, connection_id="staging_db", dsn_env="STG_DSN")
    parsed = pg_conninfo.conninfo_to_dict(normalized)
    assert parsed["password"] == expected_password
    assert parsed["host"] == "db.internal"
    assert parsed["dbname"] == "app"
    # Idempotent: normalizing an already-normalized DSN must not double-encode
    assert normalize_dsn_uri(normalized, connection_id="staging_db") == normalized


@pytest.mark.parametrize(
    ("raw_dsn", "expected_password"),
    [
        ("mysql://user:BadPwd%0i123@mysql.internal:3306/app?ssl=true", "BadPwd%0i123"),
        ("mysql+aiomysql://user:p@ss#word:1@mysql.internal:3306/app", "p@ss#word:1"),
    ],
)
def test_normalize_dsn_uri_auto_encodes_mysql_credentials(
    raw_dsn: str, expected_password: str
) -> None:
    normalized = normalize_dsn_uri(raw_dsn, connection_id="staging_mysql")
    parsed = _parse_mysql_dsn(normalized, "staging_mysql", "STG_MYSQL_DSN")
    assert parsed["password"] == expected_password
    assert parsed["host"] == "mysql.internal"
    assert parsed["port"] == 3306
    assert parsed["db"] == "app"
    # Idempotent: normalizing an already-normalized DSN must not double-encode
    assert normalize_dsn_uri(normalized, connection_id="staging_mysql") == normalized


def test_normalize_dsn_uri_preserves_already_encoded_and_kv_dsns() -> None:
    already_encoded_pg_cases = [
        ("postgresql://user:9XrDL%250iz8CD@db.internal:5432/app?sslmode=require", "9XrDL%0iz8CD"),
        ("postgresql://user:p%25ss%40w%23o%3Ar%2Fd%3F1@db.internal:5432/app", "p%ss@w#o:r/d?1"),
        ("postgresql://user:9XrDL%250iz8CD@host1:5432,host2:5432/app", "9XrDL%0iz8CD"),
        ("postgresql://user:9XrDL%250iz8CD@/app?host=/var/run/postgresql", "9XrDL%0iz8CD"),
    ]
    for dsn, expected_pwd in already_encoded_pg_cases:
        assert normalize_dsn_uri(dsn, connection_id="staging_db") == dsn
        _validate_postgres_dsn(dsn, connection_id="staging_db", dsn_env="STG_DSN")
        assert pg_conninfo.conninfo_to_dict(dsn)["password"] == expected_pwd

    already_encoded_mysql_cases = [
        ("mysql://user:9XrDL%250iz8CD@mysql.internal:3306/app?ssl=true", "9XrDL%0iz8CD"),
        ("mysql+aiomysql://user:p%25ss%40w%23o%3Ar%2Fd%3F1@mysql.internal:3306/app", "p%ss@w#o:r/d?1"),
    ]
    for dsn, expected_pwd in already_encoded_mysql_cases:
        assert normalize_dsn_uri(dsn, connection_id="staging_mysql") == dsn
        parsed = _parse_mysql_dsn(dsn, "staging_mysql", "STG_MYSQL_DSN")
        assert parsed["password"] == expected_pwd

    kv_pg = "host=localhost port=5432 dbname=app user=u password=raw%0ival"
    assert normalize_dsn_uri(kv_pg) == kv_pg


def test_resolve_dsn_auto_encodes_for_postgres_and_mysql(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TEST_PG_RAW", "postgresql://user:BadPwd%0i123@db.internal:5432/app")
    pg_cfg = _make_pg_config(dsn_env="TEST_PG_RAW")
    pg_resolved = pg_cfg.resolve_dsn()
    assert pg_resolved == "postgresql://user:BadPwd%250i123@db.internal:5432/app"
    assert pg_conninfo.conninfo_to_dict(pg_resolved)["password"] == "BadPwd%0i123"

    monkeypatch.setenv("TEST_MYSQL_RAW", "mysql://user:BadPwd%0i123@mysql.internal:3306/app")
    mysql_cfg = EffectiveConnectionConfig(
        connection_id="staging_mysql",
        engine="mysql",
        dsn_env="TEST_MYSQL_RAW",
        environment="staging",
        access_mode="read_only",
        description="Staging MySQL",
        query_timeout_sec=5,
        default_max_rows=50,
        hard_max_rows=200,
        max_cell_chars=1000,
        pool_min_size=1,
        pool_max_size=2,
        masked_columns=["*password*"],
    )
    mysql_resolved = mysql_cfg.resolve_dsn()
    assert mysql_resolved == "mysql://user:BadPwd%250i123@mysql.internal:3306/app"
    assert _parse_mysql_dsn(mysql_resolved, "staging_mysql")["password"] == "BadPwd%0i123"


@pytest.mark.asyncio
async def test_postgres_adapter_fails_fast_on_invalid_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TEST_BAD_PG_DSN", "postgresql://user:SecretPwd123@db.internal:notaport/app")
    adapter = PostgresAdapter(_make_pg_config(dsn_env="TEST_BAD_PG_DSN", timeout=5))

    with pytest.raises(ConfigError) as exc_info:
        await adapter._ensure_pool()

    assert "invalid port" in exc_info.value.message.lower()
    assert "SecretPwd123" not in exc_info.value.message
    assert "db.internal" not in exc_info.value.message


@pytest.mark.parametrize(
    ("bad_dsn", "secret_fragment", "expected_reason"),
    [
        (
            "mysql://user:MySec%0iRet@mysql.internal:3306/app",
            "MySec%0iRet",
            "unencoded '%'",
        ),
        (
            "mysql://user:p@ssword@mysql.internal:3306/app",
            "p@ssword",
            "unencoded '@'",
        ),
        (
            "mysql://user:p#ssword@mysql.internal:3306/app",
            "p#ssword",
            "unexpected '#'",
        ),
        (
            "mysql://user:secret@mysql.internal:notaport/app",
            "secret",
            "invalid port",
        ),
        (
            "just_a_raw_secret",
            "just_a_raw_secret",
            "missing URI scheme",
        ),
    ],
)
def test_parse_mysql_dsn_rejects_bad_dsn_without_leaking_credentials(
    bad_dsn: str, secret_fragment: str, expected_reason: str
) -> None:
    with pytest.raises(ConfigError) as exc_info:
        _parse_mysql_dsn(bad_dsn, "staging_mysql", "STG_MYSQL_DSN")

    err = exc_info.value
    assert expected_reason.lower() in err.message.lower()
    assert secret_fragment not in err.message
    assert "mysql.internal" not in err.message
    assert err.hint is not None
    assert secret_fragment not in err.hint


def test_classify_mysql_connection_error_returns_clear_safe_messages() -> None:
    cases = [
        (
            pymysql.err.OperationalError(
                2003,
                "Can't connect to MySQL server on 'prod-mysql.internal' ([Errno 61] Connection refused)",
            ),
            "connection refused",
            "prod-mysql.internal",
        ),
        (
            pymysql.err.OperationalError(
                1045,
                "Access denied for user 'secret_mysql_user'@'10.0.0.5' (using password: YES)",
            ),
            "authentication failed",
            "secret_mysql_user",
        ),
        (
            pymysql.err.OperationalError(1049, "Unknown database 'missing_db'"),
            "does not exist",
            "secret_pwd",
        ),
        (
            asyncio.TimeoutError(),
            "timed out",
            "secret_pwd",
        ),
        (
            RuntimeError("cryptography is required for sha256_password or caching_sha2_password auth methods"),
            "cryptography",
            "secret_pwd",
        ),
    ]
    for raw_exc, expected_phrase, forbidden in cases:
        reason, hint = _classify_mysql_connection_error(
            raw_exc, connection_id="staging_mysql", dsn_env="STG_MYSQL_DSN"
        )
        assert expected_phrase.lower() in reason.lower()
        assert forbidden not in reason
        assert forbidden not in hint

    sanitized_mysql_host = sanitize_message(
        "Can't connect to MySQL server on 'prod-mysql.internal' ([Errno 61] Connection refused)"
    )
    assert "prod-mysql.internal" not in sanitized_mysql_host
    assert "Connection refused" in sanitized_mysql_host


@pytest.mark.asyncio
async def test_mysql_adapter_fails_fast_on_invalid_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TEST_BAD_MYSQL_DSN", "mysql://user:SecretPwd123@mysql.internal:notaport/app")
    cfg = EffectiveConnectionConfig(
        connection_id="staging_mysql",
        engine="mysql",
        dsn_env="TEST_BAD_MYSQL_DSN",
        environment="staging",
        access_mode="read_only",
        description="Staging MySQL",
        query_timeout_sec=5,
        default_max_rows=50,
        hard_max_rows=200,
        max_cell_chars=1000,
        pool_min_size=1,
        pool_max_size=2,
        masked_columns=["*password*"],
    )
    adapter = MySQLAdapter(cfg)

    with pytest.raises(ConfigError) as exc_info:
        await adapter._ensure_pool()

    assert "invalid port" in exc_info.value.message.lower()
    assert "SecretPwd123" not in exc_info.value.message
    assert "mysql.internal" not in exc_info.value.message

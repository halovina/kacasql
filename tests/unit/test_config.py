"""Unit tests for YAML config loading, credential isolation, and ConnectionManager."""

from __future__ import annotations

from pathlib import Path

import pytest

from kacasql.core.config import load_config
from kacasql.core.connection_manager import ConnectionManager
from kacasql.core.errors import (
    AmbiguousConnectionError,
    ConfigError,
    ConnectionNotFoundError,
    sanitize_message,
)


def test_load_valid_multi_connection_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_file = tmp_path / "connections.yaml"
    cfg_file.write_text(
        """
defaults:
  query_timeout_sec: 15
  default_max_rows: 50
  hard_max_rows: 200
  masked_columns:
    - "*password*"

connections:
  local_pg:
    engine: postgres
    dsn_env: TEST_LOCAL_DSN
    environment: local
    access_mode: read_only
    description: "Local dev DB"
  prod_pg:
    engine: postgres
    dsn_env: TEST_PROD_DSN
    environment: prod
    access_mode: read_only
    query_timeout_sec: 5
    hard_max_rows: 40
    masked_columns:
      - "email"
""",
        encoding="utf-8",
    )

    config = load_config(cfg_file)
    prod = config.get_effective_connection("prod_pg")
    assert prod.query_timeout_sec == 5
    assert prod.hard_max_rows == 40
    assert prod.default_max_rows == 40  # capped to connection hard_max_rows
    assert prod.masked_columns == ["*password*", "email"]

    # Missing env var raises ConfigError lazily on resolve_dsn()
    monkeypatch.delenv("TEST_LOCAL_DSN", raising=False)
    with pytest.raises(ConfigError):
        config.get_effective_connection("local_pg").resolve_dsn()

    # Setting env var resolves cleanly
    monkeypatch.setenv("TEST_LOCAL_DSN", "postgresql://user:secret@localhost:5432/app")
    assert config.get_effective_connection("local_pg").resolve_dsn() == "postgresql://user:secret@localhost:5432/app"


def test_rejects_write_access_mode_in_v1(tmp_path: Path) -> None:
    cfg_file = tmp_path / "connections.yaml"
    cfg_file.write_text(
        """
connections:
  local_pg:
    engine: postgres
    dsn_env: LOCAL_DSN
    access_mode: read_write
""",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError):
        load_config(cfg_file)


def test_connection_manager_resolution_and_no_credential_leak(tmp_path: Path) -> None:
    single_cfg = tmp_path / "single.yaml"
    single_cfg.write_text(
        """
connections:
  only_pg:
    engine: postgres
    dsn_env: ONLY_DSN
    description: "Single DB"
""",
        encoding="utf-8",
    )
    single_mgr = ConnectionManager(load_config(single_cfg))
    assert single_mgr.resolve_connection_id(None) == "only_pg"

    multi_cfg = tmp_path / "multi.yaml"
    multi_cfg.write_text(
        """
connections:
  dev_pg:
    engine: postgres
    dsn_env: DEV_DSN
  staging_pg:
    engine: postgres
    dsn_env: STAGING_DSN
""",
        encoding="utf-8",
    )
    multi_mgr = ConnectionManager(load_config(multi_cfg))
    with pytest.raises(AmbiguousConnectionError):
        multi_mgr.resolve_connection_id(None)

    with pytest.raises(ConnectionNotFoundError):
        multi_mgr.resolve_connection_id("nonexistent")

    public_list = multi_mgr.list_connections()
    assert len(public_list) == 2
    for info in public_list:
        dumped = info.model_dump()
        assert "dsn" not in dumped
        assert "dsn_env" not in dumped
        assert "password" not in dumped


def test_error_message_sanitizer_redacts_credentials() -> None:
    raw = "connection failed for postgresql://admin:s3cr3t@prod-db.internal:5432/main (password=my_pwd)"
    cleaned = sanitize_message(raw)
    assert "s3cr3t" not in cleaned
    assert "my_pwd" not in cleaned
    assert "prod-db.internal" not in cleaned
    assert "***REDACTED***" in cleaned


def test_mixed_postgres_and_mysql_config_and_dsn_parsing(tmp_path: Path) -> None:
    from kacasql.adapters.mysql import _parse_mysql_dsn

    cfg_file = tmp_path / "mixed.yaml"
    cfg_file.write_text(
        """
connections:
  pg_main:
    engine: postgres
    dsn_env: PG_DSN
  mysql_legacy:
    engine: mysql
    dsn_env: MYSQL_DSN
    environment: staging
    description: "Legacy MySQL 8 database"
""",
        encoding="utf-8",
    )
    cfg = load_config(cfg_file)
    mgr = ConnectionManager(cfg)
    engines = {c.connection_id: c.engine for c in mgr.list_connections()}
    assert engines == {"pg_main": "postgres", "mysql_legacy": "mysql"}

    parsed = _parse_mysql_dsn(
        "mysql://kacasql:p%40ssword@127.0.0.1:3309/ecommerce?ssl=true",
        "mysql_legacy",
    )
    assert parsed["host"] == "127.0.0.1"
    assert parsed["port"] == 3309
    assert parsed["user"] == "kacasql"
    assert parsed["password"] == "p@ssword"
    assert parsed["db"] == "ecommerce"
    assert "ssl" in parsed

    with pytest.raises(ConfigError):
        _parse_mysql_dsn("postgresql://user:pass@localhost:5432/db", "mysql_legacy")

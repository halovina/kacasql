"""Unit and end-to-end tests for v1.3 Stage 1: SSH Bastion Tunnel, TLS, and SQLite Read-Only Adapter."""

from __future__ import annotations

import sqlite3
import ssl
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from kacasql.adapters.sqlite import SQLiteAdapter, _resolve_sqlite_path_and_uri
from kacasql.core.access_control import AccessPolicy
from kacasql.core.config import (
    ConnectionConfig,
    EffectiveConnectionConfig,
    KacaSQLConfig,
    SSHTunnelConfig,
    TLSConfig,
    load_config,
)
from kacasql.core.connection_manager import ConnectionManager
from kacasql.core.errors import (
    ConfigError,
    DatabaseExecutionError,
    PlanGuardError,
    QueryTimeoutError,
    SQLGuardError,
    TunnelError,
)
from kacasql.core.plan_advisor import analyze_query_plan
from kacasql.core.plan_guard import enforce_explain_plan_guard, inspect_explain_plan
from kacasql.core.sql_guard import validate_read_only_sql
from kacasql.tunnels.ssh import (
    SSHTunnelManager,
    extract_dsn_target,
    rewrite_dsn_host_port,
)
from kacasql.tunnels.tls import apply_postgres_tls_kwargs, build_ssl_context


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _create_sample_sqlite_db(db_path: Path, *, with_analyze: bool = True) -> Path:
    """Create a realistic SQLite database with FKs, indexes, views, and sample data."""
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            """
            PRAGMA foreign_keys = ON;

            CREATE TABLE customers (
                id INTEGER PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                full_name TEXT NOT NULL,
                api_token TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                customer_id INTEGER NOT NULL REFERENCES customers(id),
                status TEXT NOT NULL,
                amount_cents INTEGER NOT NULL,
                notes TEXT
            );

            CREATE INDEX idx_orders_customer_id ON orders(customer_id);
            CREATE INDEX idx_orders_status ON orders(status);

            CREATE VIEW active_orders AS
                SELECT id, customer_id, amount_cents
                FROM orders
                WHERE status = 'paid';

            INSERT INTO customers (id, email, full_name, api_token) VALUES
                (1, 'alice@example.com', 'Alice Doe', 'tok_secret_123'),
                (2, 'bob@example.com', 'Bob Smith', 'tok_secret_456');

            INSERT INTO orders (id, customer_id, status, amount_cents, notes) VALUES
                (10, 1, 'paid', 25000, 'priority shipment'),
                (11, 1, 'pending', 15000, 'awaiting payment'),
                (12, 2, 'paid', 50000, 'vip order');
            """
        )
        if with_analyze:
            conn.execute("ANALYZE")
        conn.commit()
    finally:
        conn.close()
    return db_path


def _sqlite_effective_config(
    db_path: Path,
    *,
    connection_id: str = "local_sqlite",
    timeout_ms: int = 5000,
    environment: str = "local",
    blocked_tables: list[str] | None = None,
    allowed_schemas: list[str] | None = None,
) -> EffectiveConnectionConfig:
    return EffectiveConnectionConfig(
        connection_id=connection_id,
        engine="sqlite",
        path=str(db_path),
        environment=environment,  # type: ignore[arg-type]
        access_mode="read_only",
        description="Test SQLite DB",
        query_timeout_sec=max(1, timeout_ms // 1000),
        timeout_ms=timeout_ms,
        default_max_rows=50,
        hard_max_rows=200,
        max_cell_chars=1000,
        pool_min_size=1,
        pool_max_size=4,
        masked_columns=["*token*", "*password*"],
        blocked_tables=blocked_tables or [],
        allowed_schemas=allowed_schemas,
    )


# ---------------------------------------------------------------------------
# 1. Config Schema Tests (SSH Tunnel, TLS, SQLite)
# ---------------------------------------------------------------------------


def test_config_ssh_tunnel_and_tls_valid(tmp_path: Path) -> None:
    cfg_file = tmp_path / "connections.yaml"
    cfg_file.write_text(
        """
connections:
  staging_pg:
    engine: postgres
    dsn_env: STAGING_PG_DSN
    environment: staging
    ssh_tunnel:
      host: bastion.example.com
      port: 2222
      user: deploy
      private_key_path: ~/.ssh/id_ed25519
      passphrase_env: SSH_KEY_PASSPHRASE
      strict_host_key_checking: true
    tls:
      mode: verify-full
      ca_cert_path: ~/.certs/ca.pem
      server_hostname: db.internal.example.com
""",
        encoding="utf-8",
    )
    cfg = load_config(cfg_file)
    eff = cfg.get_effective_connection("staging_pg")
    assert eff.ssh_tunnel is not None
    assert eff.ssh_tunnel.host == "bastion.example.com"
    assert eff.ssh_tunnel.port == 2222
    assert eff.ssh_tunnel.user == "deploy"
    assert eff.ssh_tunnel.passphrase_env == "SSH_KEY_PASSPHRASE"
    assert eff.tls is not None
    assert eff.tls.mode == "verify-full"
    assert eff.tls.server_hostname == "db.internal.example.com"

    # Public info must NEVER expose bastion host, user, or TLS paths.
    pub = eff.to_public_info().model_dump()
    assert "bastion.example.com" not in str(pub)
    assert "deploy" not in str(pub)


def test_config_ssh_tunnel_rejects_plaintext_password_or_passphrase() -> None:
    with pytest.raises(Exception):
        SSHTunnelConfig(host="bastion.example.com", user="deploy", password="plaintext")  # type: ignore[call-arg]
    with pytest.raises(Exception):
        SSHTunnelConfig(host="bastion.example.com", user="deploy", passphrase="secret")  # type: ignore[call-arg]


def test_config_tls_requires_paired_client_cert_and_key() -> None:
    with pytest.raises(ValueError, match="client_cert_path"):
        TLSConfig(mode="require", client_cert_path="/tmp/client.crt")
    with pytest.raises(ValueError, match="client_cert_path"):
        TLSConfig(mode="require", client_key_path="/tmp/client.key")


def test_config_sqlite_accepts_path_or_dsn_env_and_rejects_invalid_combos(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = _create_sample_sqlite_db(tmp_path / "app.sqlite")
    monkeypatch.setenv("SQLITE_ENV_DSN", f"sqlite:///{db_file}")

    cfg = KacaSQLConfig.model_validate(
        {
            "connections": {
                "by_path": {"engine": "sqlite", "path": str(db_file)},
                "by_env": {"engine": "sqlite", "dsn_env": "SQLITE_ENV_DSN"},
            }
        }
    )
    assert cfg.get_effective_connection("by_path").resolve_dsn() == str(db_file)
    assert cfg.get_effective_connection("by_env").resolve_dsn() == f"sqlite:///{db_file}"

    # Reject neither path nor dsn_env
    with pytest.raises(ValueError, match="exactly one"):
        ConnectionConfig(engine="sqlite")

    # Reject both path and dsn_env
    with pytest.raises(ValueError, match="exactly one"):
        ConnectionConfig(engine="sqlite", path=str(db_file), dsn_env="SQLITE_ENV_DSN")

    # Reject ssh_tunnel or tls on sqlite
    with pytest.raises(ValueError, match="ssh_tunnel"):
        ConnectionConfig(
            engine="sqlite",
            path=str(db_file),
            ssh_tunnel=SSHTunnelConfig(host="bastion.example.com", user="deploy"),
        )
    with pytest.raises(ValueError, match="tls"):
        ConnectionConfig(
            engine="sqlite",
            path=str(db_file),
            tls=TLSConfig(mode="require"),
        )

    # Reject path on postgres/mysql
    with pytest.raises(ValueError, match="dsn_env"):
        ConnectionConfig(engine="postgres", path="/tmp/not_allowed.db")


# ---------------------------------------------------------------------------
# 2. SSH Tunnel & TLS Helpers Tests
# ---------------------------------------------------------------------------


def test_extract_and_rewrite_dsn_for_postgres_and_mysql() -> None:
    pg_uri = "postgresql://alice:p%40ss@10.0.1.25:5439/appdb?sslmode=require"
    assert extract_dsn_target(pg_uri, engine="postgres", connection_id="pg") == ("10.0.1.25", 5439)
    rewritten_pg = rewrite_dsn_host_port(pg_uri, engine="postgres", local_host="127.0.0.1", local_port=54321)
    assert rewritten_pg == "postgresql://alice:p%40ss@127.0.0.1:54321/appdb?sslmode=require"

    pg_kv = "host=10.0.1.25 port=5432 dbname=appdb user=alice password=secret"
    assert extract_dsn_target(pg_kv, engine="postgres", connection_id="pg") == ("10.0.1.25", 5432)
    rewritten_kv = rewrite_dsn_host_port(pg_kv, engine="postgres", local_host="127.0.0.1", local_port=54322)
    assert "host=127.0.0.1" in rewritten_kv
    assert "port=54322" in rewritten_kv
    assert "dbname=appdb" in rewritten_kv

    mysql_uri = "mysql://root:pw@10.0.12.45/shop?charset=utf8mb4"
    assert extract_dsn_target(mysql_uri, engine="mysql", connection_id="my") == ("10.0.12.45", 3306)
    rewritten_my = rewrite_dsn_host_port(mysql_uri, engine="mysql", local_host="127.0.0.1", local_port=33061)
    assert rewritten_my == "mysql://root:pw@127.0.0.1:33061/shop?charset=utf8mb4"


@pytest.mark.asyncio
async def test_ssh_tunnel_manager_lifecycle_and_auth(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key_file = tmp_path / "id_ed25519"
    key_file.write_text("DUMMY KEY", encoding="utf-8")
    monkeypatch.setenv("TEST_SSH_PASSPHRASE", "super-secret-passphrase")

    fake_listener = MagicMock()
    fake_listener.get_port.return_value = 49152
    fake_listener.wait_closed = AsyncMock()

    fake_conn = MagicMock()
    fake_conn.is_closed.return_value = False
    fake_conn.forward_local_port = AsyncMock(return_value=fake_listener)
    fake_conn.wait_closed = AsyncMock()

    connect_mock = AsyncMock(return_value=fake_conn)
    monkeypatch.setitem(sys.modules, "asyncssh", SimpleNamespace(connect=connect_mock))

    tunnel_cfg = SSHTunnelConfig(
        host="bastion.internal",
        port=2222,
        user="deploy",
        private_key_path=str(key_file),
        passphrase_env="TEST_SSH_PASSPHRASE",
        strict_host_key_checking=False,
    )
    mgr = SSHTunnelManager(
        tunnel_cfg,
        connection_id="staging_db",
        remote_host="10.0.12.45",
        remote_port=3306,
    )

    local_host, local_port = await mgr.start()
    assert local_host == "127.0.0.1"
    assert local_port == 49152
    assert mgr.is_alive

    connect_mock.assert_awaited_once()
    call_kwargs = connect_mock.call_args.kwargs
    assert call_kwargs["host"] == "bastion.internal"
    assert call_kwargs["port"] == 2222
    assert call_kwargs["username"] == "deploy"
    assert call_kwargs["client_keys"] == [str(key_file)]
    assert call_kwargs["passphrase"] == "super-secret-passphrase"
    assert call_kwargs["known_hosts"] is None

    fake_conn.forward_local_port.assert_awaited_once_with("127.0.0.1", 0, "10.0.12.45", 3306)

    await mgr.close()
    assert not mgr.is_alive
    fake_listener.close.assert_called_once()
    fake_conn.close.assert_called_once()


@pytest.mark.asyncio
async def test_ssh_tunnel_manager_missing_env_and_sanitized_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MISSING_SSH_PASS", raising=False)
    mgr = SSHTunnelManager(
        SSHTunnelConfig(
            host="bastion.secret.corp",
            user="deploy",
            password_env="MISSING_SSH_PASS",
            strict_host_key_checking=False,
        ),
        connection_id="staging_db",
        remote_host="10.0.0.5",
        remote_port=5432,
    )
    with pytest.raises(ConfigError, match="MISSING_SSH_PASS"):
        await mgr.start()

    # Auth failure must raise TunnelError without leaking credentials
    connect_mock = AsyncMock(side_effect=PermissionError("Permission denied (publickey)"))
    monkeypatch.setitem(sys.modules, "asyncssh", SimpleNamespace(connect=connect_mock))
    mgr2 = SSHTunnelManager(
        SSHTunnelConfig(
            host="bastion.secret.corp",
            user="deploy",
            strict_host_key_checking=False,
        ),
        connection_id="staging_db",
        remote_host="10.0.0.5",
        remote_port=5432,
    )
    with pytest.raises(TunnelError) as exc_info:
        await mgr2.start()
    assert "authentication failed" in exc_info.value.message.lower()
    assert "bastion.secret.corp" not in exc_info.value.message


def test_tls_helpers_build_contexts_and_pg_kwargs(tmp_path: Path) -> None:
    assert build_ssl_context(TLSConfig(mode="disable"), connection_id="c1") is None

    req_ctx = build_ssl_context(TLSConfig(mode="require"), connection_id="c1")
    assert isinstance(req_ctx, ssl.SSLContext)
    assert req_ctx.verify_mode == ssl.CERT_NONE
    assert req_ctx.check_hostname is False

    vca_ctx = build_ssl_context(TLSConfig(mode="verify-ca"), connection_id="c1")
    assert isinstance(vca_ctx, ssl.SSLContext)
    assert vca_ctx.verify_mode == ssl.CERT_REQUIRED
    assert vca_ctx.check_hostname is False

    vfull_ctx = build_ssl_context(TLSConfig(mode="verify-full"), connection_id="c1")
    assert isinstance(vfull_ctx, ssl.SSLContext)
    assert vfull_ctx.verify_mode == ssl.CERT_REQUIRED
    assert vfull_ctx.check_hostname is True

    # Missing CA file fails fast with ConfigError
    with pytest.raises(ConfigError, match="ca_cert_path"):
        build_ssl_context(
            TLSConfig(mode="verify-full", ca_cert_path=str(tmp_path / "missing.pem")),
            connection_id="c1",
        )

    dummy_ca = tmp_path / "ca.pem"
    dummy_ca.write_text("DUMMY", encoding="utf-8")
    pg_kwargs = apply_postgres_tls_kwargs(
        TLSConfig(mode="verify-full", ca_cert_path=str(dummy_ca)),
        connection_id="pg1",
    )
    assert pg_kwargs["sslmode"] == "verify-full"
    assert pg_kwargs["sslrootcert"] == str(dummy_ca)


# ---------------------------------------------------------------------------
# 3. SQLite Read-Only Adapter & Guardrails Tests
# ---------------------------------------------------------------------------


def test_sqlite_uri_resolution_enforces_ro_and_rejects_memory(tmp_path: Path) -> None:
    db_file = _create_sample_sqlite_db(tmp_path / "my db #1.sqlite")
    resolved, uri = _resolve_sqlite_path_and_uri(str(db_file), connection_id="sq1")
    assert resolved == db_file.resolve()
    assert uri.startswith("file:")
    assert uri.endswith("?mode=ro")
    assert "%20" in uri and "%23" in uri

    # Even if user passes ?mode=rwc, adapter strictly enforces ?mode=ro
    plain_file = _create_sample_sqlite_db(tmp_path / "plain.sqlite")
    _, uri_override = _resolve_sqlite_path_and_uri(f"file:{plain_file}?mode=rwc", connection_id="sq1")
    assert uri_override.endswith("?mode=ro")

    with pytest.raises(ConfigError, match="In-memory"):
        _resolve_sqlite_path_and_uri(":memory:", connection_id="sq1")

    with pytest.raises(ConfigError, match="not found"):
        _resolve_sqlite_path_and_uri(str(tmp_path / "does_not_exist.sqlite"), connection_id="sq1")


def test_sql_guard_blocks_sqlite_specific_writes_and_dangerous_ops() -> None:
    assert validate_read_only_sql("SELECT id, email FROM customers LIMIT 5", dialect="sqlite")

    forbidden_queries = [
        "INSERT INTO customers (email, full_name) VALUES ('a@b.com', 'A')",
        "UPDATE customers SET full_name = 'X'",
        "DELETE FROM orders",
        "DROP TABLE orders",
        "PRAGMA query_only = OFF",
        "VACUUM",
        "ATTACH DATABASE '/tmp/other.db' AS other",
        "DETACH DATABASE other",
        "REINDEX orders",
        "SELECT load_extension('/tmp/evil.so')",
        "SELECT 1; DROP TABLE orders",
    ]
    for query in forbidden_queries:
        with pytest.raises(SQLGuardError):
            validate_read_only_sql(query, dialect="sqlite")


@pytest.mark.asyncio
async def test_sqlite_adapter_full_contract_and_strict_readonly(tmp_path: Path) -> None:
    db_file = _create_sample_sqlite_db(tmp_path / "shop.sqlite")
    cfg = _sqlite_effective_config(db_file)
    adapter = SQLiteAdapter(cfg)

    try:
        assert adapter.dialect == "sqlite"

        # 1. Schemas
        schemas = await adapter.list_schemas()
        assert len(schemas) == 1
        assert schemas[0].name == "main"
        assert schemas[0].table_count == 2
        assert schemas[0].view_count == 1

        # 2. Tables (default schema='public' maps seamlessly to 'main')
        tables = await adapter.list_tables(schema="public", include_views=True)
        names = [t.name for t in tables]
        assert names == ["active_orders", "customers", "orders"]
        tables_only = await adapter.list_tables(schema="main", include_views=False)
        assert [t.name for t in tables_only] == ["customers", "orders"]

        # 3. Search schema
        matches = await adapter.search_schema(query="email")
        assert any(m.table == "customers" and m.column == "email" and m.match_type == "column" for m in matches)

        # 4. Describe table
        orders_detail = await adapter.describe_table(table="orders")
        assert orders_detail.schema_name == "main"
        assert orders_detail.table == "orders"
        assert [c.name for c in orders_detail.columns] == ["id", "customer_id", "status", "amount_cents", "notes"]
        assert any(c.name == "id" and c.is_primary_key for c in orders_detail.columns)
        assert any(idx.name == "idx_orders_customer_id" for idx in orders_detail.indexes)
        assert len(orders_detail.foreign_keys) == 1
        assert orders_detail.foreign_keys[0].ref_table == "customers"
        assert orders_detail.estimated_rows == 3  # from sqlite_stat1

        # 5. Relationships (outbound + inbound)
        cust_rels = await adapter.get_table_relationships(table="customers")
        assert cust_rels.outbound == []
        assert len(cust_rels.inbound) == 1
        assert cust_rels.inbound[0].from_table == "orders"
        assert cust_rels.inbound[0].from_column == "customer_id"

        # 6. Sampling with column projection & unknown column rejection
        sample = await adapter.sample_rows(table="orders", columns=["id", "status"], limit=2)
        assert sample.schema_name == "main"
        assert sample.sampling_method == "limit"
        assert sample.columns == ["id", "status"]
        assert len(sample.rows) == 2
        assert sample.truncated is True

        with pytest.raises(DatabaseExecutionError, match="Unknown column"):
            await adapter.sample_rows(table="orders", columns=["nonexistent_col"], limit=2)

        # 7. Execute read query with row cap
        res = await adapter.execute_read_query(sql="SELECT id, amount_cents FROM orders ORDER BY id", max_rows=2)
        assert res.columns == ["id", "amount_cents"]
        assert len(res.rows) == 2
        assert res.truncated is True

        # 8. Strict DB-level read-only enforcement (even if SQL guard were bypassed!)
        with pytest.raises(SQLGuardError):
            await adapter.execute_read_query(
                sql="INSERT INTO customers (email, full_name) VALUES ('evil@example.com', 'Evil')",
                max_rows=10,
            )

        # 9. EXPLAIN QUERY PLAN + advisor + plan_guard
        exp_scan = await adapter.explain_query(sql="SELECT * FROM orders WHERE notes = 'vip order'")
        assert isinstance(exp_scan.plan, list) and len(exp_scan.plan) >= 1
        assert any("Full table scan" in w for w in exp_scan.warnings)

        # Plan guard blocks full scan when relation_rows >= threshold
        offending = inspect_explain_plan(
            exp_scan.plan,
            engine="sqlite",
            scan_row_threshold=100,
            relation_rows={"orders": 500_000},
        )
        assert len(offending) == 1
        assert offending[0].table == "orders"
        with pytest.raises(PlanGuardError):
            enforce_explain_plan_guard(
                exp_scan.plan,
                engine="sqlite",
                scan_row_threshold=100,
                relation_rows={"orders": 500_000},
            )

        # Indexed/PK search is NOT flagged as full scan
        exp_idx = await adapter.explain_query(sql="SELECT * FROM orders WHERE id = 10")
        assert (
            inspect_explain_plan(
                exp_idx.plan,
                engine="sqlite",
                scan_row_threshold=100,
                relation_rows={"orders": 500_000},
            )
            == []
        )

        # Plan advisor returns structured full_scan advice for SQLite
        advice = analyze_query_plan(
            sql="SELECT * FROM orders WHERE notes = 'vip order'",
            plan=exp_scan.plan,
            engine="sqlite",
            dialect="sqlite",
            table_details={"orders": orders_detail},
        )
        assert any(a["category"] == "full_scan" and a["table"] == "orders" for a in advice)

        # 10. Overview (never exposes full directory path, only basename)
        overview = await adapter.get_overview()
        assert overview.engine == "sqlite"
        assert overview.database_name == "shop.sqlite"
        assert str(tmp_path) not in overview.database_name
        assert overview.version.startswith("SQLite ")
    finally:
        await adapter.close()


@pytest.mark.asyncio
async def test_sqlite_timeout_enforced_via_progress_handler(tmp_path: Path) -> None:
    db_file = _create_sample_sqlite_db(tmp_path / "timeout.sqlite")
    cfg = _sqlite_effective_config(db_file, timeout_ms=100)
    adapter = SQLiteAdapter(cfg)
    try:
        # Heavy recursive CTE that takes well over 100ms
        heavy_sql = """
        WITH RECURSIVE cnt(x) AS (
            SELECT 1
            UNION ALL
            SELECT x + 1 FROM cnt WHERE x < 5000000
        )
        SELECT sum(x) FROM cnt
        """
        with pytest.raises(QueryTimeoutError):
            await adapter.execute_read_query(sql=heavy_sql, max_rows=10)
    finally:
        await adapter.close()


@pytest.mark.asyncio
async def test_connection_manager_registers_sqlite_and_access_policy(tmp_path: Path) -> None:
    db_file = _create_sample_sqlite_db(tmp_path / "mgr.sqlite")
    cfg = KacaSQLConfig.model_validate(
        {
            "connections": {
                "local_sq": {
                    "engine": "sqlite",
                    "path": str(db_file),
                    "guardrails": {
                        "allowed_schemas": ["main"],
                        "blocked_tables": ["customers"],
                    },
                }
            }
        }
    )
    manager = ConnectionManager(cfg)
    try:
        adapter = await manager.get_adapter("local_sq")
        assert isinstance(adapter, SQLiteAdapter)
        policy = AccessPolicy.from_config(adapter.config)
        assert policy.default_schema == "main"
        assert policy.is_schema_allowed("main")
        assert policy.is_table_blocked("customers", schema="main")
        assert not policy.is_table_blocked("orders", schema="main")

        # SQL guard enforces blocked_tables on sqlite dialect
        with pytest.raises(Exception):
            validate_read_only_sql("SELECT * FROM customers", dialect="sqlite", access_policy=policy)
        assert validate_read_only_sql("SELECT * FROM orders", dialect="sqlite", access_policy=policy)
    finally:
        await manager.close_all()

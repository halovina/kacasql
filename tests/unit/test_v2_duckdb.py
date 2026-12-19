"""Mock-first unit tests for KacaSQL v2.0 Epic 4: DuckDB Strict Read-Only Adapter & Sandbox."""

from __future__ import annotations

import datetime
import time
from pathlib import Path
from typing import Any

import pytest

from kacasql.adapters.duckdb import DuckDBAdapter
from kacasql.core.config import EffectiveConnectionConfig, KacaSQLConfig
from kacasql.core.connection_manager import ConnectionManager
from kacasql.core.errors import ConfigError, QueryTimeoutError, SQLGuardError
from kacasql.core.sql_guard import validate_read_only_sql
from kacasql.server import create_server


class _FakeDuckCursor:
    def __init__(self, description: list[tuple[str]], rows: list[tuple[Any, ...]]) -> None:
        self.description = description
        self._rows = list(rows)

    def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)

    def fetchone(self) -> tuple[Any, ...] | None:
        return self._rows[0] if self._rows else None

    def fetchmany(self, n: int) -> list[tuple[Any, ...]]:
        return self._rows[:n]


class _FakeDuckConnection:
    """In-memory mock of `duckdb.DuckDBPyConnection` for deterministic unit testing."""

    def __init__(self, *, slow_sleep_sec: float = 0.0) -> None:
        self.executed: list[tuple[str, Any]] = []
        self.interrupted = False
        self.closed = False
        self._slow_sleep_sec = slow_sleep_sec

    def interrupt(self) -> None:
        self.interrupted = True

    def close(self) -> None:
        self.closed = True

    def execute(self, sql: str, params: Any = None) -> _FakeDuckCursor:
        self.executed.append((sql.strip(), params))
        low = sql.strip().lower()

        if self._slow_sleep_sec > 0 and low.startswith("select") and "version()" not in low:
            deadline = time.monotonic() + self._slow_sleep_sec
            while time.monotonic() < deadline:
                if self.interrupted:
                    raise RuntimeError("INTERRUPT Error: Interrupted!")
                time.sleep(0.01)

        if low.startswith("set "):
            return _FakeDuckCursor([], [])
        if "select version()" in low:
            return _FakeDuckCursor([("version",)], [("v1.2.0",)])
        if "from information_schema.schemata" in low:
            return _FakeDuckCursor(
                [("schema_name",), ("table_count",), ("view_count",)],
                [("main", 2, 1), ("information_schema", 10, 0)],
            )
        if "from duckdb_tables()" in low and "table_name = ?" in low:
            if params and params[1] == "orders":
                return _FakeDuckCursor(
                    [("table_name",), ("estimated_size",), ("comment",)],
                    [("orders", 3, "Orders warehouse table")],
                )
            return _FakeDuckCursor([("table_name",), ("estimated_size",), ("comment",)], [])
        if "from duckdb_tables()" in low:
            return _FakeDuckCursor(
                [("schema_name",), ("table_name",), ("estimated_size",), ("comment",)],
                [("main", "orders", 3, "Orders warehouse table")],
            )
        if "from duckdb_views()" in low:
            return _FakeDuckCursor(
                [("schema_name",), ("view_name",), ("comment",)],
                [("main", "paid_orders", None)],
            )
        if "from information_schema.columns" in low:
            return _FakeDuckCursor(
                [("column_name",), ("data_type",), ("is_nullable",), ("column_default",)],
                [
                    ("id", "BIGINT", "NO", None),
                    ("status", "VARCHAR", "NO", None),
                    ("updated_at", "TIMESTAMP", "NO", None),
                ],
            )
        if "from duckdb_constraints()" in low:
            return _FakeDuckCursor(
                [("constraint_type",), ("constraint_text",), ("constraint_column_names",)],
                [("PRIMARY KEY", "PRIMARY KEY(id)", ["id"])],
            )
        if "from duckdb_indexes()" in low:
            return _FakeDuckCursor(
                [("index_name",), ("is_unique",), ("is_primary",), ("sql",)],
                [],
            )
        if low.startswith("summarize "):
            return _FakeDuckCursor(
                [
                    ("column_name",),
                    ("column_type",),
                    ("min",),
                    ("max",),
                    ("approx_unique",),
                    ("null_percentage",),
                ],
                [
                    ("id", "BIGINT", "1", "3", 3, "0.00%"),
                    ("status", "VARCHAR", "PAID", "PENDING", 2, "0.00%"),
                ],
            )
        if low.startswith("explain "):
            return _FakeDuckCursor(
                [("explain_key",), ("explain_value",)],
                [("physical_plan", '{"name": "SEQ_SCAN", "table": "orders"}')],
            )
        if "select max(" in low:
            return _FakeDuckCursor(
                [("max_ts",)],
                [(datetime.datetime(2026, 12, 18, 18, 45, 0, tzinfo=datetime.timezone.utc),)],
            )
        if low.startswith("select"):
            # Return 4 rows to test fetchmany(max_rows + 1) truncation when max_rows=2
            return _FakeDuckCursor(
                [("id",), ("status",)],
                [(1, "PAID"), (2, "PENDING"), (3, "PAID"), (4, "CANCELLED")],
            )
        return _FakeDuckCursor([], [])


# ---------------------------------------------------------------------------
# 1. DuckDB SQL AST Guard & `allowed_paths` Sandboxing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 1",
        "WITH cte AS (SELECT id, status FROM orders) SELECT * FROM cte LIMIT 10",
        "SELECT status, COUNT(*) FROM orders GROUP BY status ORDER BY 2 DESC",
    ],
)
def test_duckdb_sql_guard_allows_safe_selects(sql: str) -> None:
    assert validate_read_only_sql(sql, dialect="duckdb") == sql


@pytest.mark.parametrize(
    "unsafe_sql",
    [
        "INSERT INTO orders VALUES (1, 'PAID')",
        "UPDATE orders SET status = 'PAID'",
        "DELETE FROM orders",
        "DROP TABLE orders",
        "CREATE TABLE evil (id INT)",
        "COPY orders TO '/tmp/leak.csv'",
        "ATTACH '/tmp/other.duckdb' AS other",
        "DETACH other",
        "INSTALL httpfs",
        "LOAD httpfs",
        "EXPORT DATABASE '/tmp/dump'",
        "PRAGMA enable_object_cache",
        "SET enable_external_access = true",
        "SELECT * FROM duckdb_secrets()",
        "SELECT getenv('AWS_SECRET_ACCESS_KEY')",
        "SELECT * FROM sqlite_scan('/tmp/a.sqlite', 'users')",
        "SELECT * FROM postgres_scan('dbname=prod', 'public', 'users')",
        "SELECT * FROM mysql_scan('host=127.0.0.1', 'app', 'users')",
    ],
)
def test_duckdb_sql_guard_blocks_writes_extensions_and_unsafe_functions(unsafe_sql: str) -> None:
    with pytest.raises(SQLGuardError):
        validate_read_only_sql(unsafe_sql, dialect="duckdb")


def test_duckdb_sql_guard_enforces_allowed_paths_sandbox(tmp_path: Path) -> None:
    sandbox = tmp_path / "parquet"
    sandbox.mkdir()
    good_file = sandbox / "events.parquet"
    good_glob = f"{sandbox.as_posix()}/*.parquet"

    # Without allowed_paths, ALL file-reading queries are blocked (fail-closed)
    for blocked_no_sandbox in (
        f"SELECT * FROM read_parquet('{good_file.as_posix()}')",
        f"SELECT * FROM read_csv('{sandbox.as_posix()}/a.csv')",
        f"SELECT * FROM '{good_file.as_posix()}'",
        f"SELECT * FROM glob('{good_glob}')",
    ):
        with pytest.raises(SQLGuardError):
            validate_read_only_sql(blocked_no_sandbox, dialect="duckdb", allowed_paths=[])

    # With allowed_paths=[sandbox], local files & globs inside sandbox are allowed
    allowed_queries = [
        f"SELECT * FROM read_parquet('{good_file.as_posix()}')",
        f"SELECT * FROM read_parquet('{good_glob}')",
        f"SELECT * FROM read_parquet(['{sandbox.as_posix()}/a.parquet', '{sandbox.as_posix()}/b.parquet'])",
        f"SELECT * FROM '{good_file.as_posix()}'",
    ]
    for q in allowed_queries:
        assert validate_read_only_sql(q, dialect="duckdb", allowed_paths=[str(sandbox)]) == q

    # Outside sandbox, path traversal, remote URLs, and dynamic expressions are blocked
    blocked_with_sandbox = [
        "SELECT * FROM read_parquet('/etc/passwd')",
        f"SELECT * FROM read_parquet('{sandbox.as_posix()}/../../etc/passwd')",
        "SELECT * FROM read_parquet('https://evil.example/data.parquet')",
        "SELECT * FROM read_parquet('s3://my-bucket/secret.parquet')",
        "SELECT * FROM read_csv('http://127.0.0.1:8080/internal')",
        "SELECT * FROM '/etc/shadow'",
        f"SELECT * FROM read_parquet(concat('{sandbox.as_posix()}/', 'events.parquet'))",
    ]
    for q in blocked_with_sandbox:
        with pytest.raises(SQLGuardError):
            validate_read_only_sql(q, dialect="duckdb", allowed_paths=[str(sandbox)])


# ---------------------------------------------------------------------------
# 2. DuckDBAdapter Lifecycle, Hardening, SUMMARIZE, Timeout & MCP Flow
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_duckdb_adapter_session_hardening_and_basename_overview(tmp_path: Path) -> None:
    db_file = tmp_path / "warehouse.duckdb"
    db_file.write_bytes(b"")  # placeholder file for path existence check

    fake_conn = _FakeDuckConnection()
    connect_calls: list[tuple[str, bool]] = []

    def fake_connector(target: str, *, read_only: bool) -> Any:
        connect_calls.append((target, read_only))
        return fake_conn

    cfg = KacaSQLConfig.model_validate(
        {"connections": {"wh": {"engine": "duckdb", "path": str(db_file)}}}
    ).get_effective_connection("wh")
    adapter = DuckDBAdapter(cfg, connector=fake_connector)

    overview = await adapter.get_overview()
    assert connect_calls == [(str(db_file.resolve()), True)]
    assert overview.version == "DuckDB v1.2.0"
    # Must expose basename only, never full local filesystem path
    assert overview.database_name == "warehouse.duckdb"
    assert str(tmp_path) not in overview.database_name

    # Verify session hardening pragmas/SETs were applied in order
    set_stmts = [sql for sql, _ in fake_conn.executed if sql.startswith("SET ")]
    assert "SET autoinstall_known_extensions = false" in set_stmts
    assert "SET autoload_known_extensions = false" in set_stmts
    assert "SET enable_external_access = false" in set_stmts
    assert set_stmts[-1] == "SET lock_configuration = true"

    # Full adapter surface
    tables = await adapter.list_tables(schema="public")
    assert [t.name for t in tables] == ["orders", "paid_orders"]

    detail = await adapter.describe_table(table="orders", schema="public")
    assert detail.schema_name == "main"
    assert [c.name for c in detail.columns] == ["id", "status", "updated_at"]
    assert detail.columns[0].is_primary_key is True

    query_res = await adapter.execute_read_query(sql="SELECT id, status FROM orders", max_rows=2)
    assert query_res.truncated is True
    assert len(query_res.rows) == 2

    explain_res = await adapter.explain_query(sql="SELECT * FROM orders")
    assert explain_res.plan == {"name": "SEQ_SCAN", "table": "orders"}

    profile = await adapter.profile_table(table="orders", schema="public")
    assert profile.source == "summarize"
    by_col = {c.column: c for c in profile.profiled_columns}
    assert by_col["id"].distinct_count == 3
    assert by_col["id"].null_percent == 0.0
    assert by_col["status"].min_value == "PAID"
    assert by_col["status"].max_value == "PENDING"

    fresh = await adapter.check_freshness(table="orders", schema="public")
    assert fresh.timestamp_column == "updated_at"
    assert fresh.latest_value == "2026-12-18T18:45:00+00:00"

    await adapter.close()
    assert fake_conn.closed is True


@pytest.mark.asyncio
async def test_duckdb_adapter_missing_file_raises_config_error(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.duckdb"
    cfg = KacaSQLConfig.model_validate(
        {"connections": {"wh": {"engine": "duckdb", "path": str(missing)}}}
    ).get_effective_connection("wh")
    adapter = DuckDBAdapter(cfg, connector=lambda *_a, **_k: _FakeDuckConnection())
    with pytest.raises(ConfigError):
        await adapter.get_overview()


@pytest.mark.asyncio
async def test_duckdb_adapter_timeout_triggers_interrupt() -> None:
    slow_conn = _FakeDuckConnection(slow_sleep_sec=2.0)
    cfg = KacaSQLConfig.model_validate(
        {
            "connections": {
                "wh": {
                    "engine": "duckdb",
                    "path": ":memory:",
                    "guardrails": {"timeout_ms": 100},
                }
            }
        }
    ).get_effective_connection("wh")
    adapter = DuckDBAdapter(cfg, connector=lambda *_a, **_k: slow_conn)

    with pytest.raises(QueryTimeoutError):
        await adapter.execute_read_query(sql="SELECT id FROM orders", max_rows=10)
    assert slow_conn.interrupted is True
    await adapter.close()


@pytest.mark.asyncio
async def test_mcp_query_tool_enforces_duckdb_allowed_paths(tmp_path: Path) -> None:
    sandbox = tmp_path / "parquet"
    sandbox.mkdir()
    fake_conn = _FakeDuckConnection()

    cfg = KacaSQLConfig.model_validate(
        {
            "connections": {
                "duck": {
                    "engine": "duckdb",
                    "path": ":memory:",
                    "allowed_paths": [str(sandbox)],
                }
            }
        }
    )

    def factory(eff: EffectiveConnectionConfig) -> DuckDBAdapter:
        return DuckDBAdapter(eff, connector=lambda *_a, **_k: fake_conn)

    mcp = create_server(ConnectionManager(cfg, adapter_factory=factory))
    exec_fn = mcp._tool_manager._tools["execute_read_query"].fn

    # Blocked outside allowed_paths before touching DuckDB
    blocked = await exec_fn(sql="SELECT * FROM read_parquet('/etc/passwd')")
    assert blocked["error"] is True
    assert blocked["error_type"] == "sql_guard_rejected"

    # Allowed inside allowed_paths
    ok = await exec_fn(sql=f"SELECT * FROM read_parquet('{sandbox.as_posix()}/events.parquet')", max_rows=2)
    assert ok.get("error") is not True
    assert ok["row_count"] == 2

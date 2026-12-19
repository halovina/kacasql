"""Mock-first unit tests for KacaSQL v2.0 Epic 3: Data Analyst Tools (`analytics` toolset)."""

from __future__ import annotations

import json
import sqlite3
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator
from unittest.mock import AsyncMock

import pytest

from kacasql.adapters.base import (
    BaseDatabaseAdapter,
    ColumnInfo,
    DatabaseOverview,
    ExplainResult,
    FreshnessResult,
    IndexInfo,
    RawQueryResult,
    RelationshipInfo,
    SampleResult,
    SchemaInfo,
    SchemaSearchMatch,
    TableDetail,
    TableInfo,
    detect_timestamp_columns,
)
from kacasql.adapters.postgres import PostgresAdapter
from kacasql.adapters.sqlite import SQLiteAdapter
from kacasql.core.config import EffectiveConnectionConfig, KacaSQLConfig
from kacasql.core.connection_manager import ConnectionManager
from kacasql.core.formatter import MASKED_VALUE
from kacasql.server import create_server


class _AnalyticsMockAdapter(BaseDatabaseAdapter):
    """Fully mocked BaseDatabaseAdapter for deterministic Epic 3 unit tests."""

    def __init__(
        self,
        config: EffectiveConnectionConfig,
        *,
        tables: dict[str, TableDetail],
        sample_data: dict[str, tuple[list[str], list[list[Any]]]] | None = None,
        latest_ts: str | None = "2026-12-19T08:00:00+00:00",
    ) -> None:
        super().__init__(config)
        self._tables = tables
        self._sample_data = sample_data or {}
        self._latest_ts = latest_ts
        self.describe_calls: list[str] = []

    @property
    def dialect(self) -> str:
        return "postgres"

    async def close(self) -> None:
        return None

    async def get_overview(self) -> DatabaseOverview:
        return DatabaseOverview(
            connection_id=self.config.connection_id,
            engine=self.config.engine,
            version="PostgreSQL 16.4",
            database_name="analytics_db",
            timezone="UTC",
            schemas=await self.list_schemas(),
        )

    async def list_schemas(self, *, include_system: bool = False) -> list[SchemaInfo]:
        return [SchemaInfo(name="public", table_count=len(self._tables), view_count=0)]

    async def list_tables(self, *, schema: str = "public", include_views: bool = True) -> list[TableInfo]:
        return [
            TableInfo(
                schema_name=d.schema_name,
                name=d.table,
                table_type=d.table_type,
                estimated_rows=d.estimated_rows,
                total_size=d.total_size,
                stats_last_analyzed=d.stats_last_analyzed,
            )
            for d in self._tables.values()
            if d.schema_name == schema
        ]

    async def search_schema(
        self, *, query: str, schema: str | None = None, limit: int = 30
    ) -> list[SchemaSearchMatch]:
        return []

    async def describe_table(self, *, table: str, schema: str = "public") -> TableDetail:
        self.describe_calls.append(table)
        return self._tables[table]

    async def get_table_relationships(self, *, table: str, schema: str = "public") -> RelationshipInfo:
        return RelationshipInfo(schema_name=schema, table=table)

    async def get_table_sample(self, *, table: str, schema: str = "public", limit: int = 5) -> RawQueryResult:
        cols, rows = self._sample_data.get(table, ([], []))
        return RawQueryResult(columns=cols, rows=rows[:limit], execution_time_ms=1.0)

    async def sample_rows(
        self,
        *,
        table: str,
        schema: str = "public",
        columns: list[str] | None = None,
        limit: int = 5,
    ) -> SampleResult:
        cols, rows = self._sample_data.get(table, ([], []))
        if columns:
            idx = [cols.index(c) for c in columns]
            cols = list(columns)
            rows = [[r[i] for i in idx] for r in rows]
        return SampleResult(
            schema_name=schema,
            table=table,
            sampling_method="limit",
            columns=cols,
            rows=rows[:limit],
            execution_time_ms=1.0,
        )

    async def check_freshness(
        self,
        *,
        table: str,
        schema: str = "public",
        timestamp_column: str | None = None,
    ) -> FreshnessResult:
        base = await super().check_freshness(table=table, schema=schema, timestamp_column=timestamp_column)
        return base.model_copy(update={"latest_value": self._latest_ts if base.timestamp_column else None})

    async def execute_read_query(self, *, sql: str, max_rows: int = 50) -> RawQueryResult:
        return RawQueryResult()

    async def explain_query(self, *, sql: str, analyze: bool = False, buffers: bool = False) -> ExplainResult:
        return ExplainResult(plan={}, execution_time_ms=0.5)


def _get_tool(mcp: Any, name: str) -> Any:
    return mcp._tool_manager._tools[name].fn


@pytest.mark.asyncio
async def test_analytics_tools_registered_only_when_toolset_enabled() -> None:
    cfg_core = KacaSQLConfig.model_validate(
        {
            "defaults": {"toolsets": ["core"]},
            "connections": {"pg": {"engine": "postgres", "dsn_env": "PG_DSN"}},
        }
    )
    mcp_core = create_server(ConnectionManager(cfg_core))
    core_names = {t.name for t in await mcp_core.list_tools()}
    assert "profile_table" not in core_names
    assert "check_freshness" not in core_names
    assert "compare_schemas" not in core_names

    cfg_both = KacaSQLConfig.model_validate(
        {
            "defaults": {"toolsets": ["core", "analytics"]},
            "connections": {"pg": {"engine": "postgres", "dsn_env": "PG_DSN"}},
        }
    )
    mcp_both = create_server(ConnectionManager(cfg_both))
    both_names = {t.name for t in await mcp_both.list_tools()}
    assert {"profile_table", "check_freshness", "compare_schemas"}.issubset(both_names)


@pytest.mark.asyncio
async def test_profile_table_computes_stats_and_masks_column_and_value_pii() -> None:
    users_detail = TableDetail(
        schema_name="public",
        table="users",
        table_type="table",
        estimated_rows=4,
        stats_last_analyzed="2026-12-19T01:00:00+00:00",
        columns=[
            ColumnInfo(name="status", data_type="text", is_nullable=True),
            ColumnInfo(name="password_hash", data_type="text", is_nullable=False),
            ColumnInfo(name="notes", data_type="text", is_nullable=True),
        ],
    )
    sample_data = {
        "users": (
            ["status", "password_hash", "notes"],
            [
                ["ACTIVE", "hash_aaa", "Contact alice@example.com for help"],
                ["ACTIVE", "hash_bbb", "Contact alice@example.com for help"],
                ["INACTIVE", "hash_ccc", "NIK 3201123456789012 verified"],
                [None, "hash_ddd", None],
            ],
        )
    }

    cfg = KacaSQLConfig.model_validate(
        {
            "defaults": {"toolsets": ["core", "analytics"]},
            "connections": {
                "pg": {
                    "engine": "postgres",
                    "dsn_env": "PG_DSN",
                    "guardrails": {"pii_value_presets": ["email", "id_nik"]},
                }
            },
        }
    )
    adapter_box: list[_AnalyticsMockAdapter] = []

    def factory(eff: EffectiveConnectionConfig) -> BaseDatabaseAdapter:
        a = _AnalyticsMockAdapter(eff, tables={"users": users_detail}, sample_data=sample_data)
        adapter_box.append(a)
        return a

    mcp = create_server(ConnectionManager(cfg, adapter_factory=factory))
    profile_fn = _get_tool(mcp, "profile_table")

    res = await profile_fn(table="users", top_n=2)
    assert res["source"] == "sample"
    assert res["sample_size"] == 4
    assert res["masked_columns_applied"] == ["password_hash"]

    cols = {c["column"]: c for c in res["columns"]}
    assert cols["status"]["null_percent"] == 25.0
    assert cols["status"]["distinct_count"] == 2
    assert cols["status"]["top_values"][0] == {"value": "ACTIVE", "count": 2}

    # Column-level PII must be completely masked in min, max, and top_values
    assert cols["password_hash"]["masked"] is True
    assert cols["password_hash"]["min_value"] == MASKED_VALUE
    assert cols["password_hash"]["max_value"] == MASKED_VALUE
    assert all(item["value"] == MASKED_VALUE for item in cols["password_hash"]["top_values"])
    assert "hash_aaa" not in json.dumps(res)

    # Value-level PII inside free-text notes must be redacted
    serialized = json.dumps(res)
    assert "alice@example.com" not in serialized
    assert "3201123456789012" not in serialized
    assert "[REDACTED:email]" in serialized
    assert "[REDACTED:id_nik]" in serialized

    # Credential table blocked before touching DB
    adapter_box[0].describe_calls.clear()
    blocked = await profile_fn(table="refresh_token")
    assert blocked["error_type"] == "access_control_rejected"
    assert adapter_box[0].describe_calls == []


@pytest.mark.asyncio
async def test_postgres_profile_table_reads_pg_stats_without_full_scan() -> None:
    cfg = KacaSQLConfig.model_validate(
        {"connections": {"pg": {"engine": "postgres", "dsn_env": "PG_DSN"}}}
    ).get_effective_connection("pg")
    adapter = PostgresAdapter(cfg)

    detail = TableDetail(
        schema_name="public",
        table="orders",
        table_type="table",
        estimated_rows=10000,
        stats_last_analyzed="2026-12-19T02:00:00+00:00",
        columns=[
            ColumnInfo(name="status", data_type="text", is_nullable=False),
            ColumnInfo(name="user_id", data_type="bigint", is_nullable=False),
        ],
    )
    adapter.describe_table = AsyncMock(return_value=detail)  # type: ignore[method-assign]

    mock_cur = AsyncMock()
    mock_cur.fetchall.return_value = [
        ("status", 0.05, 3.0, ["PAID", "PENDING"], [0.7, 0.25], None),
        ("user_id", 0.0, -0.5, None, None, ["1", "5000", "9999"]),
    ]

    @asynccontextmanager
    async def _fake_cursor() -> AsyncIterator[Any]:
        yield mock_cur

    adapter._read_only_cursor = _fake_cursor  # type: ignore[method-assign]

    profile = await adapter.profile_table(table="orders", top_n=5)
    assert profile.source == "pg_stats"
    by_col = {c.column: c for c in profile.profiled_columns}
    assert by_col["status"].null_percent == 5.0
    assert by_col["status"].distinct_count == 3
    assert by_col["status"].top_values == [
        {"value": "PAID", "frequency": 0.7},
        {"value": "PENDING", "frequency": 0.25},
    ]
    # Negative n_distinct (-0.5) * estimated_rows (10000) == 5000
    assert by_col["user_id"].distinct_count == 5000
    assert by_col["user_id"].min_value == "1"
    assert by_col["user_id"].max_value == "9999"


@pytest.mark.asyncio
async def test_check_freshness_auto_detection_and_sqlite_real_max(tmp_path: Path) -> None:
    cols = [
        ColumnInfo(name="id", data_type="integer", is_nullable=False),
        ColumnInfo(name="created_at", data_type="timestamp", is_nullable=False),
        ColumnInfo(name="updated_at", data_type="timestamp", is_nullable=True),
    ]
    assert detect_timestamp_columns(cols) == ["updated_at", "created_at"]

    # Ephemeral local SQLite DB (no external server) to verify real MAX(timestamp_column) query
    db_file = tmp_path / "fresh.sqlite"
    con = sqlite3.connect(db_file)
    con.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, created_at TEXT, updated_at TEXT)")
    con.execute("INSERT INTO orders VALUES (1, '2026-12-01T10:00:00Z', '2026-12-10T12:00:00Z')")
    con.execute("INSERT INTO orders VALUES (2, '2026-12-05T10:00:00Z', '2026-12-18T15:30:00Z')")
    con.commit()
    con.close()

    cfg = KacaSQLConfig.model_validate(
        {
            "defaults": {"toolsets": ["core", "analytics"]},
            "connections": {"local_sq": {"engine": "sqlite", "path": str(db_file)}},
        }
    )
    mgr = ConnectionManager(cfg, adapter_factory=lambda eff: SQLiteAdapter(eff))
    mcp = create_server(mgr)
    fresh_fn = _get_tool(mcp, "check_freshness")

    res = await fresh_fn(table="orders")
    assert res["timestamp_column"] == "updated_at"
    assert res["latest_value"] == "2026-12-18T15:30:00Z"
    assert res["candidate_columns"] == ["updated_at", "created_at"]

    explicit = await fresh_fn(table="orders", timestamp_column="created_at")
    assert explicit["timestamp_column"] == "created_at"
    assert explicit["latest_value"] == "2026-12-05T10:00:00Z"

    bad = await fresh_fn(table="orders", timestamp_column="nonexistent_col")
    assert bad["error"] is True
    assert bad["error_type"] == "database_error"

    await mgr.close_all()


@pytest.mark.asyncio
async def test_compare_schemas_detects_drift_and_respects_blocked_tables() -> None:
    tables_a = {
        "orders": TableDetail(
            schema_name="public",
            table="orders",
            table_type="table",
            estimated_rows=100,
            columns=[
                ColumnInfo(name="id", data_type="integer", is_nullable=False),
                ColumnInfo(name="amount", data_type="integer", is_nullable=False),
                ColumnInfo(name="legacy_col", data_type="text", is_nullable=True),
            ],
            indexes=[IndexInfo(name="idx_orders_pk", is_unique=True, is_primary=True, columns=["id"], definition="")],
        ),
        "users": TableDetail(
            schema_name="public",
            table="users",
            table_type="table",
            estimated_rows=50,
            columns=[ColumnInfo(name="id", data_type="integer", is_nullable=False)],
        ),
        "only_local_tbl": TableDetail(
            schema_name="public",
            table="only_local_tbl",
            table_type="table",
            columns=[ColumnInfo(name="id", data_type="integer", is_nullable=False)],
        ),
        "refresh_token": TableDetail(
            schema_name="public",
            table="refresh_token",
            table_type="table",
            columns=[ColumnInfo(name="token", data_type="text", is_nullable=False)],
        ),
    }
    tables_b = {
        "orders": TableDetail(
            schema_name="public",
            table="orders",
            table_type="table",
            estimated_rows=250,
            columns=[
                ColumnInfo(name="id", data_type="integer", is_nullable=False),
                ColumnInfo(name="amount", data_type="bigint", is_nullable=True),
                ColumnInfo(name="currency", data_type="text", is_nullable=False),
            ],
            indexes=[
                IndexInfo(name="idx_orders_pk", is_unique=True, is_primary=True, columns=["id"], definition=""),
                IndexInfo(name="idx_orders_currency", is_unique=False, is_primary=False, columns=["currency"], definition=""),
            ],
        ),
        "users": TableDetail(
            schema_name="public",
            table="users",
            table_type="table",
            estimated_rows=50,
            columns=[ColumnInfo(name="id", data_type="integer", is_nullable=False)],
        ),
        "only_staging_tbl": TableDetail(
            schema_name="public",
            table="only_staging_tbl",
            table_type="table",
            columns=[ColumnInfo(name="id", data_type="integer", is_nullable=False)],
        ),
    }

    cfg = KacaSQLConfig.model_validate(
        {
            "defaults": {"toolsets": ["core", "analytics"]},
            "connections": {
                "local_pg": {"engine": "postgres", "dsn_env": "LOCAL_DSN"},
                "staging_pg": {"engine": "postgres", "dsn_env": "STAGING_DSN", "environment": "staging"},
            },
        }
    )

    def factory(eff: EffectiveConnectionConfig) -> BaseDatabaseAdapter:
        return _AnalyticsMockAdapter(eff, tables=tables_a if eff.connection_id == "local_pg" else tables_b)

    mcp = create_server(ConnectionManager(cfg, adapter_factory=factory))
    compare_fn = _get_tool(mcp, "compare_schemas")

    res = await compare_fn(connection_a="local_pg", connection_b="staging_pg")
    assert res["has_drift"] is True
    # `refresh_token` is hidden by default credential denylist and never leaks into only_in_a
    assert res["only_in_a"] == ["only_local_tbl"]
    assert res["only_in_b"] == ["only_staging_tbl"]
    assert res["identical_tables_count"] == 1  # `users` is identical
    assert len(res["table_diffs"]) == 1

    orders_diff = res["table_diffs"][0]
    assert orders_diff["table"] == "orders"
    assert orders_diff["columns_only_in_a"] == ["legacy_col"]
    assert orders_diff["columns_only_in_b"] == ["currency"]
    assert orders_diff["column_changes"] == [
        {
            "column": "amount",
            "type_a": "integer",
            "type_b": "bigint",
            "nullable_a": False,
            "nullable_b": True,
        }
    ]
    assert orders_diff["indexes_only_in_b"] == ["idx_orders_currency"]
    assert orders_diff["row_delta"] == 150

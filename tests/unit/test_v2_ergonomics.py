"""Mock-first unit tests for KacaSQL v2.0 Epic 2: Tool Cleanup, Compact JSON & Ergonomics."""

from __future__ import annotations

import datetime
import json
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator
from unittest.mock import AsyncMock

import pytest

from kacasql.adapters.base import (
    BaseDatabaseAdapter,
    ColumnInfo,
    DatabaseOverview,
    ExplainResult,
    RawQueryResult,
    RelationshipInfo,
    SampleResult,
    SchemaInfo,
    SchemaSearchMatch,
    TableDetail,
    TableInfo,
)
from kacasql.adapters.postgres import PostgresAdapter
from kacasql.core.config import EffectiveConnectionConfig, KacaSQLConfig
from kacasql.core.connection_manager import ConnectionManager
from kacasql.core.errors import DatabaseExecutionError
from kacasql.core.formatter import strip_nulls
from kacasql.server import create_server


class _MockAdapter(BaseDatabaseAdapter):
    """Fully mocked BaseDatabaseAdapter for deterministic Epic 2 unit tests."""

    def __init__(
        self,
        config: EffectiveConnectionConfig,
        *,
        fail_overview: Exception | None = None,
        server_version: str = "PostgreSQL 16.4",
    ) -> None:
        super().__init__(config)
        self._fail_overview = fail_overview
        self._server_version = server_version
        self.list_tables_calls: list[str] = []

    @property
    def dialect(self) -> str:
        return "postgres"

    async def close(self) -> None:
        return None

    async def get_overview(self) -> DatabaseOverview:
        if self._fail_overview is not None:
            raise self._fail_overview
        return DatabaseOverview(
            connection_id=self.config.connection_id,
            engine=self.config.engine,
            version=self._server_version,
            database_name="ecommerce",
            timezone="UTC",
            extensions=["uuid-ossp"],
            schemas=await self.list_schemas(),
        )

    async def list_schemas(self, *, include_system: bool = False) -> list[SchemaInfo]:
        return [
            SchemaInfo(name="public", table_count=3, view_count=0),
            SchemaInfo(name="analytics", table_count=2, view_count=0),
            SchemaInfo(name="private", table_count=1, view_count=0),
        ]

    async def list_tables(self, *, schema: str = "public", include_views: bool = True) -> list[TableInfo]:
        self.list_tables_calls.append(schema)
        catalog: dict[str, list[TableInfo]] = {
            "public": [
                TableInfo(
                    schema_name="public",
                    name="orders",
                    table_type="table",
                    estimated_rows=5000,
                    total_size="2 MB",
                    stats_last_analyzed="2026-12-19T01:00:00+00:00",
                    comment=None,
                ),
                TableInfo(
                    schema_name="public",
                    name="refresh_token",
                    table_type="table",
                    estimated_rows=100,
                ),
            ],
            "analytics": [
                TableInfo(
                    schema_name="analytics",
                    name="page_views",
                    table_type="table",
                    estimated_rows=250000,
                    total_size="48 MB",
                    stats_last_analyzed="2026-12-19T02:00:00+00:00",
                ),
            ],
            "private": [
                TableInfo(schema_name="private", name="internal_secrets", table_type="table"),
            ],
        }
        return catalog.get(schema, [])

    async def search_schema(
        self, *, query: str, schema: str | None = None, limit: int = 30
    ) -> list[SchemaSearchMatch]:
        return []

    async def describe_table(self, *, table: str, schema: str = "public") -> TableDetail:
        return TableDetail(
            schema_name=schema,
            table=table,
            table_type="table",
            estimated_rows=250000,
            total_size="48 MB",
            stats_last_analyzed="2026-12-19T02:00:00+00:00",
            comment=None,
            columns=[
                ColumnInfo(name="id", data_type="bigint", is_nullable=False, is_primary_key=True),
                ColumnInfo(name="email", data_type="text", is_nullable=False),
                ColumnInfo(name="password_hash", data_type="text", is_nullable=False),
                ColumnInfo(name="api_token", data_type="text", is_nullable=True),
            ],
        )

    async def get_table_relationships(self, *, table: str, schema: str = "public") -> RelationshipInfo:
        return RelationshipInfo(schema_name=schema, table=table)

    async def get_table_sample(self, *, table: str, schema: str = "public", limit: int = 5) -> RawQueryResult:
        return RawQueryResult(
            columns=["id", "deleted_at", "password_hash"],
            rows=[[1, None, "hash123"]],
            execution_time_ms=1.2,
        )

    async def sample_rows(
        self,
        *,
        table: str,
        schema: str = "public",
        columns: list[str] | None = None,
        limit: int = 5,
    ) -> SampleResult:
        return SampleResult(
            schema_name=schema,
            table=table,
            sampling_method="limit",
            columns=["id", "deleted_at", "password_hash"],
            rows=[[1, None, "hash123"]],
            execution_time_ms=1.2,
        )

    async def execute_read_query(self, *, sql: str, max_rows: int) -> RawQueryResult:
        return RawQueryResult(columns=["id", "note"], rows=[[1, None]])

    async def explain_query(self, *, sql: str, analyze: bool = False, buffers: bool = False) -> ExplainResult:
        return ExplainResult(plan={})


def _get_tool(mcp: Any, name: str) -> Any:
    return mcp._tool_manager._tools[name].fn


def test_strip_nulls_omits_envelope_nulls_but_preserves_sql_row_nulls() -> None:
    raw = {
        "connection_id": "pg",
        "comment": None,
        "count": 0,
        "truncated": False,
        "empty_str": "",
        "nested": {"a": 1, "b": None},
        "items": [{"name": "orders", "comment": None}],
        "rows": [{"id": 1, "deleted_at": None}],
    }
    cleaned = strip_nulls(raw)
    assert "comment" not in cleaned
    assert cleaned["count"] == 0
    assert cleaned["truncated"] is False
    assert cleaned["empty_str"] == ""
    assert cleaned["nested"] == {"a": 1}
    assert cleaned["items"] == [{"name": "orders"}]
    # SQL NULL inside `rows` MUST be preserved!
    assert cleaned["rows"] == [{"id": 1, "deleted_at": None}]


@pytest.mark.asyncio
async def test_check_connections_concurrent_health_and_credential_safety() -> None:
    cfg = KacaSQLConfig.model_validate(
        {
            "connections": {
                "pg_ok": {"engine": "postgres", "dsn_env": "PG_OK_DSN", "environment": "local"},
                "pg_replica": {"engine": "postgres", "dsn_env": "PG_REP_DSN", "environment": "prod"},
                "pg_down": {"engine": "postgres", "dsn_env": "PG_DOWN_DSN", "environment": "staging"},
            }
        }
    )

    def factory(eff: EffectiveConnectionConfig) -> BaseDatabaseAdapter:
        if eff.connection_id == "pg_down":
            return _MockAdapter(
                eff,
                fail_overview=DatabaseExecutionError(
                    "Connection failed for postgresql://admin:SuperSecret99@db.internal:5432/app",
                    hint="Check network connectivity.",
                ),
            )
        return _MockAdapter(eff, server_version="PostgreSQL 16.4")

    mcp = create_server(ConnectionManager(cfg, adapter_factory=factory))
    check_fn = _get_tool(mcp, "check_connections")

    res = await check_fn()
    assert res["total"] == 3
    assert res["healthy"] == 2
    assert res["unhealthy"] == 1

    by_id = {c["connection_id"]: c for c in res["connections"]}
    assert by_id["pg_ok"]["status"] == "ok"
    assert by_id["pg_ok"]["server_version"] == "PostgreSQL 16.4"
    assert isinstance(by_id["pg_ok"]["latency_ms"], float)

    assert by_id["pg_down"]["status"] == "error"
    assert "SuperSecret99" not in json.dumps(res)
    assert "db.internal" not in json.dumps(res)

    # Subset check
    subset = await check_fn(connection_ids=["pg_ok"])
    assert subset["total"] == 1
    assert subset["healthy"] == 1

    # Invalid empty subset
    empty = await check_fn(connection_ids=[])
    assert empty["error"] is True
    assert empty["error_type"] == "invalid_input"


@pytest.mark.asyncio
async def test_list_tables_wildcard_scans_all_permitted_schemas() -> None:
    cfg = KacaSQLConfig.model_validate(
        {
            "connections": {
                "pg": {
                    "engine": "postgres",
                    "dsn_env": "PG_DSN",
                    "guardrails": {"allowed_schemas": ["public", "analytics"]},
                    "annotations": {"tables": {"analytics.page_views": "Partitioned web telemetry"}},
                }
            }
        }
    )
    adapters: dict[str, _MockAdapter] = {}

    def factory(eff: EffectiveConnectionConfig) -> BaseDatabaseAdapter:
        a = _MockAdapter(eff)
        adapters[eff.connection_id] = a
        return a

    mcp = create_server(ConnectionManager(cfg, adapter_factory=factory))
    list_tables_fn = _get_tool(mcp, "list_tables")

    res = await list_tables_fn(schema="*")
    assert res["schema"] == "*"
    assert res["schemas_scanned"] == ["public", "analytics"]
    # `private` schema excluded by allowed_schemas; `refresh_token` excluded by default credential denylist
    names = [(t["schema_name"], t["name"]) for t in res["tables"]]
    assert names == [("public", "orders"), ("analytics", "page_views")]
    assert res["count"] == 2

    page_views = next(t for t in res["tables"] if t["name"] == "page_views")
    assert page_views["annotation"] == "Partitioned web telemetry"
    assert page_views["stats_last_analyzed"] == "2026-12-19T02:00:00+00:00"
    # Compact JSON: `comment` is None on `orders`, so key must be omitted
    orders = next(t for t in res["tables"] if t["name"] == "orders")
    assert "comment" not in orders


@pytest.mark.asyncio
async def test_describe_table_exposes_pii_masking_policy_and_omits_nulls() -> None:
    cfg = KacaSQLConfig.model_validate(
        {
            "connections": {
                "pg": {
                    "engine": "postgres",
                    "dsn_env": "PG_DSN",
                    "guardrails": {"custom_pii_columns": ["email"]},
                }
            }
        }
    )
    mcp = create_server(ConnectionManager(cfg, adapter_factory=lambda eff: _MockAdapter(eff)))
    describe_fn = _get_tool(mcp, "describe_table")

    res = await describe_fn(table="users")
    assert res["stats_last_analyzed"] == "2026-12-19T02:00:00+00:00"
    assert "comment" not in res  # stripped because None

    cols = {c["name"]: c for c in res["columns"]}
    assert "masked" not in cols["id"]
    assert "default" not in cols["id"]  # stripped because None

    assert cols["email"]["masked"] is True
    assert "email" in cols["email"]["mask_reason"]

    assert cols["password_hash"]["masked"] is True
    assert "*password*" in cols["password_hash"]["mask_reason"]

    assert cols["api_token"]["masked"] is True
    assert "*token*" in cols["api_token"]["mask_reason"]


@pytest.mark.asyncio
async def test_postgres_adapter_partitioned_stats_sql_and_timestamp_parsing() -> None:
    cfg = KacaSQLConfig.model_validate(
        {"connections": {"pg": {"engine": "postgres", "dsn_env": "PG_DSN"}}}
    ).get_effective_connection("pg")
    adapter = PostgresAdapter(cfg)

    executed_sql: list[str] = []
    analyzed_dt = datetime.datetime(2026, 12, 19, 2, 30, 0, tzinfo=datetime.timezone.utc)

    mock_cur = AsyncMock()

    async def _fake_execute(sql: str, params: Any = None) -> None:
        executed_sql.append(sql)

    mock_cur.execute.side_effect = _fake_execute
    mock_cur.fetchall.return_value = [
        ("analytics", "page_views", "table", 250000, "48 MB", analyzed_dt, "Partitioned parent"),
    ]

    @asynccontextmanager
    async def _fake_cursor() -> AsyncIterator[Any]:
        yield mock_cur

    adapter._read_only_cursor = _fake_cursor  # type: ignore[method-assign]

    tables = await adapter.list_tables(schema="analytics")
    assert len(tables) == 1
    assert tables[0].name == "page_views"
    assert tables[0].estimated_rows == 250000
    assert tables[0].total_size == "48 MB"
    assert tables[0].stats_last_analyzed == "2026-12-19T02:30:00+00:00"
    assert "pg_partition_tree" in executed_sql[0]
    assert "pg_stat_all_tables" in executed_sql[0]

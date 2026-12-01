"""End-to-end integration tests for PostgresAdapter against Docker PostgreSQL 16.

Run with:
    docker compose -f docker/docker-compose.yml up -d
    KACASQL_TEST_PG_DSN=postgresql://kacasql:kacasql_dev_password@localhost:5439/ecommerce \
        uv run pytest tests/integration/
"""

from __future__ import annotations

import os

import pytest

from kacasql.adapters.postgres import PostgresAdapter
from kacasql.core.config import EffectiveConnectionConfig
from kacasql.core.errors import QueryTimeoutError, SQLGuardError
from kacasql.core.formatter import MASKED_VALUE, format_rows

TEST_PG_DSN = os.environ.get("KACASQL_TEST_PG_DSN")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not TEST_PG_DSN,
        reason="Set KACASQL_TEST_PG_DSN to run PostgreSQL integration tests (see docker/docker-compose.yml).",
    ),
]


def _make_config(
    *,
    conn_id: str = "test_pg",
    timeout_sec: int = 10,
    hard_max_rows: int = 50,
    max_cell_chars: int = 1000,
) -> EffectiveConnectionConfig:
    return EffectiveConnectionConfig(
        connection_id=conn_id,
        engine="postgres",
        dsn_env="KACASQL_TEST_PG_DSN",
        environment="local",
        access_mode="read_only",
        description="Integration test PostgreSQL",
        query_timeout_sec=timeout_sec,
        default_max_rows=20,
        hard_max_rows=hard_max_rows,
        max_cell_chars=max_cell_chars,
        pool_min_size=1,
        pool_max_size=2,
        masked_columns=["*password*", "*token*", "nik"],
    )


@pytest.mark.asyncio
async def test_discovery_and_inspection_end_to_end() -> None:
    adapter = PostgresAdapter(_make_config())
    try:
        # 1. list_schemas
        schemas = await adapter.list_schemas()
        schema_names = {s.name for s in schemas}
        assert {"public", "analytics"}.issubset(schema_names)
        assert "pg_catalog" not in schema_names

        # 2. list_tables
        tables = await adapter.list_tables(schema="public", include_views=True)
        table_map = {t.name: t for t in tables}
        assert {"users", "products", "orders", "order_items", "active_orders_summary"}.issubset(
            table_map.keys()
        )
        assert table_map["active_orders_summary"].table_type == "view"
        assert table_map["users"].comment is not None

        # 3. search_schema (multi-schema column search)
        matches = await adapter.search_schema(query="tenant_id")
        matched_tables = {(m.schema_name, m.table, m.column) for m in matches}
        assert ("public", "users", "tenant_id") in matched_tables
        assert ("public", "orders", "tenant_id") in matched_tables
        assert ("analytics", "daily_metrics", "tenant_id") in matched_tables

        # 4. describe_table
        detail = await adapter.describe_table(table="orders", schema="public")
        col_names = {c.name for c in detail.columns}
        assert {"id", "tenant_id", "user_id", "status", "total_amount"}.issubset(col_names)
        assert any(idx.name == "idx_orders_user_status" for idx in detail.indexes)
        assert any(fk.ref_table == "users" and fk.column == "user_id" for fk in detail.foreign_keys)

        # 5. get_table_relationships
        rels = await adapter.get_table_relationships(table="orders", schema="public")
        assert any(fk.ref_table == "users" for fk in rels.outbound)
        assert any(fk.from_table == "order_items" for fk in rels.inbound)

        # 6. get_overview
        overview = await adapter.get_overview()
        assert overview.database_name == "ecommerce"
        assert "PostgreSQL" in overview.version
        assert any(ext.startswith("uuid-ossp") for ext in overview.extensions)
    finally:
        await adapter.close()


@pytest.mark.asyncio
async def test_sample_masking_truncation_and_query_execution() -> None:
    adapter = PostgresAdapter(_make_config(max_cell_chars=200))
    try:
        # Sample users and verify PII masking
        sample = await adapter.get_table_sample(table="users", schema="public", limit=5)
        rows, masked = format_rows(
            sample.columns,
            sample.rows,
            masked_patterns=adapter.config.masked_columns,
            max_cell_chars=adapter.config.max_cell_chars,
        )
        assert len(rows) == 2
        assert set(masked) == {"password_hash", "api_token", "nik"}
        for r in rows:
            assert r["password_hash"] == MASKED_VALUE
            assert r["api_token"] == MASKED_VALUE
            assert r["nik"] == MASKED_VALUE

        # Execute read query with row cap & long cell truncation
        raw = await adapter.execute_read_query(
            sql="SELECT id, notes FROM orders ORDER BY id",
            max_rows=1,
        )
        assert raw.truncated is True
        assert len(raw.rows) == 1

        raw_all = await adapter.execute_read_query(
            sql="SELECT id, notes FROM orders ORDER BY id",
            max_rows=10,
        )
        formatted, _ = format_rows(
            raw_all.columns,
            raw_all.rows,
            masked_patterns=adapter.config.masked_columns,
            max_cell_chars=200,
        )
        assert "[truncated, total 2500 chars]" in formatted[1]["notes"]

        # EXPLAIN query
        plan_res = await adapter.explain_query(
            sql="SELECT * FROM orders WHERE tenant_id = 101",
            analyze=True,
            buffers=True,
        )
        assert plan_res.plan is not None
        assert plan_res.execution_time_ms >= 0
    finally:
        await adapter.close()


@pytest.mark.asyncio
async def test_db_level_read_only_and_statement_timeout() -> None:
    adapter = PostgresAdapter(_make_config(timeout_sec=1))
    try:
        # Layer 2 check: even if sql_guard were bypassed, DB READ ONLY transaction blocks writes
        with pytest.raises(SQLGuardError):
            await adapter.execute_read_query(
                sql="DELETE FROM order_items WHERE id = 999999",
                max_rows=10,
            )

        # Statement timeout check using pg_sleep(2) with 1s timeout
        with pytest.raises(QueryTimeoutError):
            await adapter.execute_read_query(
                sql="SELECT pg_sleep(2)",
                max_rows=10,
            )
    finally:
        await adapter.close()

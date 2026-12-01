"""End-to-end integration tests for MySQLAdapter against Docker MySQL 8.

Run with:
    docker compose -f docker/docker-compose.yml up -d mysql
    KACASQL_TEST_MYSQL_DSN=mysql://kacasql:kacasql_dev_password@127.0.0.1:3309/ecommerce \
        uv run pytest tests/integration/test_mysql_adapter.py
"""

from __future__ import annotations

import os

import pytest

from kacasql.adapters.mysql import MySQLAdapter
from kacasql.core.config import EffectiveConnectionConfig
from kacasql.core.errors import QueryTimeoutError, SQLGuardError
from kacasql.core.formatter import MASKED_VALUE, format_rows

TEST_MYSQL_DSN = os.environ.get("KACASQL_TEST_MYSQL_DSN")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not TEST_MYSQL_DSN,
        reason="Set KACASQL_TEST_MYSQL_DSN to run MySQL integration tests (see docker/docker-compose.yml).",
    ),
]


def _make_config(
    *,
    conn_id: str = "test_mysql",
    timeout_sec: int = 10,
    hard_max_rows: int = 50,
    max_cell_chars: int = 1000,
) -> EffectiveConnectionConfig:
    return EffectiveConnectionConfig(
        connection_id=conn_id,
        engine="mysql",
        dsn_env="KACASQL_TEST_MYSQL_DSN",
        environment="local",
        access_mode="read_only",
        description="Integration test MySQL 8",
        query_timeout_sec=timeout_sec,
        default_max_rows=20,
        hard_max_rows=hard_max_rows,
        max_cell_chars=max_cell_chars,
        pool_min_size=1,
        pool_max_size=2,
        masked_columns=["*password*", "*token*", "nik"],
    )


@pytest.mark.asyncio
async def test_mysql_discovery_and_inspection_end_to_end() -> None:
    adapter = MySQLAdapter(_make_config())
    try:
        # 1. list_schemas
        schemas = await adapter.list_schemas()
        schema_names = {s.name for s in schemas}
        assert {"ecommerce", "analytics"}.issubset(schema_names)
        assert "information_schema" not in schema_names

        # 2. list_tables (auto-resolves default 'public' to active 'ecommerce' DB)
        tables = await adapter.list_tables(schema="public", include_views=True)
        table_map = {t.name: t for t in tables}
        assert {"users", "products", "orders", "order_items", "active_orders_summary"}.issubset(
            table_map.keys()
        )
        assert table_map["active_orders_summary"].table_type == "view"
        assert table_map["users"].comment is not None

        # 3. search_schema (multi-database column search)
        matches = await adapter.search_schema(query="tenant_id")
        matched_tables = {(m.schema_name, m.table, m.column) for m in matches}
        assert ("ecommerce", "users", "tenant_id") in matched_tables
        assert ("ecommerce", "orders", "tenant_id") in matched_tables
        assert ("analytics", "daily_metrics", "tenant_id") in matched_tables

        # 4. describe_table
        detail = await adapter.describe_table(table="orders", schema="ecommerce")
        col_names = {c.name for c in detail.columns}
        assert {"id", "tenant_id", "user_id", "status", "total_amount"}.issubset(col_names)
        assert any(idx.name == "idx_orders_user_status" for idx in detail.indexes)
        assert any(fk.ref_table == "users" and fk.column == "user_id" for fk in detail.foreign_keys)

        # 5. get_table_relationships
        rels = await adapter.get_table_relationships(table="orders", schema="ecommerce")
        assert any(fk.ref_table == "users" for fk in rels.outbound)
        assert any(fk.from_table == "order_items" for fk in rels.inbound)

        # 6. get_overview
        overview = await adapter.get_overview()
        assert overview.database_name == "ecommerce"
        assert "MySQL" in overview.version
        assert "InnoDB" in overview.extensions
    finally:
        await adapter.close()


@pytest.mark.asyncio
async def test_mysql_sample_masking_truncation_and_query_execution() -> None:
    adapter = MySQLAdapter(_make_config(max_cell_chars=200))
    try:
        # Sample users and verify PII masking
        sample = await adapter.get_table_sample(table="users", schema="ecommerce", limit=5)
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

        # Execute read query with row cap & truncation flag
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

        # EXPLAIN FORMAT=JSON and EXPLAIN ANALYZE
        plan_json = await adapter.explain_query(
            sql="SELECT * FROM orders WHERE tenant_id = 101",
            analyze=False,
        )
        assert isinstance(plan_json.plan, dict)
        assert "query_block" in plan_json.plan

        plan_analyze = await adapter.explain_query(
            sql="SELECT * FROM orders WHERE tenant_id = 101",
            analyze=True,
        )
        assert isinstance(plan_analyze.plan, str)
        assert "actual time" in plan_analyze.plan
    finally:
        await adapter.close()


@pytest.mark.asyncio
async def test_mysql_db_level_read_only_and_timeout() -> None:
    adapter = MySQLAdapter(_make_config(timeout_sec=1))
    try:
        # Layer 2 check: DB READ ONLY transaction blocks write directly
        with pytest.raises(SQLGuardError):
            await adapter.execute_read_query(
                sql="DELETE FROM order_items WHERE id = 999999",
                max_rows=10,
            )

        # Timeout check: CPU-bound SELECT exceeding 1s max_execution_time (MySQL error 3024)
        slow_sql = """
            WITH d AS (
                SELECT 1 AS n UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4 UNION ALL SELECT 5
                UNION ALL SELECT 6 UNION ALL SELECT 7 UNION ALL SELECT 8 UNION ALL SELECT 9 UNION ALL SELECT 10
            )
            SELECT SUM(LENGTH(SHA2(CONCAT(a.n, b.n, c.n, e.n, f.n, g.n, h.n), 512)))
            FROM d a CROSS JOIN d b CROSS JOIN d c CROSS JOIN d e CROSS JOIN d f CROSS JOIN d g CROSS JOIN d h
        """
        with pytest.raises(QueryTimeoutError):
            await adapter.execute_read_query(
                sql=slow_sql,
                max_rows=10,
            )
    finally:
        await adapter.close()

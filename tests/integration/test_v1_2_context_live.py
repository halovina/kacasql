"""Live PostgreSQL 16 + MySQL 8.4 integration tests for v1.2 AI context engineering tools.

Run with:
    docker compose -f docker/docker-compose.yml up -d --wait
    KACASQL_TEST_PG_DSN=postgresql://kacasql:kacasql_dev_password@127.0.0.1:5439/ecommerce \
    KACASQL_TEST_MYSQL_DSN=mysql://kacasql:kacasql_dev_password@127.0.0.1:3309/ecommerce \
        uv run pytest tests/integration/test_v1_2_context_live.py -v
"""

from __future__ import annotations

import os
from typing import Any, AsyncIterator

import pytest

from kacasql.core.config import KacaSQLConfig
from kacasql.core.connection_manager import ConnectionManager
from kacasql.server import create_server

TEST_PG_DSN = os.environ.get("KACASQL_TEST_PG_DSN")
TEST_MYSQL_DSN = os.environ.get("KACASQL_TEST_MYSQL_DSN")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (TEST_PG_DSN and TEST_MYSQL_DSN),
        reason="Set both KACASQL_TEST_PG_DSN and KACASQL_TEST_MYSQL_DSN to run v1.2 live tests.",
    ),
]

ANNOTATIONS = {
    "tables": {"orders": "Primary orders table."},
    "columns": {"orders.status": "Order lifecycle state."},
}


@pytest.fixture
async def mcp() -> AsyncIterator[Any]:
    cfg = KacaSQLConfig.model_validate(
        {
            "connections": {
                "pg": {
                    "engine": "postgres",
                    "dsn_env": "KACASQL_TEST_PG_DSN",
                    "guardrails": {"pii_value_presets": ["email"], "blocked_tables": ["products"]},
                    "annotations": ANNOTATIONS,
                },
                "my": {
                    "engine": "mysql",
                    "dsn_env": "KACASQL_TEST_MYSQL_DSN",
                    "guardrails": {"pii_value_presets": ["email"], "blocked_tables": ["products"]},
                    "annotations": ANNOTATIONS,
                },
            }
        }
    )
    manager = ConnectionManager(cfg)
    try:
        yield create_server(manager)
    finally:
        await manager.close_all()


def _tool(mcp: Any, name: str) -> Any:
    return mcp._tool_manager.get_tool(name).fn


@pytest.mark.parametrize("conn", ["pg", "my"])
async def test_live_schema_subgraph(mcp: Any, conn: str) -> None:
    res = await _tool(mcp, "get_schema_subgraph")(target_tables=["order_items"], connection_id=conn, depth=2)
    assert "error" not in res, res
    names = {t["table"] for t in res["tables"]}
    assert {"order_items", "orders", "users"} <= names
    assert "products" not in names  # blocked neighbor hidden
    assert not any("products" in t["ddl"] for t in res["tables"])
    orders_ddl = next(t["ddl"] for t in res["tables"] if t["table"] == "orders")
    assert "-- NOTE: Primary orders table." in orders_ddl
    assert "'PAID'" in orders_ddl and "Order lifecycle state." in orders_ddl


@pytest.mark.parametrize("conn", ["pg", "my"])
async def test_live_sample_rows_masked(mcp: Any, conn: str) -> None:
    res = await _tool(mcp, "sample_rows")(table="users", connection_id=conn, limit=2)
    assert "error" not in res, res
    assert res["row_count"] >= 1
    for row in res["rows"]:
        assert row["password_hash"] == "***MASKED***"
        assert "@" not in str(row["email"])
    projected = await _tool(mcp, "sample_rows")(table="orders", connection_id=conn, columns=["id", "status"])
    assert projected["columns"] == ["id", "status"]
    assert projected["column_annotations"] == {"status": "Order lifecycle state."}
    blocked = await _tool(mcp, "sample_rows")(table="products", connection_id=conn)
    assert blocked["error_type"] == "access_control_rejected"


@pytest.mark.parametrize("conn", ["pg", "my"])
async def test_live_describe_enum_and_annotations(mcp: Any, conn: str) -> None:
    res = await _tool(mcp, "describe_table")(table="orders", connection_id=conn)
    assert res["annotation"] == "Primary orders table."
    status = next(c for c in res["columns"] if c["name"] == "status")
    assert status["enum_values"] == ["PENDING", "PAID", "SHIPPED", "CANCELLED"]
    assert status["annotation"] == "Order lifecycle state."


@pytest.mark.parametrize("conn", ["pg", "my"])
async def test_live_explain_advice(mcp: Any, conn: str) -> None:
    res = await _tool(mcp, "explain_query")(
        sql="SELECT o.id FROM orders o WHERE LOWER(o.notes) LIKE '%gift%' ORDER BY o.created_at",
        connection_id=conn,
    )
    assert "error" not in res, res
    cats = {a["category"] for a in res["advice"]}
    assert {"non_sargable_predicate", "leading_wildcard_like"} <= cats
    assert "warnings" in res and "plan" in res
